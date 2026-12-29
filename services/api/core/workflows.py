"""Autonomous WORKFLOW.md execution engine with automatic 4-Eyes HITL pause/resume."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import load_all_workflows, wrap_untrusted_tool_result
from packages.shared.schemas import ApprovalRequestCreate, ApprovalStatus
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry, create_approval_request
from services.api.core.llm_runtime import invoke_tenant_llm, should_use_live_llm
from services.api.core.memory import recall_verdicts
from services.api.db.models import ApprovalModel, CaseModel, FindingModel, WorkflowRunModel

REPO_ROOT = Path(__file__).resolve().parents[3]


class WorkflowResumeError(ValueError):
    """Raised when a workflow run cannot be resumed (wrong state or approval pending/rejected)."""


def serialize_workflow_run(row: WorkflowRunModel) -> dict[str, Any]:
    res = dict(row.result_json or {})
    return {
        "id": row.id,
        "workflow_name": row.workflow_name,
        "run_kind": row.run_kind,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "status": row.status,
        "autonomy_tier": row.autonomy_tier,
        "demoted_reason": row.demoted_reason,
        "result": res,
        "phases": list(res.get("phases") or []),
        "pending_approval_id": res.get("pending_approval_id"),
        "started_at_wib": format_wib(row.started_at),
        "completed_at_wib": format_wib(row.completed_at) if row.completed_at else NOT_RECORDED,
    }


async def _gather_target_context(
    session: AsyncSession,
    *,
    tenant_id: str,
    target_type: str,
    target_id: str,
) -> dict[str, Any]:
    case_id: str | None = None
    findings: list[FindingModel] = []
    title = target_id

    if target_type == "case":
        case = await session.get(CaseModel, target_id)
        if case is not None and case.tenant_id == tenant_id:
            case_id = case.id
            title = case.title
            findings = list(
                (
                    await session.execute(
                        select(FindingModel).where(
                            FindingModel.tenant_id == tenant_id,
                            FindingModel.case_id == case.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
    elif target_type == "finding":
        finding = await session.get(FindingModel, target_id)
        if finding is not None and finding.tenant_id == tenant_id:
            findings = [finding]
            case_id = finding.case_id
            title = finding.title

    hosts = sorted({f.entity_host for f in findings if f.entity_host})
    ips = sorted({f.entity_ip for f in findings if f.entity_ip})
    mitres = sorted({m for f in findings for m in (f.mitre_techniques_json or []) if m})
    iocs = sorted({i for f in findings for i in (f.iocs_json or []) if i})
    recalled = await recall_verdicts(session, tenant_id=tenant_id, query=title, top_k=3)

    return {
        "case_id": case_id,
        "title": title,
        "finding_count": len(findings),
        "primary_host": hosts[0] if hosts else "",
        "hosts": hosts,
        "ips": ips,
        "mitres": mitres,
        "iocs": iocs,
        "recalled_count": len(recalled),
    }


async def execute_workflow_run(
    session: AsyncSession,
    *,
    run_id: str,
    tenant_id: str,
    actor: str,
    resume: bool = False,
) -> dict[str, Any]:
    """Execute workflow phases sequentially; auto-pause on HITL gates with linked 4-Eyes proposal."""
    row = await session.get(WorkflowRunModel, run_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Workflow run '{run_id}' not found.")

    if not resume and row.status in {"completed", "awaiting_approval"}:
        return serialize_workflow_run(row)

    wfs = load_all_workflows(REPO_ROOT / "workflows")
    wf = wfs.get(row.workflow_name)
    if wf is None:
        row.status = "failed"
        row.completed_at = utc_now()
        row.result_json = {**(row.result_json or {}), "error": f"Workflow '{row.workflow_name}' not found."}
        await session.commit()
        await session.refresh(row)
        return serialize_workflow_run(row)

    res = dict(row.result_json or {})
    phases_trace: list[dict[str, Any]] = [dict(p) for p in (res.get("phases") or [])]

    if resume:
        if row.status != "awaiting_approval":
            raise WorkflowResumeError(f"Workflow run '{run_id}' is in status '{row.status}', not awaiting_approval.")
        approval_id = res.get("pending_approval_id")
        if not approval_id:
            raise WorkflowResumeError("Missing pending_approval_id on awaiting_approval workflow run.")
        apr = await session.get(ApprovalModel, approval_id)
        if apr is None or apr.tenant_id != tenant_id:
            raise WorkflowResumeError(f"Linked approval '{approval_id}' not found.")
        if apr.status not in {ApprovalStatus.APPROVED.value, ApprovalStatus.EXECUTED.value}:
            raise WorkflowResumeError(
                f"Cannot resume workflow: 4-Eyes approval '{approval_id}' is '{apr.status}' (quorum required)."
            )
        # Mark the paused phase complete and continue
        now_wib = format_wib(utc_now())
        for trace in phases_trace:
            if trace.get("approval_id") == approval_id and trace.get("status") == "awaiting_approval":
                trace["status"] = "completed"
                trace["completed_at_wib"] = now_wib
                trace["summary"] = (
                    f"4-Eyes approval {approval_id} reached quorum (status={apr.status}). Phase cleared."
                )
        res.pop("pending_approval_id", None)
        row.status = "running"
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="workflow.resumed",
            actor=actor,
            run_id=row.id,
            case_id=row.target_id if row.target_type == "case" else None,
            payload={"workflow_name": wf.name, "approval_id": approval_id},
        )
    else:
        row.status = "running"

    completed_phase_ids = {t["phase_id"] for t in phases_trace if t.get("status") == "completed"}
    ctx = await _gather_target_context(
        session, tenant_id=tenant_id, target_type=row.target_type, target_id=row.target_id
    )

    for phase in wf.phases:
        if phase.id in completed_phase_ids:
            continue
        started_wib = format_wib(utc_now())

        if phase.approval_required:
            action_type = "isolate_host" if ctx["primary_host"] else "create_ticket"
            params = {
                "target": ctx["primary_host"] or row.target_id,
                "workflow": wf.name,
                "phase": phase.id,
            }
            apr = await create_approval_request(
                session,
                tenant_id=tenant_id,
                req=ApprovalRequestCreate(
                    case_id=ctx["case_id"],
                    run_id=row.id,
                    action_type=action_type,
                    target_connector="generic_siem",
                    parameters=params,
                    reason=f"Workflow '{wf.name}' HITL gate for phase '{phase.id}' on {row.target_id}.",
                    requested_by=f"workflow:{wf.name}",
                ),
                actor=actor,
            )
            phases_trace.append(
                {
                    "phase_id": phase.id,
                    "name": phase.name,
                    "agent": phase.agent,
                    "approval_required": True,
                    "status": "awaiting_approval",
                    "approval_id": apr.id,
                    "tools_invoked": list(phase.tools),
                    "started_at_wib": started_wib,
                    "completed_at_wib": NOT_RECORDED,
                    "summary": f"Paused at HITL gate; queued 4-Eyes approval {apr.id} ({action_type}).",
                }
            )
            res["phases"] = phases_trace
            res["pending_approval_id"] = apr.id
            row.result_json = res
            row.status = "awaiting_approval"
            await append_ledger_entry(
                session,
                tenant_id=tenant_id,
                event_type="workflow.awaiting_approval",
                actor=actor,
                run_id=row.id,
                case_id=ctx["case_id"],
                payload={"workflow_name": wf.name, "phase_id": phase.id, "approval_id": apr.id},
            )
            await session.commit()
            await session.refresh(row)
            return serialize_workflow_run(row)

        trace_meta: dict[str, Any] = {}
        if should_use_live_llm():
            wrapped_ctx = wrap_untrusted_tool_result("soc-database", "workflow_context", str(ctx))
            tier = "L1" if phase.agent == "triage" else "L2"
            llm_res = await invoke_tenant_llm(
                session,
                tenant_id=tenant_id,
                tier=tier,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            f"You are SOC workflow agent '{phase.agent}' executing phase '{phase.name}'. "
                            "Be concise (2-4 sentences), cite only provided facts, report absent telemetry as 'Not recorded'."
                        ),
                    },
                    {"role": "user", "content": f"Workflow: {wf.name}\nTarget context:\n{wrapped_ctx}"},
                ],
                max_tokens=220,
                actor=actor,
            )
            summary = llm_res["content"]
            trace_meta = {
                "model": llm_res["model"],
                "tokens_used": llm_res["usage"]["total_tokens"],
                "latency_ms": llm_res["latency_ms"],
            }
        else:
            summary = (
                f"Agent '{phase.agent}' analyzed target '{ctx['title']}': "
                f"{ctx['finding_count']} finding(s), {len(ctx['hosts'])} host(s), "
                f"{len(ctx['mitres'])} MITRE technique(s), {len(ctx['iocs'])} IOC(s), "
                f"{ctx['recalled_count']} historical verdict(s) recalled. "
                f"Uncollected telemetry: {NOT_RECORDED}."
            )
        phases_trace.append(
            {
                "phase_id": phase.id,
                "name": phase.name,
                "agent": phase.agent,
                "approval_required": False,
                "status": "completed",
                "tools_invoked": list(phase.tools),
                "started_at_wib": started_wib,
                "completed_at_wib": format_wib(utc_now()),
                "summary": summary,
                **trace_meta,
            }
        )

    res["phases"] = phases_trace
    res["context_summary"] = {
        "finding_count": ctx["finding_count"],
        "hosts": ctx["hosts"],
        "mitre_techniques": ctx["mitres"],
    }
    row.result_json = res
    row.status = "completed"
    row.completed_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="workflow.completed",
        actor=actor,
        run_id=row.id,
        case_id=ctx["case_id"],
        payload={"workflow_name": wf.name, "phases_completed": len(phases_trace)},
    )
    await session.commit()
    await session.refresh(row)
    return serialize_workflow_run(row)
