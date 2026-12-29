"""Auto-Case Correlation, Bifrost LLM Epistemic Brief generator, and SLA (MTTD/MTTA/MTTR) tracker."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import wrap_untrusted_tool_result
from packages.shared.schemas import CaseRead, EpistemicBrief, Severity
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.alerting import dispatch_alert_event
from services.api.core.cases import _to_case_read, get_case
from services.api.core.governance import append_ledger_entry
from services.api.core.llm_runtime import invoke_tenant_llm
from services.api.core.memory import recall_verdicts
from services.api.db.models import CaseModel, FindingModel, IOCModel
from services.api.deps import set_tenant_rls

# SLA targets in minutes: (ack_target_min, resolve_target_min)
SLA_TARGETS_MIN: dict[str, tuple[int, int]] = {
    "critical": (15, 240),
    "high": (60, 480),
    "medium": (240, 1440),
    "low": (480, 2880),
    "info": (1440, 4320),
}


def compute_case_sla(case: CaseModel) -> dict[str, Any]:
    now = utc_now()
    ack_tgt, res_tgt = SLA_TARGETS_MIN.get(str(case.severity).lower(), (240, 1440))
    created = case.created_at
    if created.tzinfo is None:
        age_min = max(0.0, (now.replace(tzinfo=None) - created).total_seconds() / 60.0)
    else:
        age_min = max(0.0, (now - created).total_seconds() / 60.0)

    mtta_min: float | None = None
    if case.sla_ack_at is not None:
        ack_dt = case.sla_ack_at
        delta = (ack_dt.replace(tzinfo=None) - created.replace(tzinfo=None)) if (ack_dt.tzinfo is None or created.tzinfo is None) else (ack_dt - created)
        mtta_min = round(max(0.0, delta.total_seconds() / 60.0), 1)

    mttr_min: float | None = None
    if case.sla_resolved_at is not None:
        res_dt = case.sla_resolved_at
        delta = (res_dt.replace(tzinfo=None) - created.replace(tzinfo=None)) if (res_dt.tzinfo is None or created.tzinfo is None) else (res_dt - created)
        mttr_min = round(max(0.0, delta.total_seconds() / 60.0), 1)

    if case.status == "closed" or case.sla_resolved_at is not None:
        breached = bool(mttr_min is not None and mttr_min > res_tgt)
        sla_status = "breached" if breached else "met"
    elif age_min > res_tgt or (case.sla_ack_at is None and age_min > ack_tgt):
        breached = True
        sla_status = "breached"
    elif age_min >= ack_tgt * 0.75 and case.sla_ack_at is None:
        breached = False
        sla_status = "at_risk"
    elif age_min >= res_tgt * 0.75:
        breached = False
        sla_status = "at_risk"
    else:
        breached = False
        sla_status = "on_track"

    return {
        "case_id": case.id,
        "title": case.title,
        "severity": case.severity,
        "status": case.status,
        "ack_target_min": ack_tgt,
        "resolve_target_min": res_tgt,
        "age_min": round(age_min, 1),
        "mtta_min": mtta_min,
        "mttr_min": mttr_min,
        "sla_status": sla_status,
        "breached": breached,
        "created_at_wib": format_wib(case.created_at),
    }


async def get_sla_summary(session: AsyncSession, *, tenant_id: str) -> dict[str, Any]:
    rows = (
        await session.execute(
            select(CaseModel).where(CaseModel.tenant_id == tenant_id).order_by(CaseModel.created_at.desc())
        )
    ).scalars().all()
    items = [compute_case_sla(c) for c in rows]
    open_items = [i for i in items if i["status"] != "closed"]
    mttas = [i["mtta_min"] for i in items if i["mtta_min"] is not None]
    mttrs = [i["mttr_min"] for i in items if i["mttr_min"] is not None]
    return {
        "total_cases": len(items),
        "open_cases": len(open_items),
        "on_track_cases": sum(1 for i in open_items if i["sla_status"] == "on_track"),
        "at_risk_cases": sum(1 for i in open_items if i["sla_status"] == "at_risk"),
        "breached_cases": sum(1 for i in open_items if i["sla_status"] == "breached"),
        "avg_mtta_min": round(sum(mttas) / len(mttas), 1) if mttas else NOT_RECORDED,
        "avg_mttr_min": round(sum(mttrs) / len(mttrs), 1) if mttrs else NOT_RECORDED,
        "cases": items[:50],
    }


async def evaluate_sla_watchdog(session: AsyncSession, *, tenant_id: str, actor: str = "system:sla") -> dict[str, Any]:
    rows = (
        await session.execute(
            select(CaseModel).where(CaseModel.tenant_id == tenant_id, CaseModel.status != "closed")
        )
    ).scalars().all()
    newly_breached: list[str] = []
    for c in rows:
        info = compute_case_sla(c)
        if info["breached"] and not c.sla_breached:
            c.sla_breached = True
            newly_breached.append(c.id)
    if newly_breached:
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="sla.breach_detected",
            actor=actor,
            payload={"case_ids": newly_breached},
        )
        await session.commit()
        await set_tenant_rls(session, tenant_id)
        for cid in newly_breached:
            await dispatch_alert_event(
                session,
                tenant_id=tenant_id,
                event_type="sla_breach",
                title=f"SLA Breach on Case {cid}",
                body=f"Case {cid} exceeded target SLA threshold. Immediate analyst action recommended.",
                metadata={"case_id": cid},
            )
    return {"open_cases": len(rows), "newly_breached": len(newly_breached), "case_ids": newly_breached}


async def auto_correlate_findings(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor: str = "system:correlator",
    window_minutes: int = 60,
) -> dict[str, Any]:
    """Group unlinked critical/high findings by host/IP within time window into Cases."""
    cutoff = utc_now() - timedelta(minutes=max(5, window_minutes))
    findings = (
        await session.execute(
            select(FindingModel).where(
                FindingModel.tenant_id == tenant_id,
                FindingModel.case_id.is_(None),
                FindingModel.severity.in_([Severity.CRITICAL.value, Severity.HIGH.value]),
            )
        )
    ).scalars().all()

    eligible = [
        f
        for f in findings
        if (f.created_at.replace(tzinfo=None) >= cutoff.replace(tzinfo=None))
    ]
    groups: dict[str, list[FindingModel]] = {}
    for f in eligible:
        key = (f.entity_host or f.entity_ip or "").strip().lower()
        if not key:
            continue
        groups.setdefault(key, []).append(f)

    open_cases = (
        await session.execute(
            select(CaseModel).where(CaseModel.tenant_id == tenant_id, CaseModel.status != "closed")
        )
    ).scalars().all()

    created_cases: list[str] = []
    updated_cases: list[str] = []
    linked_findings = 0

    for entity_key, f_list in groups.items():
        if not f_list:
            continue
        target_case = next(
            (c for c in open_cases if entity_key in (c.title or "").lower()),
            None,
        )
        max_sev = (
            Severity.CRITICAL.value
            if any(f.severity == Severity.CRITICAL.value for f in f_list)
            else Severity.HIGH.value
        )
        if target_case is None:
            cid = f"case-{uuid.uuid4().hex[:10]}"
            mitres = sorted({m for f in f_list for m in (f.mitre_techniques_json or []) if m})
            brief = EpistemicBrief(
                summary=(
                    f"Auto-correlated {len(f_list)} {max_sev} finding(s) on entity '{entity_key}' "
                    f"within {window_minutes}m window. Run 'Generate AI Brief' for deep synthesis."
                ),
                measured_telemetry={
                    "correlated_findings": len(f_list),
                    "mitre_count": len(mitres),
                    "edr_process_tree": NOT_RECORDED,
                },
                what_it_cannot_see=[
                    "Uncollected endpoint memory/PCAP telemetry.",
                    "Un-onboarded SaaS or lateral host logs.",
                ],
                next_steps=["Review correlated findings", "Generate AI Brief via Bifrost"],
            )
            target_case = CaseModel(
                id=cid,
                tenant_id=tenant_id,
                title=f"Auto-Case: {entity_key} ({f_list[0].title[:70]})",
                status="planned",
                severity=max_sev,
                verdict="inconclusive",
                confidence_pct=None,
                epistemic_brief_json=brief.model_dump(mode="json"),
                created_at=utc_now(),
                updated_at=utc_now(),
            )
            session.add(target_case)
            open_cases.append(target_case)
            created_cases.append(cid)
        else:
            if max_sev == Severity.CRITICAL.value:
                target_case.severity = Severity.CRITICAL.value
            target_case.updated_at = utc_now()
            updated_cases.append(target_case.id)

        for f in f_list:
            f.case_id = target_case.id
            linked_findings += 1

    if linked_findings > 0:
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="case.auto_correlated",
            actor=actor,
            payload={
                "created_cases": created_cases,
                "updated_cases": updated_cases,
                "linked_findings": linked_findings,
            },
        )
    await session.commit()
    return {
        "evaluated_findings": len(eligible),
        "linked_findings": linked_findings,
        "created_cases": created_cases,
        "updated_cases": updated_cases,
    }


async def generate_case_ai_brief(
    session: AsyncSession,
    *,
    tenant_id: str,
    case_id: str,
    actor: str,
) -> CaseRead | None:
    case = await session.get(CaseModel, case_id)
    if case is None or case.tenant_id != tenant_id:
        return None
    findings = (
        await session.execute(
            select(FindingModel).where(FindingModel.tenant_id == tenant_id, FindingModel.case_id == case_id)
        )
    ).scalars().all()
    iocs = (
        await session.execute(
            select(IOCModel).where(IOCModel.tenant_id == tenant_id).order_by(IOCModel.created_at.desc()).limit(10)
        )
    ).scalars().all()
    recalled = await recall_verdicts(session, tenant_id=tenant_id, query=case.title, top_k=3)

    evidence = {
        "case": {"id": case.id, "title": case.title, "severity": case.severity, "status": case.status},
        "findings": [
            {"id": f.id, "title": f.title, "severity": f.severity, "host": f.entity_host, "ip": f.entity_ip, "mitre": f.mitre_techniques_json}
            for f in findings[:15]
        ],
        "recent_threat_intel": [{"value": i.value, "source": i.source} for i in iocs],
        "recalled_verdicts": [{"entity": v.entity_key, "verdict": v.verdict} for v in recalled],
    }
    wrapped = wrap_untrusted_tool_result("soc-database", "case_evidence", json.dumps(evidence, default=str))
    llm = await invoke_tenant_llm(
        session,
        tenant_id=tenant_id,
        tier="L2",
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a Senior SOC Investigator writing an Epistemic Brief. "
                    "Summarize ONLY recorded evidence inside <agentic_soc:tool_result>. "
                    "Explicitly list what is missing as 'Not recorded' and recommend 2 concrete next checks. Keep concise."
                ),
            },
            {"role": "user", "content": f"Produce an epistemic summary for case {case.id}:\n{wrapped}"},
        ],
        max_tokens=420,
        actor=actor,
    )

    brief = EpistemicBrief.model_validate(case.epistemic_brief_json or {})
    brief.summary = llm["content"].strip()
    brief.measured_telemetry["ai_brief_model"] = llm["model"]
    brief.measured_telemetry["ai_brief_tokens"] = llm["usage"]["total_tokens"]
    case.epistemic_brief_json = brief.model_dump(mode="json")
    if case.sla_ack_at is None:
        case.sla_ack_at = utc_now()
    if case.status == "planned":
        case.status = "investigating"
    case.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.ai_brief_generated",
        actor=actor,
        case_id=case.id,
        payload={"model": llm["model"], "tokens": llm["usage"]["total_tokens"], "latency_ms": llm["latency_ms"]},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    updated = await get_case(session, case_id=case_id, tenant_id=tenant_id)
    return updated if updated is not None else _to_case_read(case, len(findings))
