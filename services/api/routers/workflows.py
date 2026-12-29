"""Declarative WORKFLOW.md & YAML Agent Manifests browser, execution, and HITL resume routes."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import load_all_workflows
from packages.shared.nats_client import SUBJECT_WORKFLOW_RUN
from packages.shared.schemas import Role
from packages.shared.time_utils import utc_now
from services.api.core.agents_swarm import list_custom_agents
from services.api.core.governance import append_ledger_entry
from services.api.core.workflows import (
    WorkflowResumeError,
    execute_workflow_run,
    serialize_workflow_run,
)
from services.api.db.models import WorkflowRunModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["workflows"])

REPO_ROOT = Path(__file__).resolve().parents[3]
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


class WorkflowRunRequest(BaseModel):
    target_type: str = "case"
    target_id: str
    autonomy_tier: str = "enrich_triage"
    execute_inline: bool = True


@router.get("/workflows")
async def api_list_workflows(actor: AuthContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    wfs = load_all_workflows(REPO_ROOT / "workflows")
    return [wf.model_dump() for wf in wfs.values()]


@router.get("/agents")
async def api_list_agents(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_custom_agents(session, tenant_id=actor.tenant_id)


@router.post("/workflows/{workflow_name}/run", status_code=status.HTTP_202_ACCEPTED)
async def api_run_workflow(
    workflow_name: str,
    req: WorkflowRunRequest,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    wfs = load_all_workflows(REPO_ROOT / "workflows")
    if workflow_name not in wfs:
        raise HTTPException(status_code=404, detail=f"Workflow '{workflow_name}' not found.")
    wf = wfs[workflow_name]
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    row = WorkflowRunModel(
        id=run_id,
        tenant_id=actor.tenant_id,
        workflow_name=wf.name,
        run_kind=wf.run_kind,
        target_type=req.target_type,
        target_id=req.target_id,
        status="queued",
        autonomy_tier=req.autonomy_tier,
        started_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="workflow.queued",
        actor=actor.username,
        run_id=run_id,
        case_id=req.target_id if req.target_type == "case" else None,
        payload={"workflow_name": wf.name, "run_kind": wf.run_kind, "target_id": req.target_id},
    )
    await session.commit()
    dispatched = await request.app.state.nats.publish(
        SUBJECT_WORKFLOW_RUN,
        {
            "run_id": run_id,
            "tenant_id": actor.tenant_id,
            "workflow_name": wf.name,
            "target_type": req.target_type,
            "target_id": req.target_id,
        },
    )

    if req.execute_inline:
        executed = await execute_workflow_run(
            session,
            run_id=run_id,
            tenant_id=actor.tenant_id,
            actor=actor.username,
            resume=False,
        )
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "workflow.updated", run_id)
        if executed.get("pending_approval_id"):
            await request.app.state.nats.publish_ui_event(
                actor.tenant_id, "approval.updated", str(executed["pending_approval_id"])
            )
        return {**executed, "run_id": run_id, "nats_dispatched": dispatched}

    await request.app.state.nats.publish_ui_event(actor.tenant_id, "workflow.updated", run_id)
    return {
        "id": run_id,
        "run_id": run_id,
        "workflow_name": wf.name,
        "status": "queued",
        "nats_dispatched": dispatched,
    }


@router.get("/runs")
async def api_list_runs(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    stmt = (
        select(WorkflowRunModel)
        .where(WorkflowRunModel.tenant_id == actor.tenant_id)
        .order_by(WorkflowRunModel.started_at.desc())
        .limit(100)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [serialize_workflow_run(r) for r in rows]


@router.get("/runs/{run_id}")
async def api_get_run(
    run_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    row = await session.get(WorkflowRunModel, run_id)
    if row is None or row.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Workflow run not found.")
    return serialize_workflow_run(row)


@router.post("/runs/{run_id}/execute")
async def api_execute_run(
    run_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        executed = await execute_workflow_run(
            session,
            run_id=run_id,
            tenant_id=actor.tenant_id,
            actor=actor.username,
            resume=False,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "workflow.updated", run_id)
    if executed.get("pending_approval_id"):
        await request.app.state.nats.publish_ui_event(
            actor.tenant_id, "approval.updated", str(executed["pending_approval_id"])
        )
    return executed


@router.post("/runs/{run_id}/resume")
async def api_resume_run(
    run_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        resumed = await execute_workflow_run(
            session,
            run_id=run_id,
            tenant_id=actor.tenant_id,
            actor=actor.username,
            resume=True,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except WorkflowResumeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "workflow.updated", run_id)
    return resumed
