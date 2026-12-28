"""Declarative WORKFLOW.md & YAML Agent Manifests browser and run dispatcher."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import load_all_agents, load_all_workflows
from packages.shared.nats_client import SUBJECT_WORKFLOW_RUN
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import WorkflowRunModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(prefix="/api/v1", tags=["workflows"])

REPO_ROOT = Path(__file__).resolve().parents[3]


class WorkflowRunRequest(BaseModel):
    target_type: str = "case"
    target_id: str
    autonomy_tier: str = "enrich_triage"


@router.get("/workflows")
async def api_list_workflows(actor: AuthContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    wfs = load_all_workflows(REPO_ROOT / "workflows")
    return [wf.model_dump() for wf in wfs.values()]


@router.get("/agents")
async def api_list_agents(actor: AuthContext = Depends(get_current_actor)) -> list[dict[str, Any]]:
    agents = load_all_agents(REPO_ROOT / "agents" / "manifests")
    return [ag.model_dump() for ag in agents.values()]


@router.post("/workflows/{workflow_name}/run", status_code=status.HTTP_202_ACCEPTED)
async def api_run_workflow(
    workflow_name: str,
    req: WorkflowRunRequest,
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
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
    return {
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
    return [
        {
            "id": r.id,
            "workflow_name": r.workflow_name,
            "run_kind": r.run_kind,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "status": r.status,
            "autonomy_tier": r.autonomy_tier,
            "demoted_reason": r.demoted_reason,
            "result": r.result_json or {},
            "started_at_wib": format_wib(r.started_at),
            "completed_at_wib": format_wib(r.completed_at),
        }
        for r in rows
    ]
