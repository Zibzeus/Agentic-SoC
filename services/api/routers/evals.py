"""Agent Evals harness and Mock SIEM Fleet seeding routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.config import is_production
from packages.shared.runtime_config import get_bool_setting
from packages.shared.schemas import EvalRunRead, EvalRunRequest, EvalScenarioRead, Role
from services.api.core.evals import EVAL_SCENARIOS, list_eval_runs, run_eval_scenario, seed_mock_siem_fleet
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1/evals", tags=["evals"])


@router.get("/scenarios", response_model=list[EvalScenarioRead])
async def api_list_eval_scenarios(
    actor: AuthContext = Depends(get_current_actor),
) -> list[EvalScenarioRead]:
    return EVAL_SCENARIOS


@router.post("/run", response_model=EvalRunRead, status_code=status.HTTP_201_CREATED)
async def api_run_eval(
    req: EvalRunRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> EvalRunRead:
    try:
        return await run_eval_scenario(
            session, tenant_id=actor.tenant_id, req=req, actor=actor.username
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/runs", response_model=list[EvalRunRead])
async def api_list_eval_runs(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[EvalRunRead]:
    return await list_eval_runs(session, tenant_id=actor.tenant_id)


@router.post(
    "/mock-siem/seed",
    dependencies=[Depends(require_roles(Role.ADMIN.value, Role.TIER2_ANALYST.value))],
)
async def api_seed_mock_siem(
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    if is_production() and not get_bool_setting("enable_mock_siem_tools", "ENABLE_MOCK_SIEM_TOOLS", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Mock SIEM tools are disabled in production. Enable 'enable_mock_siem_tools' in Platform Config if needed.",
        )
    result = await seed_mock_siem_fleet(session, tenant_id=actor.tenant_id, actor=actor.username)
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "finding.ingested", "mock-seed")
    return result
