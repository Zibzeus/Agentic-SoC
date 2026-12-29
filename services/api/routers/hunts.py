"""Bounded Deep Hunt and FinOps summary/policy routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    DeepHuntCreate,
    DeepHuntRead,
    FinOpsPolicyUpdate,
    FinOpsSummaryRead,
    FinOpsUsageStatusRead,
    Role,
)
from services.api.core.deep_hunt import (
    FinOpsBudgetExceededError,
    evaluate_finops_budget,
    get_deep_hunt,
    get_finops_summary,
    list_deep_hunts,
    run_bounded_deep_hunt,
    upsert_finops_policy,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["hunts-finops"])
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


@router.get("/hunts/deep", response_model=list[DeepHuntRead])
async def api_list_deep_hunts(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[DeepHuntRead]:
    return await list_deep_hunts(session, tenant_id=actor.tenant_id)


@router.post("/hunts/deep", response_model=DeepHuntRead, status_code=status.HTTP_201_CREATED)
async def api_run_deep_hunt(
    payload: DeepHuntCreate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> DeepHuntRead:
    try:
        created = await run_bounded_deep_hunt(
            session, tenant_id=actor.tenant_id, payload=payload, actor=actor.username
        )
    except FinOpsBudgetExceededError as exc:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "finops.budget_warning", "cap-reached")
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Deep hunt failed: {exc}") from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "hunt.completed", created.id)
    if created.routing_note.startswith(("budget_warning", "budget_critical", "budget_auto_fallback_ollama:")):
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "finops.budget_warning", created.id)
    return created


@router.get("/hunts/deep/{hunt_id}", response_model=DeepHuntRead)
async def api_get_deep_hunt(
    hunt_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> DeepHuntRead:
    hunt = await get_deep_hunt(session, hunt_id=hunt_id, tenant_id=actor.tenant_id)
    if hunt is None:
        raise HTTPException(status_code=404, detail="Deep hunt not found.")
    return hunt


@router.get("/finops/summary", response_model=FinOpsSummaryRead)
async def api_finops_summary(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> FinOpsSummaryRead:
    return await get_finops_summary(session, tenant_id=actor.tenant_id)


@router.get("/finops/policy", response_model=FinOpsUsageStatusRead)
async def api_get_finops_policy(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> FinOpsUsageStatusRead:
    return await evaluate_finops_budget(session, tenant_id=actor.tenant_id)


@router.put("/finops/policy", response_model=FinOpsUsageStatusRead)
async def api_update_finops_policy(
    payload: FinOpsPolicyUpdate,
    actor: AuthContext = Depends(require_roles(Role.ADMIN.value)),
    session: AsyncSession = Depends(get_tenant_db),
) -> FinOpsUsageStatusRead:
    try:
        await upsert_finops_policy(
            session,
            tenant_id=actor.tenant_id,
            payload=payload,
            actor=actor.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await evaluate_finops_budget(session, tenant_id=actor.tenant_id)
