"""Bounded Deep Hunt and FinOps summary routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import DeepHuntCreate, DeepHuntRead, FinOpsSummaryRead, Role
from services.api.core.deep_hunt import (
    get_deep_hunt,
    get_finops_summary,
    list_deep_hunts,
    run_bounded_deep_hunt,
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
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Deep hunt failed: {exc}") from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "hunt.completed", created.id)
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
