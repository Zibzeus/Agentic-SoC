"""HITL / 4-Eyes Approval Queue and SHA-256 Hash-Chained Ledger routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    ApprovalDecisionRequest,
    ApprovalRead,
    ApprovalRequestCreate,
    LedgerEntryRead,
    LedgerVerificationResult,
    Role,
)
from services.api.core.governance import (
    ApprovalPolicyError,
    create_approval_request,
    decide_approval,
    dispatch_approved_action,
    list_approvals,
    list_ledger_entries,
    verify_ledger_chain,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["governance"])

PROPOSER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)
APPROVER_ROLES = (Role.ADMIN.value, Role.CONTAINMENT_APPROVER.value)


@router.get("/approvals", response_model=list[ApprovalRead])
async def api_list_approvals(
    status_filter: str | None = Query(default=None, alias="status"),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[ApprovalRead]:
    return await list_approvals(session, tenant_id=actor.tenant_id, status=status_filter)


@router.post("/approvals", response_model=ApprovalRead, status_code=status.HTTP_201_CREATED)
async def api_create_approval(
    req: ApprovalRequestCreate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*PROPOSER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    created = await create_approval_request(
        session,
        tenant_id=actor.tenant_id,
        req=req,
        actor=actor.username,
        proposer_id=actor.user_id,
    )
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "approval.updated", created.id)
    return created


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalRead)
async def api_decide_approval(
    approval_id: str,
    decision_req: ApprovalDecisionRequest,
    request: Request,
    actor: AuthContext = Depends(require_roles(*APPROVER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    if actor.actor_type != "human":
        raise HTTPException(
            status_code=403,
            detail="Automated agents cannot approve or reject containment actions.",
        )
    try:
        updated = await decide_approval(
            session,
            approval_id=approval_id,
            tenant_id=actor.tenant_id,
            decision_req=decision_req,
            actor=actor.username,
            actor_role=actor.role,
            actor_id=actor.user_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "approval.updated", updated.id)
    return updated


@router.post("/approvals/{approval_id}/dispatch", response_model=ApprovalRead)
async def api_dispatch_approval(
    approval_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*APPROVER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    if actor.actor_type != "human":
        raise HTTPException(
            status_code=403,
            detail="Automated agents cannot dispatch containment actions.",
        )
    try:
        updated = await dispatch_approved_action(
            session,
            approval_id=approval_id,
            tenant_id=actor.tenant_id,
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "approval.updated", updated.id)
    return updated


@router.get("/ledger", response_model=list[LedgerEntryRead])
async def api_list_ledger(
    case_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[LedgerEntryRead]:
    return await list_ledger_entries(session, tenant_id=actor.tenant_id, case_id=case_id, limit=limit)


@router.get("/ledger/verify", response_model=LedgerVerificationResult)
async def api_verify_ledger(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> LedgerVerificationResult:
    return await verify_ledger_chain(session, tenant_id=actor.tenant_id)
