"""HITL / 4-Eyes Approval Queue and SHA-256 Hash-Chained Ledger routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    ApprovalDecisionRequest,
    ApprovalRead,
    ApprovalRequestCreate,
    LedgerEntryRead,
    LedgerVerificationResult,
)
from services.api.core.governance import (
    ApprovalPolicyError,
    create_approval_request,
    decide_approval,
    list_approvals,
    list_ledger_entries,
    verify_ledger_chain,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(prefix="/api/v1", tags=["governance"])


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
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    return await create_approval_request(session, tenant_id=actor.tenant_id, req=req, actor=actor.username)


@router.post("/approvals/{approval_id}/decide", response_model=ApprovalRead)
async def api_decide_approval(
    approval_id: str,
    decision_req: ApprovalDecisionRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    if actor.actor_type != "human":
        raise HTTPException(
            status_code=403,
            detail="Automated agents cannot approve or reject containment actions.",
        )
    try:
        return await decide_approval(
            session,
            approval_id=approval_id,
            tenant_id=actor.tenant_id,
            decision_req=decision_req,
            actor=actor.username,
            actor_role=actor.role,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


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
