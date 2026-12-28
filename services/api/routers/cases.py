"""Case management, Epistemic Brief, and Case Replay routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import CaseCreate, CaseRead, CaseUpdate, EpistemicBrief, LedgerEntryRead
from services.api.core.cases import create_case, get_case, list_cases, save_epistemic_brief, update_case
from services.api.core.governance import list_ledger_entries
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(prefix="/api/v1/cases", tags=["cases"])


@router.get("", response_model=list[CaseRead])
async def api_list_cases(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[CaseRead]:
    return await list_cases(session, tenant_id=actor.tenant_id)


@router.post("", response_model=CaseRead, status_code=status.HTTP_201_CREATED)
async def api_create_case(
    payload: CaseCreate,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    payload = payload.model_copy(update={"tenant_id": actor.tenant_id})
    return await create_case(session, payload=payload, actor=actor.username)


@router.get("/{case_id}", response_model=CaseRead)
async def api_get_case(
    case_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    found = await get_case(session, case_id=case_id, tenant_id=actor.tenant_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return found


@router.patch("/{case_id}", response_model=CaseRead)
async def api_update_case(
    case_id: str,
    patch: CaseUpdate,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await update_case(
        session, case_id=case_id, tenant_id=actor.tenant_id, patch=patch, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return updated


@router.put("/{case_id}/brief", response_model=CaseRead)
async def api_save_brief(
    case_id: str,
    brief: EpistemicBrief,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await save_epistemic_brief(
        session, case_id=case_id, tenant_id=actor.tenant_id, brief=brief, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return updated


@router.get("/{case_id}/replay", response_model=list[LedgerEntryRead])
async def api_case_replay(
    case_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[LedgerEntryRead]:
    return await list_ledger_entries(session, tenant_id=actor.tenant_id, case_id=case_id, limit=300)
