"""System of Learning (verdict memory) and Retrospective Threat Intel Re-Sweep routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.nats_client import SUBJECT_TI_RESWEEP
from packages.shared.schemas import (
    IOCItemCreate,
    IOCItemRead,
    Role,
    TIResweepMatchRead,
    TIResweepResult,
    VerdictMemoryCreate,
    VerdictMemoryMatch,
)
from services.api.core.memory import recall_verdicts, store_verdict_memory
from services.api.core.threat_intel import add_ioc, list_iocs, list_resweep_matches, run_retrospective_resweep
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["learning-and-intel"])
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


@router.post("/memory/verdicts", response_model=VerdictMemoryMatch, status_code=status.HTTP_201_CREATED)
async def api_store_verdict(
    payload: VerdictMemoryCreate,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> VerdictMemoryMatch:
    return await store_verdict_memory(session, tenant_id=actor.tenant_id, payload=payload, actor=actor.username)


@router.get("/memory/recall", response_model=list[VerdictMemoryMatch])
async def api_recall_verdicts(
    q: str = Query(min_length=1),
    top_k: int = Query(default=5, ge=1, le=20),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[VerdictMemoryMatch]:
    return await recall_verdicts(session, tenant_id=actor.tenant_id, query=q, top_k=top_k)


@router.get("/threat-intel/iocs", response_model=list[IOCItemRead])
async def api_list_iocs(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[IOCItemRead]:
    return await list_iocs(session, tenant_id=actor.tenant_id)


@router.post("/threat-intel/iocs", status_code=status.HTTP_201_CREATED)
async def api_add_ioc(
    payload: IOCItemCreate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    ioc, resweep = await add_ioc(session, tenant_id=actor.tenant_id, payload=payload, actor=actor.username)
    await request.app.state.nats.publish(
        SUBJECT_TI_RESWEEP,
        {"tenant_id": actor.tenant_id, "ioc_id": ioc.id, "value": ioc.value},
    )
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", ioc.id)
    return {
        "ioc": ioc.model_dump(mode="json"),
        "resweep": resweep.model_dump(mode="json") if resweep else None,
    }


@router.post("/threat-intel/resweep", response_model=TIResweepResult)
async def api_run_resweep(
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> TIResweepResult:
    result = await run_retrospective_resweep(session, tenant_id=actor.tenant_id, actor=actor.username)
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", "manual")
    return result


@router.get("/threat-intel/resweep/matches", response_model=list[TIResweepMatchRead])
async def api_list_resweep_matches(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[TIResweepMatchRead]:
    return await list_resweep_matches(session, tenant_id=actor.tenant_id)
