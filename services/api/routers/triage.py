"""Findings ingestion and Human-First Device Triage routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.nats_client import SUBJECT_FINDING_INGESTED
from packages.shared.schemas import DeviceTriageRow, FindingCreate, FindingRead, Role, TriageActionRequest
from services.api.core.triage import apply_triage_action, build_device_triage, ingest_finding, list_findings
from services.api.db.models import SourceModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["triage"])
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


@router.get("/findings", response_model=list[FindingRead])
async def api_list_findings(
    limit: int = Query(default=100, ge=1, le=500),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[FindingRead]:
    return await list_findings(session, tenant_id=actor.tenant_id, limit=limit)


@router.post("/findings", response_model=FindingRead, status_code=status.HTTP_201_CREATED)
async def api_create_finding(
    payload: FindingCreate,
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> FindingRead:
    source = await session.get(SourceModel, payload.source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail=f"Source '{payload.source_id}' not found.")
    payload = payload.model_copy(update={"tenant_id": actor.tenant_id})
    created = await ingest_finding(session, payload=payload, actor=actor.username)
    await request.app.state.nats.publish(
        SUBJECT_FINDING_INGESTED,
        {
            "tenant_id": actor.tenant_id,
            "finding_id": created.id,
            "source_id": payload.source_id,
            "autonomy_tier": source.autonomy_tier,
        },
    )
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "finding.ingested", created.id)
    return created


@router.get("/triage/devices", response_model=list[DeviceTriageRow])
async def api_triage_devices(
    bucket: str | None = Query(default=None),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[DeviceTriageRow]:
    return await build_device_triage(session, tenant_id=actor.tenant_id, bucket_filter=bucket)


@router.get("/triage/queue", response_model=list[FindingRead])
async def api_triage_queue(
    limit: int = Query(default=60, ge=1, le=300),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[FindingRead]:
    rows = await list_findings(session, tenant_id=actor.tenant_id, limit=limit)
    return sorted(rows, key=lambda r: r.risk_score, reverse=True)


@router.post("/triage/actions")
async def api_triage_action(
    req: TriageActionRequest,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    result = await apply_triage_action(session, tenant_id=actor.tenant_id, req=req, actor=actor.username)
    await request.app.state.nats.publish_ui_event(
        actor.tenant_id, "case.updated", result.get("case_id") or req.entity_key
    )
    return result
