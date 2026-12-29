"""Federation sources, Source Health Judge, RastroSOC sync, webhooks, and autonomy controls."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.nats_client import SUBJECT_FINDING_INGESTED
from packages.shared.schemas import (
    AutonomyUpdateRequest,
    FindingCreate,
    InstallReadinessRead,
    SourceConfigCreate,
    SourceHealthRead,
    SourceKind,
)
from services.api.core.federation import (
    create_or_update_source,
    evaluate_install_readiness,
    list_sources,
    record_source_attempt,
    to_source_health_read,
)
from services.api.core.governance import AutonomyViolationError, update_source_autonomy
from services.api.core.triage import ingest_finding
from services.api.db.models import SourceModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db
from services.connectors.rastrosoc import RastroSocConnector, normalize_rastrosoc_record

router = APIRouter(prefix="/api/v1", tags=["federation"])


@router.get("/sources", response_model=list[SourceHealthRead])
async def api_list_sources(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[SourceHealthRead]:
    return await list_sources(session, tenant_id=actor.tenant_id)


@router.post("/sources", response_model=SourceHealthRead, status_code=status.HTTP_201_CREATED)
async def api_create_source(
    payload: SourceConfigCreate,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> SourceHealthRead:
    try:
        return await create_or_update_source(session, tenant_id=actor.tenant_id, payload=payload)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/sources/{source_id}/autonomy", response_model=SourceHealthRead)
async def api_update_autonomy(
    source_id: str,
    req: AutonomyUpdateRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> SourceHealthRead:
    # An internal agent token cannot masquerade as a human actor
    effective_actor_type = "agent" if actor.actor_type != "human" else req.actor_type
    try:
        updated = await update_source_autonomy(
            session,
            source_id=source_id,
            tenant_id=actor.tenant_id,
            target_tier=req.target_tier,
            reason=req.reason,
            actor=actor.username,
            actor_type=effective_actor_type,
            actor_role=actor.role,
        )
        return to_source_health_read(updated)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AutonomyViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/sources/{source_id}/sync")
async def api_sync_source(
    source_id: str,
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Source not found.")
    if not source.enabled:
        raise HTTPException(status_code=400, detail="Source is switched off.")

    if source.kind != SourceKind.RASTROSOC.value:
        await record_source_attempt(session, source=source, succeeded=True, received_data=False)
        return {"source_id": source_id, "ingested": 0, "note": f"Push-mode source ({source.kind}) checked."}

    cfg = source.config_json or {}
    base_url = cfg.get("base_url") or os.getenv("RASTROSOC_BASE_URL", "")
    token = cfg.get("api_token") or os.getenv("RASTROSOC_API_TOKEN") or None
    verify_tls = bool(cfg.get("verify_tls", True))
    connector = RastroSocConnector(base_url=base_url, api_token=token, verify_tls=verify_tls)
    try:
        items = await connector.pull_findings(source_id=source_id, tenant_id=actor.tenant_id)
        ingested_ids: list[str] = []
        for item in items:
            created = await ingest_finding(session, payload=item, actor=f"sync:{source_id}")
            ingested_ids.append(created.id)
            await request.app.state.nats.publish(
                SUBJECT_FINDING_INGESTED,
                {"tenant_id": actor.tenant_id, "finding_id": created.id, "source_id": source_id},
            )
        await record_source_attempt(
            session, source=source, succeeded=True, received_data=bool(ingested_ids)
        )
        if ingested_ids:
            await request.app.state.nats.publish_ui_event(actor.tenant_id, "finding.ingested", ingested_ids[-1])
        return {"source_id": source_id, "ingested": len(ingested_ids), "finding_ids": ingested_ids}
    except Exception as exc:
        await record_source_attempt(session, source=source, succeeded=False, error_message=str(exc))
        raise HTTPException(status_code=502, detail=f"RastroSOC sync failed: {exc}") from exc


@router.get("/integration-health", response_model=list[SourceHealthRead])
async def api_integration_health(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[SourceHealthRead]:
    return await list_sources(session, tenant_id=actor.tenant_id)


@router.get("/install-readiness", response_model=InstallReadinessRead)
async def api_install_readiness(
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> InstallReadinessRead:
    return await evaluate_install_readiness(
        session,
        tenant_id=actor.tenant_id,
        nats_connected=request.app.state.nats.connected,
        bifrost_url=os.getenv("BIFROST_URL", ""),
    )


@router.post("/webhooks/{source_id}", status_code=status.HTTP_201_CREATED)
async def api_receive_webhook(
    source_id: str,
    body: dict[str, Any],
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Webhook source not found.")
    if not source.enabled:
        raise HTTPException(status_code=400, detail="Source is switched off.")

    if source.kind == SourceKind.RASTROSOC.value:
        finding_in = normalize_rastrosoc_record(body, source_id=source_id, tenant_id=actor.tenant_id)
    else:
        finding_in = FindingCreate(
            tenant_id=actor.tenant_id,
            source_id=source_id,
            external_id=str(body["external_id"]) if body.get("external_id") else None,
            title=str(body.get("title") or body.get("alert") or "Webhook Alert"),
            description=str(body.get("description") or ""),
            severity=body.get("severity", "medium"),
            entity_host=str(body.get("entity_host") or body.get("host") or ""),
            entity_ip=str(body.get("entity_ip") or body.get("ip") or ""),
            entity_user=str(body.get("entity_user") or body.get("user") or ""),
            mitre_techniques=list(body.get("mitre_techniques") or []),
            iocs=list(body.get("iocs") or []),
            raw_payload=body,
        )

    created = await ingest_finding(session, payload=finding_in, actor=f"webhook:{source_id}")
    await record_source_attempt(session, source=source, succeeded=True, received_data=True)
    await request.app.state.nats.publish(
        SUBJECT_FINDING_INGESTED,
        {
            "tenant_id": actor.tenant_id,
            "finding_id": created.id,
            "source_id": source_id,
            "autonomy_tier": source.autonomy_tier,
        },
    )
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "finding.ingested", created.id)
    return {"finding": created.model_dump(mode="json")}
