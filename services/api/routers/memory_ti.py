"""System of Learning (verdict memory) and Retrospective Threat Intel Re-Sweep routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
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
from services.api.core.enrichment import (
    enrich_ioc,
    list_enrichment_history,
    sync_public_ti_feed,
)
from services.api.core.memory import recall_verdicts, store_verdict_memory
from services.api.core.stix_taxii import (
    create_taxii_feed,
    delete_taxii_feed,
    export_stix_bundle,
    ingest_stix_bundle,
    list_taxii_feeds,
    sync_cisa_kev_feed,
    sync_taxii_feed,
)
from services.api.core.threat_intel import (
    add_ioc,
    delete_ioc,
    list_iocs,
    list_resweep_matches,
    run_retrospective_resweep,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles


class TaxiiFeedCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    discovery_url: str = Field(min_length=8, max_length=1000)
    api_root: str = Field(default="", max_length=1000)
    collection_id: str = Field(default="", max_length=180)
    auth_type: str = Field(default="none", max_length=32)
    api_key: str = Field(default="", max_length=2000)
    enabled: bool = True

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
    q: str | None = Query(default=None, max_length=200),
    source: str | None = Query(default=None, max_length=100),
    ioc_type: str | None = Query(default=None, max_length=20),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[IOCItemRead]:
    return await list_iocs(session, tenant_id=actor.tenant_id, q=q, source=source, ioc_type=ioc_type)


@router.delete("/threat-intel/iocs/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_ioc(
    ioc_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_ioc(session, tenant_id=actor.tenant_id, ioc_id=ioc_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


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


@router.post("/threat-intel/stix/bundle", status_code=status.HTTP_201_CREATED)
async def api_ingest_stix_bundle(
    payload: dict[str, Any],
    request: Request,
    source_label: str = Query(default="stix2.1", max_length=60),
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        result = await ingest_stix_bundle(
            session,
            tenant_id=actor.tenant_id,
            bundle=payload,
            actor=actor.username,
            source_label=source_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if result["ingested"] > 0:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", "stix-bundle")
    return result


@router.get("/threat-intel/stix/export")
async def api_export_stix_bundle(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    return await export_stix_bundle(session, tenant_id=actor.tenant_id)


@router.get("/threat-intel/taxii/feeds")
async def api_list_taxii_feeds(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_taxii_feeds(session, tenant_id=actor.tenant_id)


@router.post("/threat-intel/taxii/feeds", status_code=status.HTTP_201_CREATED)
async def api_create_taxii_feed(
    payload: TaxiiFeedCreateRequest,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await create_taxii_feed(
            session,
            tenant_id=actor.tenant_id,
            name=payload.name,
            discovery_url=payload.discovery_url,
            api_root=payload.api_root,
            collection_id=payload.collection_id,
            auth_type=payload.auth_type,
            api_key=payload.api_key,
            enabled=payload.enabled,
            actor=actor.username,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/threat-intel/taxii/feeds/{feed_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_taxii_feed(
    feed_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_taxii_feed(session, tenant_id=actor.tenant_id, feed_id=feed_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/threat-intel/taxii/feeds/{feed_id}/sync")
async def api_sync_taxii_feed(
    feed_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        result = await sync_taxii_feed(
            session, tenant_id=actor.tenant_id, feed_id=feed_id, actor=actor.username, limit=limit
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"TAXII sync failed: {exc}") from exc
    if result.get("ingested", 0) > 0:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", feed_id)
    return result


@router.post("/threat-intel/feeds/cisa-kev/sync")
async def api_sync_cisa_kev(
    request: Request,
    limit: int = Query(default=25, ge=0, le=5000),
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        result = await sync_cisa_kev_feed(
            session, tenant_id=actor.tenant_id, actor=actor.username, limit=limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"CISA KEV sync failed: {exc}") from exc
    if result.get("ingested", 0) > 0:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", "cisa-kev")
    return result


class PublicTiSyncRequest(BaseModel):
    feed: str = "feodo"
    limit: int = 50


class IocEnrichRequest(BaseModel):
    ioc_type: str = "ip"
    value: str
    force_refresh: bool = False


@router.post("/threat-intel/feeds/public/sync")
async def api_sync_public_ti_feed(
    payload: PublicTiSyncRequest,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        result = await sync_public_ti_feed(
            session,
            tenant_id=actor.tenant_id,
            feed_kind=payload.feed,
            actor=actor.username,
            limit=payload.limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Public TI sync failed: {exc}") from exc
    if result.get("ingested", 0) > 0:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "ti.resweep", payload.feed)
    return result


@router.post("/threat-intel/enrich")
async def api_enrich_ioc(
    payload: IocEnrichRequest,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await enrich_ioc(
            session,
            tenant_id=actor.tenant_id,
            ioc_type=payload.ioc_type,
            value=payload.value,
            actor=actor.username,
            force_refresh=payload.force_refresh,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/threat-intel/enrich/history")
async def api_enrichment_history(
    limit: int = Query(default=50, ge=1, le=200),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_enrichment_history(session, tenant_id=actor.tenant_id, limit=limit)
