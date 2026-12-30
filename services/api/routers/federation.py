"""Federation sources, Source Health Judge, SIEM-agnostic sync, HMAC multi-format webhooks, and autonomy controls."""

from __future__ import annotations

import json
import os
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import decrypt_secret, encrypt_secret
from packages.shared.nats_client import SUBJECT_FINDING_INGESTED
from packages.shared.runtime_config import get_bool_setting
from packages.shared.schemas import (
    AutonomyUpdateRequest,
    InstallReadinessRead,
    Role,
    SourceConfigCreate,
    SourceHealthRead,
    SourceKind,
    WebhookSecretRotateRead,
)
from services.api.core.alerting import dispatch_alert_event
from services.api.core.correlation import auto_correlate_findings
from services.api.core.federation import (
    create_or_update_source,
    evaluate_install_readiness,
    list_sources,
    record_source_attempt,
    to_source_health_read,
)
from services.api.core.governance import (
    AutonomyViolationError,
    append_ledger_entry,
    update_source_autonomy,
)
from services.api.core.triage import ingest_finding
from services.api.db.models import SourceModel
from services.api.deps import (
    AuthContext,
    get_current_actor,
    get_tenant_db,
    require_roles,
    set_tenant_rls,
)
from services.connectors.siem_generic import (
    SUPPORTED_FORMATS,
    GenericSiemConnector,
    normalize_siem_record,
    verify_webhook_hmac,
)
from services.connectors.syslog_parser import parse_syslog_batch

router = APIRouter(prefix="/api/v1", tags=["federation"])

WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)
SECRET_ROTATOR_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
)


@router.get("/sources", response_model=list[SourceHealthRead])
async def api_list_sources(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[SourceHealthRead]:
    return await list_sources(session, tenant_id=actor.tenant_id)


@router.post("/sources", response_model=SourceHealthRead, status_code=status.HTTP_201_CREATED)
async def api_create_source(
    payload: SourceConfigCreate,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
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


@router.post("/sources/{source_id}/webhook-secret", response_model=WebhookSecretRotateRead)
async def api_rotate_webhook_secret(
    source_id: str,
    actor: AuthContext = Depends(require_roles(*SECRET_ROTATOR_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> WebhookSecretRotateRead:
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Source not found.")
    raw_secret = secrets.token_urlsafe(32)
    encrypted = encrypt_secret(
        raw_secret,
        tenant_id=actor.tenant_id,
        record_id=source_id,
        field_name="webhook_secret",
    )
    cfg = dict(source.config_json or {})
    cfg["webhook_secret"] = encrypted
    source.config_json = cfg
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="source.webhook_secret_rotated",
        actor=actor.username,
        payload={"source_id": source_id, "algorithm": "HMAC-SHA256"},
    )
    await session.commit()
    return WebhookSecretRotateRead(source_id=source_id, webhook_secret=raw_secret)


@router.post("/sources/{source_id}/sync")
async def api_sync_source(
    source_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Source not found.")
    if not source.enabled:
        raise HTTPException(status_code=400, detail="Source is switched off.")

    if source.kind != SourceKind.GENERIC_SIEM.value:
        await record_source_attempt(session, source=source, succeeded=True, received_data=False)
        return {"source_id": source_id, "ingested": 0, "note": f"Push-mode source ({source.kind}) checked."}

    cfg = source.config_json or {}
    base_url = cfg.get("base_url") or os.getenv("SIEM_BASE_URL", "")
    raw_token = cfg.get("api_token") or os.getenv("SIEM_API_TOKEN") or None
    token = (
        decrypt_secret(raw_token, tenant_id=actor.tenant_id, record_id=source_id, field_name="api_token")
        if raw_token
        else None
    )
    verify_tls = bool(cfg.get("verify_tls", True))
    pull_paths_cfg = cfg.get("pull_paths")
    pull_paths = (
        tuple(p for p in pull_paths_cfg if isinstance(p, str) and p.strip())
        if isinstance(pull_paths_cfg, list) and pull_paths_cfg
        else ("/api/v1/alerts", "/api/v1/incidents")
    )
    connector = GenericSiemConnector(
        base_url=base_url,
        api_token=token,
        verify_tls=verify_tls,
        pull_paths=pull_paths,
    )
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
        raise HTTPException(status_code=502, detail=f"SIEM sync failed: {exc}") from exc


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


async def _ingest_normalized_webhook(
    *,
    session: AsyncSession,
    request: Request,
    source: SourceModel,
    body: dict[str, Any],
    tenant_id: str,
    actor_name: str,
    payload_format: str,
) -> dict[str, Any]:
    try:
        finding_in, detected_format = normalize_siem_record(
            body,
            source_id=source.id,
            tenant_id=tenant_id,
            payload_format=payload_format,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    from services.api.core.evidence_crawler import evaluate_passive_gate

    allowed, gate_reason = await evaluate_passive_gate(session, tenant_id=tenant_id, finding=finding_in)
    if not allowed:
        return {"suppressed": True, "reason": gate_reason, "detected_format": detected_format}
    created = await ingest_finding(session, payload=finding_in, actor=actor_name)
    await record_source_attempt(session, source=source, succeeded=True, received_data=True)
    await request.app.state.nats.publish(
        SUBJECT_FINDING_INGESTED,
        {
            "tenant_id": tenant_id,
            "finding_id": created.id,
            "source_id": source.id,
            "autonomy_tier": source.autonomy_tier,
            "detected_format": detected_format,
            "severity": created.severity.value,
        },
    )
    await request.app.state.nats.publish_ui_event(tenant_id, "finding.ingested", created.id)
    return {"finding": created.model_dump(mode="json"), "detected_format": detected_format}


@router.post("/ingest/webhook/{source_id}", status_code=status.HTTP_201_CREATED)
async def api_ingest_webhook(
    source_id: str,
    request: Request,
    payload_format: str = Query(default="auto", alias="format"),
) -> dict[str, Any]:
    """Dual-mode SIEM-agnostic webhook ingest: HMAC-SHA256 for external SIEMs or JWT analyst/admin for Test Ingest."""
    fmt = payload_format.lower().strip()
    if fmt not in SUPPORTED_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format '{payload_format}'. Use one of {sorted(SUPPORTED_FORMATS)}.",
        )

    auth_hdr = request.headers.get("authorization")
    internal_hdr = request.headers.get("x-agent-internal-token")
    sig_hdr = request.headers.get("x-webhook-signature")
    ts_hdr = request.headers.get("x-webhook-timestamp")
    raw_body = await request.body()

    try:
        body = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")

    if auth_hdr or internal_hdr:
        actor = await get_current_actor(
            authorization=auth_hdr,
            x_internal_token=internal_hdr,
            x_tenant_id=request.headers.get("x-tenant-id"),
        )
        if actor.role not in WRITER_ROLES:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{actor.role}' cannot ingest webhook findings.",
            )
        async with request.app.state.db.session_maker() as session:
            await set_tenant_rls(session, actor.tenant_id)
            try:
                source = await session.get(SourceModel, source_id)
                if source is None or source.tenant_id != actor.tenant_id:
                    raise HTTPException(status_code=404, detail="Webhook source not found.")
                if not source.enabled:
                    raise HTTPException(status_code=400, detail="Source is switched off.")
                return await _ingest_normalized_webhook(
                    session=session,
                    request=request,
                    source=source,
                    body=body,
                    tenant_id=actor.tenant_id,
                    actor_name=f"webhook:{source_id}:{actor.username}",
                    payload_format=fmt,
                )
            finally:
                bind = session.get_bind()
                if bind is not None and bind.dialect.name == "postgresql":
                    await session.execute(text("RESET app.tenant_id"))

    if sig_hdr:
        tenant_id = (request.headers.get("x-tenant-id") or os.getenv("DEFAULT_TENANT_ID", "default-soc")).strip()
        if not tenant_id:
            tenant_id = "default-soc"
        async with request.app.state.db.session_maker() as session:
            await set_tenant_rls(session, tenant_id)
            try:
                source = await session.get(SourceModel, source_id)
                if source is None or source.tenant_id != tenant_id:
                    raise HTTPException(status_code=404, detail="Webhook source not found.")
                if not source.enabled:
                    raise HTTPException(status_code=400, detail="Source is switched off.")
                stored_secret = (source.config_json or {}).get("webhook_secret") or ""
                if not stored_secret:
                    raise HTTPException(
                        status_code=401,
                        detail="Webhook HMAC secret is not configured for this source.",
                    )
                try:
                    plain_secret = decrypt_secret(
                        stored_secret,
                        tenant_id=tenant_id,
                        record_id=source_id,
                        field_name="webhook_secret",
                    )
                    verify_webhook_hmac(raw_body, plain_secret, sig_hdr, ts_hdr)
                except ValueError as exc:
                    raise HTTPException(status_code=401, detail=str(exc)) from exc
                return await _ingest_normalized_webhook(
                    session=session,
                    request=request,
                    source=source,
                    body=body,
                    tenant_id=tenant_id,
                    actor_name=f"webhook-hmac:{source_id}",
                    payload_format=fmt,
                )
            finally:
                bind = session.get_bind()
                if bind is not None and bind.dialect.name == "postgresql":
                    await session.execute(text("RESET app.tenant_id"))

    raise HTTPException(
        status_code=401,
        detail="Authentication required. Provide X-Webhook-Signature (+ X-Webhook-Timestamp) or Bearer token.",
    )


@router.post("/webhooks/{source_id}", status_code=status.HTTP_201_CREATED)
async def api_receive_webhook(
    source_id: str,
    body: dict[str, Any],
    request: Request,
    payload_format: str = Query(default="auto", alias="format"),
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Webhook source not found.")
    if not source.enabled:
        raise HTTPException(status_code=400, detail="Source is switched off.")
    return await _ingest_normalized_webhook(
        session=session,
        request=request,
        source=source,
        body=body,
        tenant_id=actor.tenant_id,
        actor_name=f"webhook:{source_id}",
        payload_format=payload_format,
    )


@router.post("/ingest/syslog/{source_id}", status_code=status.HTTP_201_CREATED)
async def api_ingest_syslog(
    source_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    raw_bytes = await request.body()
    ct = (request.headers.get("content-type") or "").lower()
    if "application/json" in ct:
        try:
            body = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
        if isinstance(body, dict) and isinstance(body.get("lines"), list):
            raw_text = "\n".join(str(x) for x in body["lines"])
        elif isinstance(body, dict) and body.get("raw"):
            raw_text = str(body["raw"])
        else:
            raw_text = json.dumps(body)
    else:
        raw_text = raw_bytes.decode("utf-8", errors="replace")

    source = await session.get(SourceModel, source_id)
    if source is None:
        source = SourceModel(
            id=source_id,
            tenant_id=actor.tenant_id,
            name="LAN Syslog / CEF / LEEF" if source_id == "src-syslog-lan" else source_id,
            kind=SourceKind.WEBHOOK.value,
            enabled=True,
            autonomy_tier="enrich_triage",
            health_state="healthy",
        )
        session.add(source)
        await session.commit()
        await set_tenant_rls(session, actor.tenant_id)
    elif source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=403, detail="Cross-tenant source access forbidden.")

    parsed_items = parse_syslog_batch(
        raw_text, source_id=source_id, tenant_id=actor.tenant_id, max_lines=200
    )
    if not parsed_items:
        raise HTTPException(status_code=400, detail="No valid syslog/CEF/LEEF/NDJSON lines found.")

    from services.api.core.evidence_crawler import evaluate_passive_gate

    ingested_ids: list[str] = []
    crit_titles: list[str] = []
    dropped_noise = 0
    dedup_suppressed = 0
    for item in parsed_items:
        allowed, gate_reason = await evaluate_passive_gate(session, tenant_id=actor.tenant_id, finding=item)
        if not allowed:
            if gate_reason == "dropped_below_min_severity":
                dropped_noise += 1
            else:
                dedup_suppressed += 1
            continue
        finding = await ingest_finding(
            session,
            payload=item,
            actor=f"syslog:{actor.username}",
        )
        ingested_ids.append(finding.id)
        if finding.severity.value == "critical":
            crit_titles.append(finding.title)
        await request.app.state.nats.publish(
            SUBJECT_FINDING_INGESTED,
            {
                "tenant_id": actor.tenant_id,
                "finding_id": finding.id,
                "source_id": source_id,
                "autonomy_tier": source.autonomy_tier,
                "severity": finding.severity.value,
            },
        )
    if not ingested_ids:
        return {
            "source_id": source_id,
            "ingested": 0,
            "dropped_noise": dropped_noise,
            "dedup_suppressed": dedup_suppressed,
            "finding_ids": [],
        }
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "finding.ingested", ingested_ids[-1])
    await record_source_attempt(session, source=source, succeeded=True, received_data=True)

    correlated = None
    if get_bool_setting("auto_case_correlation_enabled", "AUTO_CASE_CORRELATION_ENABLED", True):
        await set_tenant_rls(session, actor.tenant_id)
        correlated = await auto_correlate_findings(session, tenant_id=actor.tenant_id, actor="system:correlator")

    if crit_titles:
        await set_tenant_rls(session, actor.tenant_id)
        await dispatch_alert_event(
            session,
            tenant_id=actor.tenant_id,
            event_type="critical_finding",
            title=f"{len(crit_titles)} critical syslog finding(s)",
            body="; ".join(crit_titles[:3]),
            metadata={"source_id": source_id, "finding_ids": ingested_ids[:5]},
        )

    return {
        "source_id": source_id,
        "parsed": len(parsed_items),
        "ingested": len(ingested_ids),
        "finding_ids": ingested_ids,
        "correlated": correlated,
    }
