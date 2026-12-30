"""Federation sources, Source Health Judge, SIEM-agnostic sync, HMAC multi-format webhooks, and autonomy controls."""

from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select, text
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
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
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
from services.api.db.models import (
    EventStreamStateModel,
    IntegrationModel,
    SourceModel,
    WebhookDeliveryModel,
)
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


def _remote_ip(request: Request) -> str:
    fwd = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if fwd:
        return fwd[:64]
    return str(request.client.host if request.client else "")[:64]


def _sanitize_preview(payload: Any) -> dict[str, Any]:
    if isinstance(payload, dict):
        preview = dict(list(payload.items())[:20])
    elif isinstance(payload, list):
        preview = {"batch_count": len(payload), "sample": payload[0] if payload else None}
    else:
        preview = {"raw": str(payload)[:500]}
    raw = json.dumps(preview, default=str)
    if len(raw) > 2000:
        return {"truncated": True, "preview": raw[:2000]}
    return json.loads(raw)


async def _record_webhook_delivery(
    request: Request,
    *,
    tenant_id: str,
    source_id: str,
    auth_mode: str,
    http_status: int,
    outcome: str,
    detected_format: str = "generic",
    finding_id: str | None = None,
    error_detail: str = "",
    payload: Any = None,
) -> None:
    try:
        async with request.app.state.db.session_maker() as log_session:
            await set_tenant_rls(log_session, tenant_id)
            log_session.add(
                WebhookDeliveryModel(
                    id=f"whd-{uuid.uuid4().hex[:16]}",
                    tenant_id=tenant_id,
                    source_id=source_id[:64],
                    auth_mode=auth_mode[:32],
                    http_status=http_status,
                    outcome=outcome[:32],
                    detected_format=detected_format[:32],
                    remote_ip=_remote_ip(request),
                    finding_id=finding_id,
                    error_detail=error_detail[:500],
                    payload_preview_json=_sanitize_preview(payload) if payload is not None else {},
                    created_at=utc_now(),
                )
            )
            await log_session.commit()
    except Exception:
        pass


def _decrypt_source_ingest_token(source: SourceModel, tenant_id: str) -> str:
    raw = (source.config_json or {}).get("ingest_token") or ""
    if not raw:
        return ""
    return decrypt_secret(raw, tenant_id=tenant_id, record_id=source.id, field_name="ingest_token")


def _extract_basic_candidate(auth_hdr: str) -> tuple[str, str]:
    try:
        raw = base64.b64decode(auth_hdr.split(" ", 1)[1].strip()).decode("utf-8")
        if ":" in raw:
            u, p = raw.split(":", 1)
            return u.strip(), p.strip()
        return raw.strip(), ""
    except Exception:
        return "", ""


@router.post("/sources/{source_id}/ingest-token")
async def api_rotate_ingest_token(
    source_id: str,
    actor: AuthContext = Depends(require_roles(*SECRET_ROTATOR_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    """Generate/rotate a static ingest token for ExtraHop, CrowdStrike, firewalls, or secret URI-path webhooks."""
    source = await session.get(SourceModel, source_id)
    if source is None:
        source = SourceModel(
            id=source_id,
            tenant_id=actor.tenant_id,
            name="HTTPS Webhook Ingest" if source_id == "src-webhook-lan" else source_id,
            kind=SourceKind.WEBHOOK.value,
            enabled=True,
            autonomy_tier="enrich_triage",
            health_state="no_attempt_yet",
            config_json={},
        )
        session.add(source)
        await session.flush()
    elif source.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=403, detail="Cross-tenant source access forbidden.")

    raw_token = f"asoc_wh_{secrets.token_urlsafe(24)}"
    encrypted = encrypt_secret(
        raw_token,
        tenant_id=actor.tenant_id,
        record_id=source_id,
        field_name="ingest_token",
    )
    cfg = dict(source.config_json or {})
    cfg["ingest_token"] = encrypted
    source.config_json = cfg
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="source.ingest_token_rotated",
        actor=actor.username,
        payload={"source_id": source_id, "auth_modes": ["uri_path", "api_key", "bearer", "basic"]},
    )
    await session.commit()
    return {
        "source_id": source_id,
        "tenant_id": actor.tenant_id,
        "ingest_token": raw_token,
        "hook_path": f"/api/v1/ingest/hook/{source_id}/{raw_token}",
        "webhook_path": f"/api/v1/ingest/webhook/{source_id}",
    }


@router.get("/webhooks/deliveries")
async def api_list_webhook_deliveries(
    limit: int = Query(default=50, ge=1, le=200),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(WebhookDeliveryModel)
            .where(WebhookDeliveryModel.tenant_id == actor.tenant_id)
            .order_by(desc(WebhookDeliveryModel.created_at))
            .limit(limit)
        )
    ).scalars().all()
    return [
        {
            "id": r.id,
            "source_id": r.source_id,
            "auth_mode": r.auth_mode,
            "http_status": r.http_status,
            "outcome": r.outcome,
            "detected_format": r.detected_format,
            "remote_ip": r.remote_ip,
            "finding_id": r.finding_id,
            "error_detail": r.error_detail,
            "payload_preview": r.payload_preview_json or {},
            "created_at_wib": format_wib(r.created_at),
        }
        for r in rows
    ]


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


async def _ingest_webhook_payload(
    *,
    session: AsyncSession,
    request: Request,
    source: SourceModel,
    parsed: dict[str, Any] | list[Any],
    tenant_id: str,
    actor_name: str,
    auth_mode: str,
    payload_format: str,
) -> dict[str, Any]:
    items = [parsed] if isinstance(parsed, dict) else [x for x in parsed if isinstance(x, dict)]
    if not items:
        await _record_webhook_delivery(
            request,
            tenant_id=tenant_id,
            source_id=source.id,
            auth_mode=auth_mode,
            http_status=400,
            outcome="rejected",
            error_detail="Webhook JSON array contained no event objects.",
            payload=parsed,
        )
        raise HTTPException(status_code=400, detail="Webhook JSON array must contain objects.")

    if isinstance(parsed, dict):
        res = await _ingest_normalized_webhook(
            session=session,
            request=request,
            source=source,
            body=items[0],
            tenant_id=tenant_id,
            actor_name=actor_name,
            payload_format=payload_format,
        )
        is_suppressed = bool(res.get("suppressed"))
        await _record_webhook_delivery(
            request,
            tenant_id=tenant_id,
            source_id=source.id,
            auth_mode=auth_mode,
            http_status=201,
            outcome="suppressed" if is_suppressed else "ingested",
            detected_format=str(res.get("detected_format") or "generic"),
            finding_id=(res.get("finding") or {}).get("id"),
            error_detail=str(res.get("reason") or ""),
            payload=items[0],
        )
        return res

    ingested_ids: list[str] = []
    suppressed_count = 0
    last_fmt = "generic"
    for item in items[:50]:
        res = await _ingest_normalized_webhook(
            session=session,
            request=request,
            source=source,
            body=item,
            tenant_id=tenant_id,
            actor_name=actor_name,
            payload_format=payload_format,
        )
        last_fmt = str(res.get("detected_format") or "generic")
        if res.get("suppressed"):
            suppressed_count += 1
        elif (res.get("finding") or {}).get("id"):
            ingested_ids.append(res["finding"]["id"])
    await _record_webhook_delivery(
        request,
        tenant_id=tenant_id,
        source_id=source.id,
        auth_mode=auth_mode,
        http_status=201,
        outcome="ingested" if ingested_ids else "suppressed",
        detected_format=last_fmt,
        finding_id=ingested_ids[-1] if ingested_ids else None,
        error_detail=f"batch={len(items)} ingested={len(ingested_ids)} suppressed={suppressed_count}",
        payload=parsed,
    )
    return {
        "batch": True,
        "ingested": len(ingested_ids),
        "suppressed": suppressed_count,
        "finding_ids": ingested_ids,
        "detected_format": last_fmt,
    }


@router.post("/ingest/hook/{source_id}/{ingest_token}", status_code=status.HTTP_201_CREATED)
async def api_ingest_hook_by_path(
    source_id: str,
    ingest_token: str,
    request: Request,
    payload_format: str = Query(default="auto", alias="format"),
) -> dict[str, Any]:
    """Secret URI-path webhook ingest (zero custom headers required; ideal for ExtraHop & CrowdStrike)."""
    fmt = payload_format.lower().strip()
    if fmt not in SUPPORTED_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format '{payload_format}'. Use one of {sorted(SUPPORTED_FORMATS)}.",
        )
    tenant_id = (request.headers.get("x-tenant-id") or os.getenv("DEFAULT_TENANT_ID", "default-soc")).strip() or "default-soc"
    raw_body = await request.body()
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        await _record_webhook_delivery(
            request,
            tenant_id=tenant_id,
            source_id=source_id,
            auth_mode="uri_path",
            http_status=400,
            outcome="rejected",
            error_detail="Invalid JSON webhook payload.",
            payload=raw_body.decode("utf-8", errors="replace")[:500],
        )
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.") from exc
    if not isinstance(parsed, (dict, list)):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object or array.")

    async with request.app.state.db.session_maker() as session:
        await set_tenant_rls(session, tenant_id)
        try:
            source = await session.get(SourceModel, source_id)
            if source is None or source.tenant_id != tenant_id:
                await _record_webhook_delivery(
                    request,
                    tenant_id=tenant_id,
                    source_id=source_id,
                    auth_mode="uri_path",
                    http_status=404,
                    outcome="rejected",
                    error_detail="Webhook source not found.",
                    payload=parsed,
                )
                raise HTTPException(status_code=404, detail="Webhook source not found.")
            if not source.enabled:
                raise HTTPException(status_code=400, detail="Source is switched off.")
            expected = _decrypt_source_ingest_token(source, tenant_id)
            if not expected or not hmac.compare_digest(ingest_token, expected):
                await _record_webhook_delivery(
                    request,
                    tenant_id=tenant_id,
                    source_id=source_id,
                    auth_mode="uri_path",
                    http_status=401,
                    outcome="rejected",
                    error_detail="Invalid or unconfigured ingest token in URI path.",
                    payload=parsed,
                )
                raise HTTPException(status_code=401, detail="Invalid ingest token.")
            return await _ingest_webhook_payload(
                session=session,
                request=request,
                source=source,
                parsed=parsed,
                tenant_id=tenant_id,
                actor_name=f"webhook-uri:{source_id}",
                auth_mode="uri_path",
                payload_format=fmt,
            )
        finally:
            bind = session.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                await session.execute(text("RESET app.tenant_id"))


@router.post("/ingest/webhook/{source_id}", status_code=status.HTTP_201_CREATED)
async def api_ingest_webhook(
    source_id: str,
    request: Request,
    payload_format: str = Query(default="auto", alias="format"),
) -> dict[str, Any]:
    """Multi-mode SIEM-agnostic webhook ingest: X-API-Key, Bearer ingest token, Basic, HMAC-SHA256, or User JWT."""
    fmt = payload_format.lower().strip()
    if fmt not in SUPPORTED_FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format '{payload_format}'. Use one of {sorted(SUPPORTED_FORMATS)}.",
        )

    auth_hdr = request.headers.get("authorization") or ""
    internal_hdr = request.headers.get("x-agent-internal-token") or ""
    api_key_hdr = (request.headers.get("x-api-key") or request.headers.get("x-ingest-token") or "").strip()
    sig_hdr = request.headers.get("x-webhook-signature") or ""
    ts_hdr = request.headers.get("x-webhook-timestamp")
    tenant_id = (request.headers.get("x-tenant-id") or os.getenv("DEFAULT_TENANT_ID", "default-soc")).strip() or "default-soc"
    raw_body = await request.body()

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        await _record_webhook_delivery(
            request,
            tenant_id=tenant_id,
            source_id=source_id,
            auth_mode="unknown",
            http_status=400,
            outcome="rejected",
            error_detail="Invalid JSON webhook payload.",
            payload=raw_body.decode("utf-8", errors="replace")[:500],
        )
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.") from exc
    if not isinstance(parsed, (dict, list)):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object or array.")

    # Modes 1, 2, 3: Static ingest token (X-API-Key / X-Ingest-Token / Bearer asoc_wh_... / Basic Auth)
    bearer_val = auth_hdr.split(" ", 1)[1].strip() if auth_hdr.lower().startswith("bearer ") else ""
    is_static_bearer = bearer_val.startswith("asoc_wh_")
    is_basic = auth_hdr.lower().startswith("basic ")
    if api_key_hdr or is_static_bearer or is_basic:
        mode = "api_key" if api_key_hdr else ("bearer_token" if is_static_bearer else "basic")
        async with request.app.state.db.session_maker() as session:
            await set_tenant_rls(session, tenant_id)
            try:
                source = await session.get(SourceModel, source_id)
                if source is None or source.tenant_id != tenant_id:
                    await _record_webhook_delivery(
                        request,
                        tenant_id=tenant_id,
                        source_id=source_id,
                        auth_mode=mode,
                        http_status=404,
                        outcome="rejected",
                        error_detail="Webhook source not found.",
                        payload=parsed,
                    )
                    raise HTTPException(status_code=404, detail="Webhook source not found.")
                if not source.enabled:
                    raise HTTPException(status_code=400, detail="Source is switched off.")
                expected = _decrypt_source_ingest_token(source, tenant_id)
                matched = False
                if expected:
                    if api_key_hdr:
                        matched = hmac.compare_digest(api_key_hdr, expected)
                    elif is_static_bearer:
                        matched = hmac.compare_digest(bearer_val, expected)
                    elif is_basic:
                        u, p = _extract_basic_candidate(auth_hdr)
                        matched = hmac.compare_digest(p, expected) or hmac.compare_digest(u, expected)
                if not matched:
                    await _record_webhook_delivery(
                        request,
                        tenant_id=tenant_id,
                        source_id=source_id,
                        auth_mode=mode,
                        http_status=401,
                        outcome="rejected",
                        error_detail=f"Invalid or unconfigured {mode} credential.",
                        payload=parsed,
                    )
                    raise HTTPException(status_code=401, detail="Invalid webhook credential.")
                return await _ingest_webhook_payload(
                    session=session,
                    request=request,
                    source=source,
                    parsed=parsed,
                    tenant_id=tenant_id,
                    actor_name=f"webhook-{mode}:{source_id}",
                    auth_mode=mode,
                    payload_format=fmt,
                )
            finally:
                bind = session.get_bind()
                if bind is not None and bind.dialect.name == "postgresql":
                    await session.execute(text("RESET app.tenant_id"))

    # Mode 4: User JWT or internal agent token
    if auth_hdr or internal_hdr:
        actor = await get_current_actor(
            authorization=auth_hdr or None,
            x_internal_token=internal_hdr or None,
            x_tenant_id=request.headers.get("x-tenant-id"),
        )
        if actor.role not in WRITER_ROLES:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{actor.role}' cannot ingest webhook findings.",
            )
        auth_mode = "internal_token" if internal_hdr else "jwt"
        async with request.app.state.db.session_maker() as session:
            await set_tenant_rls(session, actor.tenant_id)
            try:
                source = await session.get(SourceModel, source_id)
                if source is None or source.tenant_id != actor.tenant_id:
                    raise HTTPException(status_code=404, detail="Webhook source not found.")
                if not source.enabled:
                    raise HTTPException(status_code=400, detail="Source is switched off.")
                return await _ingest_webhook_payload(
                    session=session,
                    request=request,
                    source=source,
                    parsed=parsed,
                    tenant_id=actor.tenant_id,
                    actor_name=f"webhook:{source_id}:{actor.username}",
                    auth_mode=auth_mode,
                    payload_format=fmt,
                )
            finally:
                bind = session.get_bind()
                if bind is not None and bind.dialect.name == "postgresql":
                    await session.execute(text("RESET app.tenant_id"))

    # Mode 5: Custom HMAC-SHA256
    if sig_hdr:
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
                    await _record_webhook_delivery(
                        request,
                        tenant_id=tenant_id,
                        source_id=source_id,
                        auth_mode="hmac",
                        http_status=401,
                        outcome="rejected",
                        error_detail="Webhook HMAC secret is not configured for this source.",
                        payload=parsed,
                    )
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
                    await _record_webhook_delivery(
                        request,
                        tenant_id=tenant_id,
                        source_id=source_id,
                        auth_mode="hmac",
                        http_status=401,
                        outcome="rejected",
                        error_detail=str(exc),
                        payload=parsed,
                    )
                    raise HTTPException(status_code=401, detail=str(exc)) from exc
                return await _ingest_webhook_payload(
                    session=session,
                    request=request,
                    source=source,
                    parsed=parsed,
                    tenant_id=tenant_id,
                    actor_name=f"webhook-hmac:{source_id}",
                    auth_mode="hmac",
                    payload_format=fmt,
                )
            finally:
                bind = session.get_bind()
                if bind is not None and bind.dialect.name == "postgresql":
                    await session.execute(text("RESET app.tenant_id"))

    await _record_webhook_delivery(
        request,
        tenant_id=tenant_id,
        source_id=source_id,
        auth_mode="none",
        http_status=401,
        outcome="rejected",
        error_detail="No webhook auth header provided (use URI-path hook, X-API-Key, Bearer, Basic, or HMAC).",
        payload=parsed,
    )
    raise HTTPException(
        status_code=401,
        detail="Authentication required. Provide X-API-Key, Bearer token, Basic auth, X-Webhook-Signature, or use /api/v1/ingest/hook/<source_id>/<token>.",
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


class StreamToggleRequest(BaseModel):
    enabled: bool


class StreamCheckpointRequest(BaseModel):
    status: str = Field(default="connected", max_length=32)
    last_offset: int | None = Field(default=None, ge=0)
    events_received_delta: int = Field(default=0, ge=0)
    detections_ingested_delta: int = Field(default=0, ge=0)
    last_error: str = Field(default="", max_length=500)


@router.get("/streams/status")
async def api_list_stream_statuses(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    """List outbound real-time Event Stream candidates (CrowdStrike Falcon) and live checkpoint status."""
    integrations = (
        await session.execute(
            select(IntegrationModel).where(
                IntegrationModel.tenant_id == actor.tenant_id,
                IntegrationModel.base_id == "crowdstrike-api",
            )
        )
    ).scalars().all()
    states = {
        s.integration_id: s
        for s in (
            await session.execute(
                select(EventStreamStateModel).where(EventStreamStateModel.tenant_id == actor.tenant_id)
            )
        ).scalars().all()
    }
    items: list[dict[str, Any]] = []
    for row in integrations:
        st = states.get(row.id)
        cfg = dict(row.config_json or {})
        sec = dict(row.secrets_json or {})
        has_creds = bool(sec.get("client_secret") and (sec.get("client_id") or cfg.get("client_id")))
        items.append(
            {
                "integration_id": row.id,
                "name": row.name,
                "adapter_id": row.base_id or row.id,
                "base_url": str(cfg.get("base_url") or cfg.get("url") or "https://api.crowdstrike.com"),
                "credentials_ready": has_creds,
                "enabled": bool(st.enabled) if st else False,
                "status": st.status if st else "stopped",
                "last_offset": int(st.last_offset) if st else 0,
                "events_received": int(st.events_received) if st else 0,
                "detections_ingested": int(st.detections_ingested) if st else 0,
                "last_error": st.last_error if st else "",
                "last_event_at_wib": format_wib(st.last_event_at) if (st and st.last_event_at) else NOT_RECORDED,
                "updated_at_wib": format_wib(st.updated_at) if st else NOT_RECORDED,
            }
        )
    return items


@router.post("/streams/{integration_id}/toggle")
async def api_toggle_event_stream(
    integration_id: str,
    payload: StreamToggleRequest,
    actor: AuthContext = Depends(require_roles(*SECRET_ROTATOR_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    """Start or stop an outbound real-time CrowdStrike Event Stream consumer."""
    row = await session.get(IntegrationModel, (actor.tenant_id, integration_id))
    if row is None:
        raise HTTPException(status_code=404, detail=f"Integration '{integration_id}' not found.")
    if (row.base_id or row.id).lower() != "crowdstrike-api":
        raise HTTPException(status_code=400, detail="Only crowdstrike-api integrations support Event Streams v2.")

    st = (
        await session.execute(
            select(EventStreamStateModel).where(
                EventStreamStateModel.tenant_id == actor.tenant_id,
                EventStreamStateModel.integration_id == integration_id,
            )
        )
    ).scalar_one_or_none()
    now = utc_now()
    if st is None:
        st = EventStreamStateModel(
            id=f"stm-{uuid.uuid4().hex[:12]}",
            tenant_id=actor.tenant_id,
            integration_id=integration_id,
            adapter_id=row.base_id or "crowdstrike-api",
            enabled=payload.enabled,
            status="starting" if payload.enabled else "stopped",
            last_offset=0,
            events_received=0,
            detections_ingested=0,
            last_error="",
            updated_at=now,
        )
        session.add(st)
    else:
        st.enabled = payload.enabled
        st.status = "starting" if payload.enabled else "stopped"
        if payload.enabled:
            st.last_error = ""
        st.updated_at = now

    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="stream.toggled",
        actor=actor.username,
        payload={"integration_id": integration_id, "enabled": payload.enabled},
    )
    await session.commit()
    return {
        "integration_id": integration_id,
        "enabled": st.enabled,
        "status": st.status,
        "last_offset": int(st.last_offset),
        "updated_at_wib": format_wib(st.updated_at),
    }


@router.get("/streams/runtime-targets")
async def api_list_stream_runtime_targets(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    """Internal-token-only endpoint returning enabled Event Streams with decrypted OAuth2 credentials."""
    if actor.actor_type != "agent":
        raise HTTPException(status_code=403, detail="Internal agent runtime token required.")

    states = (
        await session.execute(
            select(EventStreamStateModel).where(
                EventStreamStateModel.tenant_id == actor.tenant_id,
                EventStreamStateModel.enabled.is_(True),
            )
        )
    ).scalars().all()
    targets: list[dict[str, Any]] = []
    for st in states:
        row = await session.get(IntegrationModel, (actor.tenant_id, st.integration_id))
        if row is None or not row.enabled:
            continue
        cfg = dict(row.config_json or {})
        sec = dict(row.secrets_json or {})
        client_id = str(
            decrypt_secret(
                str(sec["client_id"]),
                tenant_id=actor.tenant_id,
                record_id=row.id,
                field_name="client_id",
            )
            if sec.get("client_id")
            else cfg.get("client_id") or ""
        ).strip()
        client_secret = str(
            decrypt_secret(
                str(sec["client_secret"]),
                tenant_id=actor.tenant_id,
                record_id=row.id,
                field_name="client_secret",
            )
            if sec.get("client_secret")
            else ""
        ).strip()
        if not client_id or not client_secret:
            continue
        targets.append(
            {
                "tenant_id": actor.tenant_id,
                "integration_id": row.id,
                "adapter_id": st.adapter_id,
                "source_id": f"src-stream-{row.id}"[:64],
                "base_url": str(cfg.get("base_url") or cfg.get("url") or "https://api.crowdstrike.com").rstrip("/"),
                "client_id": client_id,
                "client_secret": client_secret,
                "verify_tls": bool(cfg.get("verify_tls", True)),
                "last_offset": int(st.last_offset),
            }
        )
    return targets


@router.post("/streams/{integration_id}/checkpoint")
async def api_update_stream_checkpoint(
    integration_id: str,
    payload: StreamCheckpointRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    """Internal-token-only endpoint updating offset checkpoint and health telemetry for an Event Stream."""
    if actor.actor_type != "agent":
        raise HTTPException(status_code=403, detail="Internal agent runtime token required.")

    st = (
        await session.execute(
            select(EventStreamStateModel).where(
                EventStreamStateModel.tenant_id == actor.tenant_id,
                EventStreamStateModel.integration_id == integration_id,
            )
        )
    ).scalar_one_or_none()
    if st is None:
        raise HTTPException(status_code=404, detail="Event stream state not found.")

    now = utc_now()
    st.status = payload.status
    if payload.last_offset is not None and payload.last_offset > st.last_offset:
        st.last_offset = payload.last_offset
    st.events_received += payload.events_received_delta
    st.detections_ingested += payload.detections_ingested_delta
    st.last_error = payload.last_error
    if payload.events_received_delta > 0:
        st.last_event_at = now
    st.updated_at = now
    await session.commit()
    return {
        "integration_id": integration_id,
        "status": st.status,
        "last_offset": int(st.last_offset),
        "events_received": int(st.events_received),
        "detections_ingested": int(st.detections_ingested),
    }
