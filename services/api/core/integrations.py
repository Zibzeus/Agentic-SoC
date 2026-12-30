"""Integrations Hub, secret redaction, mcpServers JSON import, SSRF-safe testing, and AI provider config."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import active_key_id, decrypt_secret, encrypt_secret, needs_rotation
from packages.shared.schemas import (
    AIProviderConfigRead,
    AIProviderSaveRequest,
    IntegrationRead,
    IntegrationSaveRequest,
    IntegrationTestResult,
    SourceConfigCreate,
    SourceHealthState,
    SourceKind,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.bifrost_sync import sync_providers_to_bifrost
from services.api.core.federation import create_or_update_source
from services.api.core.governance import append_ledger_entry
from services.api.core.stix_taxii import validate_ti_url
from services.api.core.triage import ingest_finding
from services.api.db.models import AIProviderConfigModel, FindingModel, IntegrationModel, UserModel
from services.connectors.pull_adapters import (
    CONTAINMENT_ADAPTER_IDS,
    PULL_ADAPTER_IDS,
    pull_connector_findings,
    test_connector_connection,
)
from services.mcp_runner.main import (
    RemoteMcpRequest,
    StdioMcpRequest,
    _assert_egress_allowed,
    execute_remote_mcp,
    execute_stdio_mcp,
)

SECRET_FIELD_HINTS = (
    "token",
    "password",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "credentials",
    "client_secret",
)
VALID_INTEGRATION_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")
SNAPSHOT_PATH = Path(__file__).resolve().parents[3] / "tools" / "mcp" / "frozen_tools.snapshot.json"
_MCP_OAUTH_CACHE: dict[tuple[str, str], tuple[str, float]] = {}


def is_secret_field(field_name: str) -> bool:
    low = field_name.lower()
    if low == "oauth_token_url":
        return False
    return any(hint in low for hint in SECRET_FIELD_HINTS)


def _split_config_and_secrets(
    incoming: dict[str, Any],
    existing_secrets: dict[str, Any] | None = None,
    *,
    tenant_id: str,
    record_id: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    public_cfg: dict[str, Any] = {}
    secrets = dict(existing_secrets or {})
    for key, val in incoming.items():
        if is_secret_field(key):
            # Blank password field keeps the already stored secret (Vigil 1:1 UX).
            if val is not None and str(val).strip() != "":
                secrets[key] = encrypt_secret(
                    str(val),
                    tenant_id=tenant_id,
                    record_id=record_id,
                    field_name=key,
                )
        else:
            public_cfg[key] = val
    return public_cfg, secrets


def _decrypt_integration_secrets(row: IntegrationModel) -> dict[str, str]:
    decrypted: dict[str, str] = {}
    for key, val in (row.secrets_json or {}).items():
        if val:
            decrypted[key] = decrypt_secret(
                str(val),
                tenant_id=row.tenant_id,
                record_id=row.id,
                field_name=key,
            )
    return decrypted


def _to_read(row: IntegrationModel) -> IntegrationRead:
    secrets_map = {k: bool(v) for k, v in (row.secrets_json or {}).items()}
    return IntegrationRead(
        id=row.id,
        tenant_id=row.tenant_id,
        base_id=row.base_id,
        name=row.name,
        category=row.category,
        transport=row.transport,
        enabled=row.enabled,
        config=dict(row.config_json or {}),
        secrets_set=secrets_map,
        health_state=row.health_state,
        last_test_wib=format_wib(row.last_test_at),
        last_error=row.last_error or NOT_RECORDED,
        updated_at_wib=format_wib(row.updated_at),
    )


async def list_integrations(session: AsyncSession, *, tenant_id: str) -> list[IntegrationRead]:
    stmt = (
        select(IntegrationModel)
        .where(IntegrationModel.tenant_id == tenant_id)
        .order_by(IntegrationModel.category.asc(), IntegrationModel.name.asc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [_to_read(r) for r in rows]


async def save_integration(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
    payload: IntegrationSaveRequest,
    actor: str,
) -> IntegrationRead:
    if not VALID_INTEGRATION_ID.match(integration_id):
        raise ValueError("Invalid integration ID. Use lowercase letters, digits, '-', '_' or '.'.")

    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    existing_secrets = dict(row.secrets_json or {}) if row else {}
    public_cfg, new_secrets = _split_config_and_secrets(
        payload.config,
        existing_secrets,
        tenant_id=tenant_id,
        record_id=integration_id,
    )
    now = utc_now()

    if row:
        row.base_id = payload.base_id
        row.name = payload.name
        row.category = payload.category
        row.transport = payload.transport
        row.enabled = payload.enabled
        row.config_json = public_cfg
        row.secrets_json = new_secrets
        if not payload.enabled:
            row.health_state = SourceHealthState.SWITCHED_OFF.value
        elif row.health_state == SourceHealthState.SWITCHED_OFF.value:
            row.health_state = SourceHealthState.NO_ATTEMPT_YET.value
        row.updated_at = now
    else:
        row = IntegrationModel(
            tenant_id=tenant_id,
            id=integration_id,
            base_id=payload.base_id,
            name=payload.name,
            category=payload.category,
            transport=payload.transport,
            enabled=payload.enabled,
            config_json=public_cfg,
            secrets_json=new_secrets,
            health_state=(
                SourceHealthState.NO_ATTEMPT_YET.value
                if payload.enabled
                else SourceHealthState.SWITCHED_OFF.value
            ),
            created_at=now,
            updated_at=now,
        )
        session.add(row)

    # Mirror SIEM / Data Lake integrations into Federation sources automatically.
    if integration_id in {"generic-siem", "siem-generic"} or payload.base_id in {"generic-siem", "siem-generic"} or payload.category == "SIEM / Data Lake":
        src_kind = SourceKind.GENERIC_SIEM if integration_id in {"generic-siem", "siem-generic"} else SourceKind.WEBHOOK
        await create_or_update_source(
            session,
            tenant_id=tenant_id,
            payload=SourceConfigCreate(
                id=f"src-{integration_id}"[:64],
                name=payload.name,
                kind=src_kind,
                config={"base_url": public_cfg.get("url") or public_cfg.get("base_url") or ""},
                enabled=payload.enabled,
            ),
        )

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="integration.saved",
        actor=actor,
        payload={
            "integration_id": integration_id,
            "category": payload.category,
            "transport": payload.transport,
            "enabled": payload.enabled,
            "secret_keys_present": sorted(new_secrets.keys()),
        },
    )
    await session.commit()
    await session.refresh(row)
    _MCP_OAUTH_CACHE.pop((tenant_id, integration_id), None)
    return _to_read(row)


async def set_integration_enabled(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
    enabled: bool,
    actor: str,
) -> IntegrationRead:
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")
    row.enabled = enabled
    row.health_state = (
        SourceHealthState.NO_ATTEMPT_YET.value if enabled else SourceHealthState.SWITCHED_OFF.value
    )
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="integration.toggled",
        actor=actor,
        payload={"integration_id": integration_id, "enabled": enabled},
    )
    await session.commit()
    await session.refresh(row)
    _MCP_OAUTH_CACHE.pop((tenant_id, integration_id), None)
    return _to_read(row)


async def delete_integration(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
    actor: str,
) -> None:
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="integration.deleted",
        actor=actor,
        payload={"integration_id": integration_id},
    )
    await session.commit()
    _MCP_OAUTH_CACHE.pop((tenant_id, integration_id), None)


async def test_integration(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
) -> IntegrationTestResult:
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")

    cfg = dict(row.config_json or {})
    secrets = _decrypt_integration_secrets(row)
    url = str(cfg.get("url") or cfg.get("base_url") or cfg.get("server_url") or "").strip()
    now = utc_now()
    latency_ms: int | None = None

    adapter_id = (row.base_id or row.id).lower().strip()
    if row.transport == "stdio":
        cmd = str(cfg.get("command") or "").strip()
        if not cmd:
            ok, msg = False, "Missing command for stdio MCP server."
        else:
            ok = True
            msg = f"Stdio MCP command '{cmd}' validated (sandboxed; never auto-spawned during test)."
    elif adapter_id in PULL_ADAPTER_IDS or adapter_id in CONTAINMENT_ADAPTER_IDS:
        t0 = time.monotonic()
        try:
            ok, msg = await test_connector_connection(adapter_id, cfg, secrets)
        except PermissionError as exc:
            ok, msg = False, f"Blocked by anti-SSRF policy: {exc}"
        latency_ms = int((time.monotonic() - t0) * 1000)
    elif url:
        # Enforce exact same anti-SSRF allowlist as mcp_runner before making outbound probe.
        try:
            _assert_egress_allowed(url)
        except HTTPException as exc:
            row.last_test_at = now
            row.last_error = str(exc.detail)
            row.health_state = SourceHealthState.UNHEALTHY.value
            await session.commit()
            return IntegrationTestResult(
                id=integration_id,
                success=False,
                health_state=row.health_state,
                message=f"Blocked by anti-SSRF policy: {exc.detail}",
                latency_ms=None,
                tested_at_wib=format_wib(now),
            )

        headers: dict[str, str] = {"Accept": "application/json, text/event-stream"}
        auth_header = str(cfg.get("auth_header") or "Authorization").strip()
        verify_tls = _parse_bool(cfg.get("verify_tls", True), True)
        try:
            token = await _resolve_mcp_bearer_token(row, cfg, secrets)
        except Exception as exc:
            row.last_test_at = now
            row.last_error = f"OAuth2 token exchange failed: {exc}"
            row.health_state = SourceHealthState.FAILING_ONCE.value
            await session.commit()
            return IntegrationTestResult(
                id=integration_id,
                success=False,
                health_state=row.health_state,
                message=f"OAuth2 token exchange failed: {exc}",
                latency_ms=None,
                tested_at_wib=format_wib(now),
            )
        if token:
            if auth_header.lower() == "authorization":
                low = token.lower()
                headers[auth_header] = token if low.startswith(("bearer ", "basic ", "token ")) else f"Bearer {token}"
            else:
                headers[auth_header] = token
        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=8.0, verify=verify_tls, follow_redirects=False) as client:
                if row.transport == "http":
                    init_body = {
                        "jsonrpc": "2.0",
                        "id": 0,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "agentic-soc", "version": "1.2.2"},
                        },
                    }
                    resp = await client.post(url, json=init_body, headers=headers)
                    if resp.status_code == 405:
                        resp = await client.get(url, headers=headers)
                else:
                    resp = await client.get(url, headers=headers)
            latency_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code in {401, 403}:
                ok = False
                msg = f"Authentication failed: HTTP {resp.status_code} ({latency_ms} ms)"
            else:
                ok = resp.status_code < 500
                msg = f"Reachable: HTTP {resp.status_code} ({latency_ms} ms)"
        except Exception as exc:
            ok = False
            msg = f"Connection failed: {exc}"
    else:
        ok = bool(secrets) or bool(cfg)
        msg = (
            "Configuration stored. Add a target URL to run a live reachability probe."
            if ok
            else "No URL or credentials configured yet."
        )

    row.last_test_at = now
    row.last_error = None if ok else msg
    row.health_state = SourceHealthState.HEALTHY.value if ok else SourceHealthState.FAILING_ONCE.value
    row.updated_at = now
    await session.commit()
    return IntegrationTestResult(
        id=integration_id,
        success=ok,
        health_state=row.health_state,
        message=msg,
        latency_ms=latency_ms,
        tested_at_wib=format_wib(now),
    )


async def pull_integration_alerts(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
    actor: str,
    limit: int = 50,
    nats: Any = None,
) -> dict[str, Any]:
    """Pull real alerts/detections from a configured SIEM/EDR/NDR integration and deduplicate into findings."""
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")
    adapter_id = (row.base_id or row.id).lower().strip()
    if adapter_id not in PULL_ADAPTER_IDS:
        raise ValueError(f"Integration '{integration_id}' ({adapter_id}) does not support alert pulling.")

    cfg = dict(row.config_json or {})
    secrets = _decrypt_integration_secrets(row)
    source_id = f"src-int-{re.sub(r'[^a-z0-9._-]', '-', integration_id.lower())[:48]}"
    source_kind = SourceKind.GENERIC_SIEM if adapter_id == "generic-siem" else SourceKind.WEBHOOK
    await create_or_update_source(
        session,
        tenant_id=tenant_id,
        payload=SourceConfigCreate(
            id=source_id,
            name=row.name,
            kind=source_kind,
            config={"integration_id": integration_id, "adapter_id": adapter_id},
        ),
    )

    now = utc_now()
    try:
        pulled = await pull_connector_findings(
            adapter_id, cfg, secrets, source_id=source_id, tenant_id=tenant_id, limit=limit
        )
    except Exception as exc:
        row.last_test_at = now
        row.last_error = str(exc)[:300]
        row.health_state = SourceHealthState.UNHEALTHY.value
        await session.commit()
        raise

    existing_ext = {
        r[0]
        for r in (
            await session.execute(
                select(FindingModel.external_id).where(
                    FindingModel.tenant_id == tenant_id,
                    FindingModel.source_id == source_id,
                    FindingModel.external_id.is_not(None),
                )
            )
        ).all()
    }
    ingested_ids: list[str] = []
    skipped = 0
    for finding in pulled:
        if finding.external_id and finding.external_id in existing_ext:
            skipped += 1
            continue
        created = await ingest_finding(session, payload=finding, actor=actor)
        ingested_ids.append(created.id)
        if finding.external_id:
            existing_ext.add(finding.external_id)
        if nats is not None:
            try:
                await nats.publish_ui_event(tenant_id, "finding.ingested", created.id)
            except Exception:
                pass

    row.last_test_at = now
    row.last_error = None
    row.health_state = SourceHealthState.HEALTHY.value
    row.updated_at = now
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="integration.alerts_pulled",
        actor=actor,
        payload={
            "integration_id": integration_id,
            "adapter_id": adapter_id,
            "fetched": len(pulled),
            "ingested": len(ingested_ids),
            "skipped": skipped,
        },
    )
    await session.commit()

    correlated = 0
    if ingested_ids:
        from packages.shared.runtime_config import get_bool_setting
        if get_bool_setting("auto_case_correlation_enabled", "AUTO_CASE_CORRELATION_ENABLED", True):
            from services.api.core.correlation import auto_correlate_findings
            corr = await auto_correlate_findings(session, tenant_id=tenant_id, actor=actor)
            corr_created = corr.get("created_cases", 0)
            correlated = len(corr_created) if isinstance(corr_created, list) else int(corr_created or 0)

    return {
        "integration_id": integration_id,
        "adapter_id": adapter_id,
        "source_id": source_id,
        "fetched": len(pulled),
        "ingested": len(ingested_ids),
        "skipped": skipped,
        "cases_created": correlated,
        "pulled_at_wib": format_wib(now),
    }


async def import_mcp_json(
    session: AsyncSession,
    *,
    tenant_id: str,
    raw_json: str,
    actor: str,
) -> dict[str, Any]:
    parsed = json.loads(raw_json)
    servers = parsed.get("mcpServers") if isinstance(parsed, dict) else None
    if not isinstance(servers, dict):
        raise ValueError('JSON must contain a top-level "mcpServers" object.')

    imported: list[str] = []
    skipped: list[dict[str, str]] = []
    for raw_name, entry in servers.items():
        if raw_name.startswith("_") or not isinstance(entry, dict):
            continue
        clean_id = re.sub(r"[^a-z0-9._-]", "-", raw_name.lower()).strip("-")[:80]
        if not clean_id:
            skipped.append({"name": raw_name, "reason": "Invalid server name"})
            continue

        if entry.get("url"):
            transport = "http"
            cfg: dict[str, Any] = {"url": str(entry["url"])}
            headers = entry.get("headers") or {}
            if isinstance(headers, dict):
                auth = str(headers.get("Authorization") or "")
                api_key_hdr = str(headers.get("X-API-Key") or headers.get("x-api-key") or "").strip()
                if auth.lower().startswith("bearer "):
                    tok = auth.split(" ", 1)[1].strip()
                    if tok and not tok.startswith("${"):
                        cfg["api_token"] = tok
                elif api_key_hdr and not api_key_hdr.startswith("${"):
                    cfg["api_token"] = api_key_hdr
                    cfg["auth_header"] = "X-API-Key"
            enabled = False
        elif entry.get("command"):
            transport = "stdio"
            cfg = {
                "command": str(entry["command"]),
                "args": list(entry.get("args") or []),
            }
            env_map = entry.get("env") or {}
            if isinstance(env_map, dict):
                for ek, ev in env_map.items():
                    if not ek.startswith("_") and isinstance(ev, str) and not ev.startswith("${"):
                        cfg[ek.lower()] = ev
            # Never auto-enable imported stdio commands until an admin reviews them.
            enabled = False
        else:
            skipped.append({"name": raw_name, "reason": "Missing 'url' or 'command'"})
            continue

        await save_integration(
            session,
            tenant_id=tenant_id,
            integration_id=clean_id,
            payload=IntegrationSaveRequest(
                name=raw_name,
                category="Custom MCP",
                transport=transport,
                enabled=enabled,
                config=cfg,
            ),
            actor=actor,
        )
        imported.append(clean_id)

    return {"imported_count": len(imported), "imported_ids": imported, "skipped": skipped}


def get_mcp_surface_info() -> dict[str, Any]:
    tools = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8")).get("tools", []) if SNAPSHOT_PATH.exists() else []
    base = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:7100").rstrip("/")
    tls_ip = os.getenv("TLS_SAN_IP", "10.100.31.12").strip() or "10.100.31.12"
    tls_port = os.getenv("WEB_TLS_PORT", "7443").strip() or "7443"
    return {
        "enabled": True,
        "endpoint": f"{base}/mcp",
        "https_endpoint": f"https://{tls_ip}:{tls_port}/mcp",
        "path": "/mcp",
        "protocol": "JSON-RPC 2.0",
        "auth": "Bearer JWT or X-Agent-Internal-Token (RBAC + PostgreSQL RLS enforced)",
        "mutating_tools": ["create_case", "propose_response_action"],
        "readonly_blocked": True,
        "tools": tools,
    }


def _default_ai_providers() -> dict[str, dict[str, Any]]:
    return {
        "ollama": {
            "enabled": True,
            "base_url": os.getenv("OLLAMA_URL", "http://ollama:11434"),
            "api_key_set": False,
        },
        "openai_compatible": {
            "enabled": False,
            "base_url": os.getenv("OPENAI_COMPATIBLE_URL", "http://host.docker.internal:20128/v1"),
            "api_key_set": bool(os.getenv("OPENAI_COMPATIBLE_API_KEY")),
        },
        "openai": {
            "enabled": False,
            "base_url": "https://api.openai.com/v1",
            "api_key_set": bool(os.getenv("OPENAI_API_KEY")),
        },
        "anthropic": {
            "enabled": False,
            "base_url": "https://api.anthropic.com",
            "api_key_set": bool(os.getenv("ANTHROPIC_API_KEY")),
        },
        "gemini": {
            "enabled": False,
            "base_url": "https://generativelanguage.googleapis.com",
            "api_key_set": bool(os.getenv("GEMINI_API_KEY")),
        },
    }


async def get_ai_provider_config(session: AsyncSession, *, tenant_id: str) -> AIProviderConfigRead:
    defaults = _default_ai_providers()
    row = await session.get(AIProviderConfigModel, tenant_id)
    if row is None:
        return AIProviderConfigRead(
            tenant_id=tenant_id,
            default_model=os.getenv("BIFROST_DEFAULT_MODEL", "ollama/foundation-sec-8b-reasoning"),
            tier_models={
                "L1": "ollama/foundation-sec-8b-reasoning",
                "L2": "ollama/foundation-sec-8b-reasoning",
                "L3": "ollama/foundation-sec-8b-reasoning",
                "hunt": "ollama/foundation-sec-8b-reasoning",
                "chat": "ollama/foundation-sec-8b-reasoning",
            },
            providers=defaults,
            updated_by="env-defaults",
            updated_at_wib=NOT_RECORDED,
        )

    # Redact stored api_key fields and backfill any new default providers (e.g. openai_compatible).
    redacted_providers: dict[str, dict[str, Any]] = {}
    for pname, dcfg in defaults.items():
        redacted_providers[pname] = dict(dcfg)
    for pname, pcfg in (row.providers_json or {}).items():
        if not isinstance(pcfg, dict):
            continue
        redacted_providers[pname] = {
            "enabled": bool(pcfg.get("enabled", False)),
            "base_url": str(pcfg.get("base_url", "")),
            "api_key_set": bool(pcfg.get("api_key")),
        }
    return AIProviderConfigRead(
        tenant_id=row.tenant_id,
        default_model=row.default_model,
        tier_models=dict(row.tier_models_json or {}),
        providers=redacted_providers,
        updated_by=row.updated_by,
        updated_at_wib=format_wib(row.updated_at),
    )


async def discover_ai_provider_models(
    session: AsyncSession,
    *,
    tenant_id: str,
    provider_name: str,
    base_url_override: str | None = None,
    api_key_override: str | None = None,
) -> dict[str, Any]:
    """Auto-fetch available models from an OpenAI-compatible router or Ollama endpoint."""
    pname = provider_name.strip().lower()
    defaults = _default_ai_providers()
    row = await session.get(AIProviderConfigModel, tenant_id)
    saved = (row.providers_json or {}).get(pname) if row else None

    base_url = (
        (base_url_override or "").strip()
        or str((saved or {}).get("base_url") or "")
        or str((defaults.get(pname) or {}).get("base_url") or "")
    ).rstrip("/")
    if not base_url:
        raise ValueError(f"Base URL is required to discover models for provider '{pname}'.")

    api_key = (api_key_override or "").strip()
    if not api_key and saved and saved.get("api_key"):
        api_key = decrypt_secret(
            str(saved["api_key"]),
            tenant_id=tenant_id,
            record_id=f"ai:{pname}",
            field_name="api_key",
        )
    if not api_key and pname == "openai_compatible":
        api_key = os.getenv("OPENAI_COMPATIBLE_API_KEY", "").strip()

    if pname == "ollama":
        endpoint = f"{base_url}/api/tags"
    elif base_url.endswith("/v1"):
        endpoint = f"{base_url}/models"
    else:
        endpoint = f"{base_url}/v1/models"

    _assert_egress_allowed(endpoint)
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            resp = await client.get(endpoint, headers=headers)
            if pname == "ollama" and resp.status_code == 404:
                endpoint = f"{base_url}/v1/models"
                _assert_egress_allowed(endpoint)
                resp = await client.get(endpoint, headers=headers)
            resp.raise_for_status()
            body = resp.json()
    except HTTPException:
        raise
    except Exception as exc:
        return {
            "provider": pname,
            "endpoint": endpoint,
            "reachable": False,
            "count": 0,
            "models": [],
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "error": str(exc)[:240],
        }

    models: list[str] = []
    if isinstance(body, dict):
        if isinstance(body.get("data"), list):
            for item in body["data"]:
                mid = item.get("id") if isinstance(item, dict) else None
                if isinstance(mid, str) and mid.strip():
                    models.append(mid.strip())
        elif isinstance(body.get("models"), list):
            for item in body["models"]:
                name = item.get("name") or item.get("id") if isinstance(item, dict) else None
                if isinstance(name, str) and name.strip():
                    clean = name.strip()
                    models.append(clean if clean.startswith("ollama/") or pname != "ollama" else f"ollama/{clean}")

    unique_sorted = sorted(dict.fromkeys(models))
    return {
        "provider": pname,
        "endpoint": endpoint,
        "reachable": True,
        "count": len(unique_sorted),
        "models": unique_sorted,
        "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        "error": None,
    }


async def save_ai_provider_config(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: AIProviderSaveRequest,
    actor: str,
) -> AIProviderConfigRead:
    row = await session.get(AIProviderConfigModel, tenant_id)
    existing_providers = dict(row.providers_json or {}) if row else {}
    merged: dict[str, dict[str, Any]] = {}
    for pname, pcfg in payload.providers.items():
        prev = existing_providers.get(pname) or {}
        incoming_key = str(pcfg.get("api_key") or "").strip()
        stored_key = (
            encrypt_secret(
                incoming_key,
                tenant_id=tenant_id,
                record_id=f"ai:{pname}",
                field_name="api_key",
            )
            if incoming_key
            else prev.get("api_key", "")
        )
        merged[pname] = {
            "enabled": bool(pcfg.get("enabled", prev.get("enabled", False))),
            "base_url": str(pcfg.get("base_url", prev.get("base_url", ""))),
            "api_key": stored_key,
        }

    now = utc_now()
    if row:
        row.default_model = payload.default_model
        row.tier_models_json = payload.tier_models
        row.providers_json = merged
        row.updated_by = actor
        row.updated_at = now
    else:
        row = AIProviderConfigModel(
            tenant_id=tenant_id,
            default_model=payload.default_model,
            tier_models_json=payload.tier_models,
            providers_json=merged,
            updated_by=actor,
            updated_at=now,
        )
        session.add(row)

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ai.providers_updated",
        actor=actor,
        payload={
            "default_model": payload.default_model,
            "tier_models": payload.tier_models,
            "providers_enabled": [k for k, v in merged.items() if v.get("enabled")],
        },
    )
    await session.commit()
    try:
        await sync_providers_to_bifrost(session, tenant_id=tenant_id)
    except Exception:
        pass
    return await get_ai_provider_config(session, tenant_id=tenant_id)


async def _call_runner_endpoint(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    runner_url = (os.getenv("MCP_RUNNER_URL") or "").strip().rstrip("/")
    headers = {"Content-Type": "application/json"}
    if os.getenv("AGENT_INTERNAL_TOKEN"):
        headers["X-Agent-Internal-Token"] = os.getenv("AGENT_INTERNAL_TOKEN", "")
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
        resp = await client.post(f"{runner_url}{path}", json=payload, headers=headers)
    if resp.status_code >= 400:
        detail = resp.text
        if "application/json" in resp.headers.get("content-type", "").lower():
            body = resp.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = str(body["detail"])
        raise HTTPException(status_code=resp.status_code, detail=detail)
    return resp.json()


def _extract_bearer_token(secrets: dict[str, str]) -> str | None:
    return (
        secrets.get("api_token")
        or secrets.get("token")
        or secrets.get("api_key")
        or secrets.get("bearer_token")
        or None
    )


def _parse_bool(val: Any, default: bool = True) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() not in {"0", "false", "no", "off"}


def _derive_oauth_token_url(mcp_url: str, cfg: dict[str, Any]) -> str:
    explicit = str(cfg.get("oauth_token_url") or "").strip()
    if explicit:
        return explicit
    host = (urlparse(mcp_url).hostname or "").lower()
    if host == "mcp.crowdstrike.com":
        return "https://api.crowdstrike.com/oauth2/token"
    match = re.match(r"^mcp\.([a-z0-9-]+)\.crowdstrike\.com$", host)
    if match:
        return f"https://api.{match.group(1)}.crowdstrike.com/oauth2/token"
    return ""


def _assert_oauth_url_safe(token_url: str) -> None:
    try:
        _assert_egress_allowed(token_url)
        return
    except HTTPException:
        pass
    try:
        validate_ti_url(token_url)
    except Exception as exc:
        raise HTTPException(
            status_code=403,
            detail=f"OAuth2 token endpoint blocked by SSRF policy: {exc}",
        ) from exc


async def _resolve_mcp_bearer_token(
    row: IntegrationModel,
    cfg: dict[str, Any],
    secrets: dict[str, str],
) -> str | None:
    cid = str(secrets.get("client_id") or cfg.get("client_id") or "").strip()
    csec = str(secrets.get("client_secret") or "").strip()
    if cid and csec:
        cache_key = (row.tenant_id, row.id)
        cached = _MCP_OAUTH_CACHE.get(cache_key)
        if cached and time.monotonic() < cached[1] - 60:
            return cached[0]

        mcp_url = str(cfg.get("url") or cfg.get("base_url") or cfg.get("server_url") or "").strip()
        verify_tls = _parse_bool(cfg.get("verify_tls", True), True)
        token_url = _derive_oauth_token_url(mcp_url, cfg)

        if not token_url and mcp_url:
            _assert_egress_allowed(mcp_url)
            parsed = urlparse(mcp_url)
            meta_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-protected-resource"
            try:
                async with httpx.AsyncClient(timeout=8.0, verify=verify_tls, follow_redirects=False) as client:
                    meta_resp = await client.get(meta_url, headers={"Accept": "application/json"})
                if 200 <= meta_resp.status_code < 300:
                    auth_servers = (meta_resp.json() or {}).get("authorization_servers") or []
                    if isinstance(auth_servers, list) and auth_servers:
                        token_url = f"{str(auth_servers[0]).rstrip('/')}/oauth2/token"
            except Exception:
                pass

        if token_url:
            _assert_oauth_url_safe(token_url)
            async with httpx.AsyncClient(timeout=12.0, verify=verify_tls, follow_redirects=False) as client:
                resp = await client.post(
                    token_url,
                    data={
                        "client_id": cid,
                        "client_secret": csec,
                        "grant_type": "client_credentials",
                    },
                    headers={"Accept": "application/json"},
                )
            resp.raise_for_status()
            data = resp.json() or {}
            access_token = str(data.get("access_token") or "").strip()
            if not access_token:
                raise ValueError("OAuth2 token response did not include access_token.")
            expires_in = int(data.get("expires_in") or 1800)
            _MCP_OAUTH_CACHE[cache_key] = (access_token, time.monotonic() + max(120, expires_in))
            return access_token

    return _extract_bearer_token(secrets)


def _build_mcp_request_payload(
    row: IntegrationModel,
    *,
    tool: str | None = None,
    arguments: dict[str, Any] | None = None,
    resolved_token: str | None = None,
) -> tuple[str, dict[str, Any]]:
    cfg = dict(row.config_json or {})
    secrets = _decrypt_integration_secrets(row)
    if row.transport == "stdio":
        command = str(cfg.get("command") or "").strip()
        if not command:
            raise ValueError("Missing command for stdio MCP integration.")
        args = [str(a) for a in (cfg.get("args") or [])]
        env = {k.upper(): v for k, v in secrets.items()}
        payload: dict[str, Any] = {"server_id": row.id, "command": command, "args": args, "env": env}
        if tool:
            payload["tool"] = tool
            payload["arguments"] = arguments or {}
        return "stdio", payload

    url = str(cfg.get("url") or cfg.get("base_url") or cfg.get("server_url") or "").strip()
    if not url:
        raise ValueError("Integration endpoint URL is required for MCP tool execution.")
    payload = {
        "server_id": row.id,
        "url": url,
        "bearer_token": resolved_token if resolved_token is not None else _extract_bearer_token(secrets),
        "auth_header": str(cfg.get("auth_header") or "Authorization").strip() or "Authorization",
        "verify_tls": _parse_bool(cfg.get("verify_tls", True), True),
    }
    if isinstance(cfg.get("custom_headers"), dict):
        payload["custom_headers"] = {str(k): str(v) for k, v in cfg["custom_headers"].items()}
    if tool:
        payload["tool"] = tool
        payload["arguments"] = arguments or {}
    return "http", payload


async def discover_integration_tools(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
) -> dict[str, Any]:
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")
    if not row.enabled:
        raise ValueError(f"Integration '{integration_id}' is disabled.")

    resolved_tok: str | None = None
    if row.transport != "stdio":
        resolved_tok = await _resolve_mcp_bearer_token(
            row, dict(row.config_json or {}), _decrypt_integration_secrets(row)
        )
    transport, payload = _build_mcp_request_payload(row, resolved_token=resolved_tok)
    if (os.getenv("MCP_RUNNER_URL") or "").strip():
        path = "/stdio/discover" if transport == "stdio" else "/remote/discover"
        return await _call_runner_endpoint(path, payload)
    if transport == "stdio":
        return await execute_stdio_mcp(StdioMcpRequest(**payload), method="tools/list")
    return await execute_remote_mcp(RemoteMcpRequest(**payload), method="tools/list")


async def invoke_integration_tool(
    session: AsyncSession,
    *,
    tenant_id: str,
    integration_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    actor: str,
) -> dict[str, Any]:
    row = await session.get(IntegrationModel, (tenant_id, integration_id))
    if row is None:
        raise LookupError(f"Integration '{integration_id}' not found.")
    if not row.enabled:
        raise ValueError(f"Integration '{integration_id}' is disabled.")

    resolved_tok: str | None = None
    if row.transport != "stdio":
        resolved_tok = await _resolve_mcp_bearer_token(
            row, dict(row.config_json or {}), _decrypt_integration_secrets(row)
        )
    transport, payload = _build_mcp_request_payload(
        row, tool=tool_name, arguments=arguments, resolved_token=resolved_tok
    )
    success = False
    try:
        if (os.getenv("MCP_RUNNER_URL") or "").strip():
            path = "/stdio/call" if transport == "stdio" else "/remote/call"
            result = await _call_runner_endpoint(path, payload)
        elif transport == "stdio":
            result = await execute_stdio_mcp(StdioMcpRequest(**payload), method="tools/call")
        else:
            result = await execute_remote_mcp(RemoteMcpRequest(**payload), method="tools/call")
        success = True
        return result
    finally:
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="mcp.tool_called",
            actor=actor,
            payload={
                "integration_id": integration_id,
                "transport": transport,
                "tool": tool_name,
                "success": success,
            },
        )
        await session.commit()


async def rotate_tenant_secrets(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor: str,
) -> dict[str, Any]:
    """Re-encrypt legacy plaintext or old-key secrets in this tenant using the active AES-256-GCM key."""
    kid = active_key_id()
    rotated_integrations = 0
    rotated_providers = 0
    rotated_totp = 0

    int_rows = (
        await session.execute(select(IntegrationModel).where(IntegrationModel.tenant_id == tenant_id))
    ).scalars().all()
    for row in int_rows:
        updated = dict(row.secrets_json or {})
        changed = False
        for field_name, val in list(updated.items()):
            if val and needs_rotation(str(val)):
                plain = decrypt_secret(
                    str(val),
                    tenant_id=tenant_id,
                    record_id=row.id,
                    field_name=field_name,
                )
                updated[field_name] = encrypt_secret(
                    plain,
                    tenant_id=tenant_id,
                    record_id=row.id,
                    field_name=field_name,
                )
                changed = True
                rotated_integrations += 1
        if changed:
            row.secrets_json = updated
            row.updated_at = utc_now()

    ai_row = await session.get(AIProviderConfigModel, tenant_id)
    if ai_row is not None:
        providers = dict(ai_row.providers_json or {})
        ai_changed = False
        for pname, pcfg in list(providers.items()):
            if not isinstance(pcfg, dict):
                continue
            val = str(pcfg.get("api_key") or "")
            if val and needs_rotation(val):
                plain = decrypt_secret(val, tenant_id=tenant_id, record_id=f"ai:{pname}", field_name="api_key")
                providers[pname] = {
                    **pcfg,
                    "api_key": encrypt_secret(
                        plain,
                        tenant_id=tenant_id,
                        record_id=f"ai:{pname}",
                        field_name="api_key",
                    ),
                }
                ai_changed = True
                rotated_providers += 1
        if ai_changed:
            ai_row.providers_json = providers
            ai_row.updated_by = actor
            ai_row.updated_at = utc_now()

    user_rows = (
        await session.execute(select(UserModel).where(UserModel.tenant_id == tenant_id))
    ).scalars().all()
    for user in user_rows:
        if user.totp_secret and needs_rotation(user.totp_secret):
            plain = decrypt_secret(
                user.totp_secret,
                tenant_id=tenant_id,
                record_id=user.id,
                field_name="totp_secret",
            )
            user.totp_secret = encrypt_secret(
                plain,
                tenant_id=tenant_id,
                record_id=user.id,
                field_name="totp_secret",
            )
            rotated_totp += 1

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="secrets.rotated",
        actor=actor,
        payload={
            "active_key_id": kid,
            "rotated_integration_fields": rotated_integrations,
            "rotated_ai_provider_keys": rotated_providers,
            "rotated_totp_secrets": rotated_totp,
        },
    )
    await session.commit()
    return {
        "active_key_id": kid,
        "rotated_integration_fields": rotated_integrations,
        "rotated_ai_provider_keys": rotated_providers,
        "rotated_totp_secrets": rotated_totp,
    }
