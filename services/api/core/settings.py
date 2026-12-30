"""Schema-validated live runtime Platform Config persisted per tenant and synced to mcp-runner."""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.config import is_production
from packages.shared.runtime_config import (
    get_bool_setting,
    get_float_setting,
    get_int_setting,
    get_list_setting,
    get_str_setting,
    set_runtime_overrides,
)
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import PlatformSettingsModel

logger = logging.getLogger(__name__)

SETTING_SPECS: list[dict[str, Any]] = [
    {
        "key": "containment_dry_run",
        "label": "Containment Dry-Run Mode",
        "category": "Containment & MCP Execution",
        "type": "bool",
        "env_var": "CONTAINMENT_DRY_RUN",
        "default": True,
        "high_risk": True,
        "high_risk_when": False,
        "description": "When enabled, approved 4-Eyes containment actions simulate safely instead of calling external SIEM/EDR endpoints.",
    },
    {
        "key": "mcp_stdio_enabled",
        "label": "Allow Sandboxed Stdio MCP",
        "category": "Containment & MCP Execution",
        "type": "bool",
        "env_var": "MCP_STDIO_ENABLED",
        "default": False,
        "high_risk": True,
        "high_risk_when": True,
        "description": "Enables local subprocess MCP execution inside mcp-runner using the strict command allowlist and scrubbed env.",
    },
    {
        "key": "mcp_stdio_allowed_commands",
        "label": "Allowed Stdio Commands",
        "category": "Containment & MCP Execution",
        "type": "string_list",
        "env_var": "MCP_STDIO_ALLOWED_COMMANDS",
        "default": ["python3", "uvx"],
        "high_risk": True,
        "description": "Executable allowlist permitted when Sandboxed Stdio MCP is enabled.",
    },
    {
        "key": "mcp_allowed_hosts",
        "label": "MCP Egress Allowed Hosts (Anti-SSRF)",
        "category": "Containment & MCP Execution",
        "type": "string_list",
        "env_var": "MCP_ALLOWED_HOSTS",
        "default": ["127.0.0.1", "localhost", "host.docker.internal", "api", "mcp-runner", "ollama"],
        "high_risk": True,
        "description": "Explicit hostnames allowed for outbound MCP and connector requests. Wildcard '*' is blocked in production.",
    },
    {
        "key": "pqc_hybrid_envelope",
        "label": "Hybrid PQC Encryption (ML-KEM-768)",
        "category": "Post-Quantum & Auth",
        "type": "bool",
        "env_var": "PQC_HYBRID_ENVELOPE",
        "default": True,
        "high_risk": True,
        "high_risk_when": False,
        "description": "Encrypts secrets using hybrid ML-KEM-768 + HKDF-SHA-512 + AES-256-GCM (enc:v2-pq). Disable only for legacy rollback.",
    },
    {
        "key": "jwt_allow_legacy_hs256",
        "label": "Accept Legacy HS256 JWTs",
        "category": "Post-Quantum & Auth",
        "type": "bool",
        "env_var": "JWT_ALLOW_LEGACY_HS256",
        "default": True,
        "high_risk": False,
        "description": "Allows previously issued HS256 tokens during transition while signing all new tokens with HS512.",
    },
    {
        "key": "bifrost_offline_fallback",
        "label": "Bifrost Offline Fallback (Dev)",
        "category": "AI, Swarm & Logging",
        "type": "bool",
        "env_var": "BIFROST_OFFLINE_FALLBACK",
        "default": False,
        "high_risk": False,
        "description": "Permits deterministic fallback text if Bifrost LLM gateway is unreachable (production enforces fail-closed).",
    },
    {
        "key": "log_format",
        "label": "Log Output Format",
        "category": "AI, Swarm & Logging",
        "type": "select",
        "options": ["json", "text"],
        "env_var": "LOG_FORMAT",
        "default": "json",
        "high_risk": False,
        "description": "Structured JSON logging for SIEM/log shippers or human-readable text format.",
    },
    {
        "key": "swarm_max_agents",
        "label": "Max Agents per Swarm",
        "category": "AI, Swarm & Logging",
        "type": "int",
        "min": 2,
        "max": 10,
        "env_var": "SWARM_MAX_AGENTS",
        "default": 6,
        "high_risk": False,
        "description": "Maximum number of specialist member agents allowed inside a single Agent Swarm run (2–10).",
    },
    {
        "key": "swarm_default_budget_usd",
        "label": "Default Swarm Budget Cap ($)",
        "category": "AI, Swarm & Logging",
        "type": "float",
        "min": 0.1,
        "max": 50.0,
        "env_var": "SWARM_DEFAULT_BUDGET_USD",
        "default": 1.0,
        "high_risk": False,
        "description": "Default USD budget cap applied when creating new Agent Swarms.",
    },
    {
        "key": "cors_allowed_origins",
        "label": "Additional CORS Origins (LAN)",
        "category": "Network & CORS",
        "type": "string_list",
        "env_var": "CORS_ALLOWED_ORIGINS",
        "default": [],
        "high_risk": False,
        "description": "Extra browser origins allowed for cross-origin API calls (e.g., http://10.100.31.12:7100).",
    },
    {
        "key": "syslog_listener_enabled",
        "label": "LAN Syslog Listener (UDP/TCP 5514)",
        "category": "Telemetry & Automation",
        "type": "bool",
        "env_var": "SYSLOG_LISTENER_ENABLED",
        "default": True,
        "high_risk": False,
        "description": "Enables live RFC 5424 / RFC 3164 / CEF / LEEF syslog ingestion on LAN port 5514.",
    },
    {
        "key": "syslog_allowed_cidrs",
        "label": "Syslog Allowed Source CIDRs",
        "category": "Telemetry & Automation",
        "type": "string_list",
        "env_var": "SYSLOG_ALLOWED_CIDRS",
        "default": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32"],
        "high_risk": True,
        "description": "Source IP CIDR allowlist permitted to send UDP/TCP Syslog packets to port 5514.",
    },
    {
        "key": "auto_case_correlation_enabled",
        "label": "Auto-Case Correlation (Critical/High)",
        "category": "Telemetry & Automation",
        "type": "bool",
        "env_var": "AUTO_CASE_CORRELATION_ENABLED",
        "default": True,
        "high_risk": False,
        "description": "Automatically groups critical/high findings sharing host or IP within a 60-minute window into a Case.",
    },
    {
        "key": "enable_mock_siem_tools",
        "label": "Enable Mock SIEM Seed Tools",
        "category": "Testing & Simulation",
        "type": "bool",
        "env_var": "ENABLE_MOCK_SIEM_TOOLS",
        "default": False,
        "high_risk": False,
        "description": "When OFF (production default), Mock SIEM Fleet seeding is hidden and blocked with HTTP 403 so live databases stay clean.",
    },
    {
        "key": "passive_min_ingest_severity",
        "label": "Passive Ingest Minimum Severity",
        "category": "Telemetry & Automation",
        "type": "str",
        "env_var": "PASSIVE_MIN_INGEST_SEVERITY",
        "default": "low",
        "high_risk": False,
        "description": "Smart Gate drops passive Syslog/Webhook events below this severity (info, low, medium, high, critical).",
    },
    {
        "key": "passive_dedup_window_minutes",
        "label": "Passive Dedup Window (Minutes)",
        "category": "Telemetry & Automation",
        "type": "int",
        "env_var": "PASSIVE_DEDUP_WINDOW_MINUTES",
        "default": 15,
        "min": 0,
        "max": 1440,
        "high_risk": False,
        "description": "Suppresses duplicate passive detections matching (host, IP, title) within this window (0 disables dedup).",
    },
    {
        "key": "active_crawl_auto_severities",
        "label": "Auto-Crawl Severities",
        "category": "Telemetry & Automation",
        "type": "string_list",
        "env_var": "ACTIVE_CRAWL_AUTO_SEVERITIES",
        "default": ["critical", "high"],
        "high_risk": False,
        "description": "Severities that automatically trigger the Active 3-Stage Evidence Crawler upon passive detection ingest.",
    },
    {
        "key": "active_crawl_max_mcp_calls",
        "label": "Active Crawl Max Read-Only MCP Calls",
        "category": "Telemetry & Automation",
        "type": "int",
        "env_var": "ACTIVE_CRAWL_MAX_MCP_CALLS",
        "default": 3,
        "min": 0,
        "max": 10,
        "high_risk": False,
        "description": "Maximum bounded read-only MCP tool invocations permitted during Stage 2 of an evidence crawl.",
    },
    {
        "key": "active_crawl_ai_synthesis",
        "label": "Active Crawl AI Epistemic Synthesis",
        "category": "Telemetry & Automation",
        "type": "bool",
        "env_var": "ACTIVE_CRAWL_AI_SYNTHESIS",
        "default": True,
        "high_risk": False,
        "description": "Runs 1 bounded Bifrost LLM synthesis at Stage 3 of each evidence crawl to update the Case Epistemic Brief.",
    },
]

SPEC_BY_KEY: dict[str, dict[str, Any]] = {s["key"]: s for s in SETTING_SPECS}


def _env_default_value(spec: dict[str, Any]) -> Any:
    t = spec["type"]
    env_var = spec["env_var"]
    default = spec["default"]
    raw = os.getenv(env_var)
    if raw is None or raw.strip() == "":
        return list(default) if t == "string_list" else default
    if t == "bool":
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if t == "int":
        return int(raw.strip())
    if t == "float":
        return float(raw.strip())
    if t == "string_list":
        return [item.strip() for item in raw.split(",") if item.strip()]
    return raw.strip()


def _effective_value(spec: dict[str, Any], overrides: dict[str, Any]) -> Any:
    k = spec["key"]
    if k in overrides:
        return overrides[k]
    t = spec["type"]
    if t == "bool":
        return get_bool_setting(k, spec["env_var"], bool(spec["default"]))
    if t == "int":
        return get_int_setting(k, spec["env_var"], int(spec["default"]))
    if t == "float":
        return get_float_setting(k, spec["env_var"], float(spec["default"]))
    if t == "string_list":
        return get_list_setting(k, spec["env_var"], spec["default"])
    return get_str_setting(k, spec["env_var"], str(spec["default"]))


def validate_setting_updates(updates: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in updates.items():
        spec = SPEC_BY_KEY.get(key)
        if spec is None:
            raise ValueError(f"Unknown setting key '{key}'.")
        t = spec["type"]
        if t == "bool":
            if not isinstance(value, bool):
                raise ValueError(f"Setting '{key}' must be a boolean.")
            cleaned[key] = value
        elif t == "int":
            try:
                iv = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Setting '{key}' must be an integer.") from exc
            if iv < spec["min"] or iv > spec["max"]:
                raise ValueError(f"Setting '{key}' must be between {spec['min']} and {spec['max']}.")
            cleaned[key] = iv
        elif t == "float":
            try:
                fv = float(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Setting '{key}' must be a number.") from exc
            if fv < spec["min"] or fv > spec["max"]:
                raise ValueError(f"Setting '{key}' must be between {spec['min']} and {spec['max']}.")
            cleaned[key] = round(fv, 4)
        elif t == "select":
            sv = str(value).strip().lower()
            if sv not in spec["options"]:
                raise ValueError(f"Setting '{key}' must be one of {spec['options']}.")
            cleaned[key] = sv
        elif t == "string_list":
            if isinstance(value, list):
                items = [str(i).strip() for i in value if str(i).strip()]
            else:
                items = [i.strip() for i in str(value).split(",") if i.strip()]
            if key == "mcp_allowed_hosts" and "*" in items and is_production():
                raise ValueError("Wildcard '*' in mcp_allowed_hosts is forbidden in production.")
            cleaned[key] = items
    return cleaned


async def sync_overrides_to_mcp_runner(overrides: dict[str, Any]) -> None:
    runner_url = (os.getenv("MCP_RUNNER_URL") or "").strip().rstrip("/")
    token = (os.getenv("AGENT_INTERNAL_TOKEN") or "").strip()
    if not runner_url or not token:
        return
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(
                f"{runner_url}/settings/sync",
                json={"overrides": overrides},
                headers={"X-Agent-Internal-Token": token},
            )
    except Exception:
        logger.debug("Best-effort mcp-runner settings sync failed", exc_info=True)


async def load_startup_settings(session: AsyncSession, *, tenant_id: str) -> dict[str, Any]:
    row = await session.get(PlatformSettingsModel, tenant_id)
    overrides = dict(row.settings_json or {}) if row else {}
    set_runtime_overrides(overrides)
    return overrides


async def get_settings_view(session: AsyncSession, *, tenant_id: str, can_edit: bool) -> dict[str, Any]:
    row = await session.get(PlatformSettingsModel, tenant_id)
    overrides = dict(row.settings_json or {}) if row else {}
    items = []
    for spec in SETTING_SPECS:
        k = spec["key"]
        items.append(
            {
                **spec,
                "env_default": _env_default_value(spec),
                "effective_value": _effective_value(spec, overrides),
                "overridden": k in overrides,
            }
        )
    return {
        "tenant_id": tenant_id,
        "can_edit": can_edit,
        "updated_by": row.updated_by if row else "env",
        "updated_at_wib": format_wib(row.updated_at) if row else "ENV default",
        "settings": items,
    }


async def update_platform_settings(
    session: AsyncSession,
    *,
    tenant_id: str,
    updates: dict[str, Any],
    actor: str,
) -> dict[str, Any]:
    cleaned = validate_setting_updates(updates)
    row = await session.get(PlatformSettingsModel, tenant_id)
    if row is None:
        row = PlatformSettingsModel(tenant_id=tenant_id, settings_json={})
        session.add(row)
    merged = dict(row.settings_json or {})
    merged.update(cleaned)
    row.settings_json = merged
    row.updated_by = actor
    row.updated_at = utc_now()

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="settings.updated",
        actor=actor,
        payload={"changed_keys": sorted(cleaned.keys()), "values": cleaned},
    )
    await session.commit()
    await session.refresh(row)

    set_runtime_overrides(merged)
    await sync_overrides_to_mcp_runner(merged)
    return await get_settings_view(session, tenant_id=tenant_id, can_edit=True)


async def reset_platform_settings(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor: str,
) -> dict[str, Any]:
    row = await session.get(PlatformSettingsModel, tenant_id)
    if row is not None:
        row.settings_json = {}
        row.updated_by = actor
        row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="settings.reset",
        actor=actor,
        payload={"action": "reset_to_env_defaults"},
    )
    await session.commit()
    set_runtime_overrides({})
    await sync_overrides_to_mcp_runner({})
    return await get_settings_view(session, tenant_id=tenant_id, can_edit=True)
