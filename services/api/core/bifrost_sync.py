"""Dynamic provider & encrypted-key synchronization into Bifrost v2.2.x Admin API."""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import decrypt_secret
from packages.shared.time_utils import format_wib, utc_now
from services.api.db.models import AIProviderConfigModel

logger = logging.getLogger(__name__)


def _bifrost_url() -> str:
    return (os.getenv("BIFROST_URL") or "").strip().rstrip("/")


async def fetch_bifrost_models() -> dict[str, Any]:
    """Fetch live routable models directly from Bifrost GET /v1/models."""
    base = _bifrost_url()
    if not base:
        return {"reachable": False, "bifrost_url": "", "models": [], "count": 0, "error": "BIFROST_URL unset"}
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.get(f"{base}/v1/models")
            resp.raise_for_status()
            body = resp.json()
        raw = body.get("data") if isinstance(body, dict) else []
        models = sorted(
            dict.fromkeys(
                str(item["id"]).strip()
                for item in (raw or [])
                if isinstance(item, dict) and item.get("id")
            )
        )
        return {"reachable": True, "bifrost_url": base, "models": models, "count": len(models), "error": None}
    except Exception as exc:
        return {"reachable": False, "bifrost_url": base, "models": [], "count": 0, "error": str(exc)[:240]}


async def _upsert_bifrost_key(
    client: httpx.AsyncClient,
    *,
    base: str,
    provider_name: str,
    key_name: str,
    payload: dict[str, Any],
) -> None:
    keys_resp = await client.get(f"{base}/api/providers/{provider_name}/keys")
    existing_keys = (keys_resp.json().get("keys") or []) if keys_resp.status_code == 200 else []
    target = next((k for k in existing_keys if k.get("name") == key_name), None)
    if target and target.get("id"):
        resp = await client.put(f"{base}/api/providers/{provider_name}/keys/{target['id']}", json=payload)
    else:
        resp = await client.post(f"{base}/api/providers/{provider_name}/keys", json=payload)
    if resp.status_code >= 400:
        raise RuntimeError(f"Key upsert failed ({resp.status_code}): {resp.text[:220]}")


async def sync_providers_to_bifrost(session: AsyncSession, *, tenant_id: str) -> dict[str, Any]:
    """Synchronize tenant AI provider URLs and decrypted enc:v2-pq keys into Bifrost."""
    base = _bifrost_url()
    admin_pw = (os.getenv("BIFROST_ADMIN_PASSWORD") or "").strip()
    admin_user = (os.getenv("BIFROST_ADMIN_USERNAME") or "agentic-soc").strip()
    now_wib = format_wib(utc_now())

    if not base or not admin_pw:
        return {
            "synced": False,
            "bifrost_url": base,
            "providers_synced": [],
            "bifrost_models_count": 0,
            "errors": ["BIFROST_URL or BIFROST_ADMIN_PASSWORD not configured."],
            "synced_at_wib": now_wib,
        }

    row = await session.get(AIProviderConfigModel, tenant_id)
    raw_providers: dict[str, dict[str, Any]] = dict(row.providers_json or {}) if row else {}
    if "ollama" not in raw_providers:
        raw_providers["ollama"] = {
            "enabled": True,
            "base_url": os.getenv("OLLAMA_URL", "http://ollama:11434"),
            "api_key": "",
        }

    synced: list[str] = []
    errors: list[str] = []

    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            login = await client.post(
                f"{base}/api/session/login",
                json={"username": admin_user, "password": admin_pw},
            )
            if login.status_code >= 400:
                return {
                    "synced": False,
                    "bifrost_url": base,
                    "providers_synced": [],
                    "bifrost_models_count": 0,
                    "errors": [f"Bifrost admin login failed ({login.status_code})."],
                    "synced_at_wib": now_wib,
                }

            prov_list_resp = await client.get(f"{base}/api/providers")
            existing_names = {
                str(p.get("name"))
                for p in ((prov_list_resp.json().get("providers") or []) if prov_list_resp.status_code == 200 else [])
            }

            for pname, pcfg in raw_providers.items():
                if not isinstance(pcfg, dict) or not pcfg.get("enabled"):
                    continue
                base_url = str(pcfg.get("base_url") or "").strip().rstrip("/")
                enc_key = str(pcfg.get("api_key") or "").strip()
                plain_key = (
                    decrypt_secret(enc_key, tenant_id=tenant_id, record_id=f"ai:{pname}", field_name="api_key")
                    if enc_key
                    else ""
                )
                key_name = f"agentic-soc-{pname}"

                try:
                    if pname == "ollama":
                        if not base_url:
                            continue
                        if "ollama" not in existing_names:
                            await client.post(
                                f"{base}/api/providers",
                                json={
                                    "provider": "ollama",
                                    "network_config": {"allow_private_network": True, "default_request_timeout_in_seconds": 300},
                                },
                            )
                        await _upsert_bifrost_key(
                            client,
                            base=base,
                            provider_name="ollama",
                            key_name=key_name,
                            payload={
                                "name": key_name,
                                "value": {"value": ""},
                                "models": ["*"],
                                "weight": 1,
                                "ollama_key_config": {"url": {"value": base_url}},
                            },
                        )
                        synced.append(pname)
                    elif pname == "openai_compatible":
                        if not base_url:
                            continue
                        prov_body = {
                            "provider": "openai_compatible",
                            "custom_provider_config": {"base_provider_type": "openai"},
                            "network_config": {
                                "base_url": base_url,
                                "allow_private_network": True,
                                "default_request_timeout_in_seconds": 300,
                            },
                        }
                        if pname in existing_names:
                            up = await client.put(f"{base}/api/providers/{pname}", json=prov_body)
                        else:
                            up = await client.post(f"{base}/api/providers", json=prov_body)
                        if up.status_code >= 400:
                            raise RuntimeError(f"Provider upsert failed ({up.status_code}): {up.text[:220]}")
                        await _upsert_bifrost_key(
                            client,
                            base=base,
                            provider_name=pname,
                            key_name=key_name,
                            payload={
                                "name": key_name,
                                "value": {"value": plain_key or "local"},
                                "models": ["*"],
                                "weight": 1,
                            },
                        )
                        synced.append(pname)
                    elif pname in {"openai", "anthropic", "gemini"} and plain_key:
                        await _upsert_bifrost_key(
                            client,
                            base=base,
                            provider_name=pname,
                            key_name=key_name,
                            payload={
                                "name": key_name,
                                "value": {"value": plain_key},
                                "models": ["*"],
                                "weight": 1,
                            },
                        )
                        synced.append(pname)
                except Exception as exc:
                    errors.append(f"{pname}: {str(exc)[:200]}")
                    logger.warning("Bifrost sync warning for %s: %s", pname, exc)
    except Exception as exc:
        errors.append(str(exc)[:200])

    models_info = await fetch_bifrost_models()
    return {
        "synced": len(errors) == 0 and bool(models_info["reachable"]),
        "bifrost_url": base,
        "providers_synced": synced,
        "bifrost_models_count": models_info["count"],
        "errors": errors,
        "synced_at_wib": now_wib,
    }
