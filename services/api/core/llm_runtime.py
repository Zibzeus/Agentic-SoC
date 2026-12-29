"""Unified tenant-aware Bifrost LLM runtime with CPU-safe semaphore & FinOps metering."""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.config import is_production
from packages.shared.llm_gateway import BifrostClient, is_zero_cost_model
from packages.shared.time_utils import utc_now
from services.api.db.models import AIProviderConfigModel, LLMUsageLedgerModel

# Serialize local CPU-only ollama/* calls so concurrent Swarms don't starve or OOM host RAM.
_LOCAL_OLLAMA_SEMAPHORE = asyncio.Semaphore(1)


def should_use_live_llm() -> bool:
    """Return True in production or when LIVE_LLM_ENABLED=true."""
    if is_production():
        return True
    return os.getenv("LIVE_LLM_ENABLED", "").lower() in {"1", "true", "yes"}


_CLOUD_MODEL_PREFIXES = ("gpt-", "o1-", "o3-", "o4-", "claude-", "gemini-")


def normalize_bifrost_model(model: str, enabled_providers: set[str]) -> str:
    """Ensure model ID carries a Bifrost provider prefix when unambiguous."""
    cleaned = (model or "").strip()
    if not cleaned:
        return os.getenv("BIFROST_DEFAULT_MODEL", "ollama/foundation-sec-8b-reasoning")
    if "/" in cleaned:
        return cleaned
    low = cleaned.lower()
    if "openai_compatible" in enabled_providers:
        return f"openai_compatible/{cleaned}"
    if low.startswith(("gpt-", "o1-", "o3-", "o4-")):
        return f"openai/{cleaned}" if "openai" in enabled_providers else cleaned
    if low.startswith("claude-"):
        return f"anthropic/{cleaned}" if "anthropic" in enabled_providers else cleaned
    if low.startswith("gemini-"):
        return f"gemini/{cleaned}" if "gemini" in enabled_providers else cleaned
    return f"ollama/{cleaned}" if "ollama" in enabled_providers and not low.startswith(_CLOUD_MODEL_PREFIXES) else cleaned


async def resolve_tier_model(
    session: AsyncSession,
    *,
    tenant_id: str,
    tier: str,
    explicit_model: str | None = None,
) -> tuple[str, set[str]]:
    """Resolve model for a given agent tier (L1/L2/L3/hunt/chat) from tenant AI config."""
    row = await session.get(AIProviderConfigModel, tenant_id)
    enabled: set[str] = {"ollama"}
    tier_map: dict[str, Any] = {}
    default_model = os.getenv("BIFROST_DEFAULT_MODEL", "ollama/foundation-sec-8b-reasoning")
    if row is not None:
        tier_map = dict(row.tier_models_json or {})
        default_model = str(row.default_model or default_model)
        enabled = {
            k for k, v in (row.providers_json or {}).items() if isinstance(v, dict) and v.get("enabled")
        } or {"ollama"}

    chosen = (
        (explicit_model or "").strip()
        or str(tier_map.get(tier) or "").strip()
        or str(tier_map.get(tier.lower()) or "").strip()
        or str(tier_map.get(tier.upper()) or "").strip()
        or default_model
    )
    return normalize_bifrost_model(chosen, enabled), enabled


async def invoke_tenant_llm(
    session: AsyncSession,
    *,
    tenant_id: str,
    tier: str,
    messages: list[dict[str, str]],
    explicit_model: str | None = None,
    max_tokens: int = 512,
    temperature: float = 0.15,
    hunt_id: str | None = None,
    actor: str = "system",
    timeout_seconds: float = 180.0,
) -> dict[str, Any]:
    """Call real Bifrost gateway with FinOps budget gate, strict fail-closed errors, and ledger metering."""
    from services.api.core.deep_hunt import FinOpsBudgetExceededError, evaluate_finops_budget

    model, _ = await resolve_tier_model(
        session, tenant_id=tenant_id, tier=tier, explicit_model=explicit_model
    )
    budget = await evaluate_finops_budget(session, tenant_id=tenant_id)
    routing_note = f"tier:{tier}"
    fallback_active = False

    if budget.status == "exceeded" and not is_zero_cost_model(model):
        if budget.policy.ollama_fallback_enabled and budget.policy.ollama_fallback_model:
            model = budget.policy.ollama_fallback_model
            routing_note = f"budget_auto_fallback_ollama:{model}"
            fallback_active = True
        else:
            raise FinOpsBudgetExceededError(
                "Tenant FinOps budget cap reached and Ollama auto-fallback is disabled."
            )
    elif budget.status in {"warning", "critical"}:
        routing_note = f"budget_{budget.status}:{budget.max_pct}%"

    bifrost_url = (os.getenv("BIFROST_URL") or "http://127.0.0.1:7108").rstrip("/")
    client = BifrostClient(
        base_url=bifrost_url,
        default_model=model,
        offline_fallback=False,
        timeout_seconds=timeout_seconds,
    )

    t0 = time.perf_counter()
    try:
        if model.lower().startswith("ollama/"):
            async with _LOCAL_OLLAMA_SEMAPHORE:
                resp = await client.chat_completion(
                    messages=messages,
                    model=model,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    allow_offline_fallback=False,
                )
        else:
            resp = await client.chat_completion(
                messages=messages,
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_offline_fallback=False,
            )
    except Exception as exc:
        if fallback_active:
            raise FinOpsBudgetExceededError(
                "Tenant FinOps budget cap reached and Ollama fallback is unavailable."
            ) from exc
        raise

    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    usage = dict(resp.get("usage") or {})
    p_tok = int(usage.get("prompt_tokens") or 0)
    c_tok = int(usage.get("completion_tokens") or 0)
    total_tok = int(usage.get("total_tokens") or (p_tok + c_tok))
    est_usd = 0.0 if fallback_active or is_zero_cost_model(model) else float(usage.get("estimated_usd") or 0.0)

    session.add(
        LLMUsageLedgerModel(
            id=f"llm-{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            hunt_id=hunt_id,
            model=model,
            mode="bifrost",
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            total_tokens=total_tok,
            estimated_usd=est_usd,
            created_at=utc_now(),
        )
    )
    await session.flush()

    return {
        "content": str(resp.get("content") or ""),
        "model": str(resp.get("model") or model),
        "mode": "bifrost",
        "latency_ms": latency_ms,
        "routing_note": routing_note,
        "usage": {
            "prompt_tokens": p_tok,
            "completion_tokens": c_tok,
            "total_tokens": total_tok,
            "estimated_usd": est_usd,
        },
        "actor": actor,
    }
