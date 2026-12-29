"""Centralized runtime configuration and fail-closed production guards."""

from __future__ import annotations

import os

PLACEHOLDER_MARKERS = ("change-me", "dev_only", "placeholder", "example")


def is_production() -> bool:
    return os.getenv("ENV", "development").strip().lower() == "production"


def is_placeholder_secret(value: str | None, *, min_len: int = 24) -> bool:
    v = (value or "").strip()
    if len(v) < min_len:
        return True
    low = v.lower()
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def validate_runtime_env(service: str) -> None:
    """Fail fast in ENV=production when secrets, DB, NATS, or LLM config are missing/weak."""
    if not is_production():
        return

    if os.getenv("DEV_MODE", "false").strip().lower() in {"1", "true", "yes"}:
        raise RuntimeError("DEV_MODE=true is forbidden when ENV=production.")

    if service == "api":
        if is_placeholder_secret(os.getenv("JWT_SECRET_KEY")):
            raise RuntimeError("JWT_SECRET_KEY must be a strong non-placeholder secret in production.")
        if is_placeholder_secret(os.getenv("AGENT_INTERNAL_TOKEN")):
            raise RuntimeError("AGENT_INTERNAL_TOKEN must be a strong non-placeholder secret in production.")
        db_url = os.getenv("DATABASE_URL", "")
        if not db_url.startswith("postgresql+asyncpg://"):
            raise RuntimeError("DATABASE_URL must use postgresql+asyncpg:// in production.")
        if not os.getenv("NATS_URL", "").strip():
            raise RuntimeError("NATS_URL is required in production.")
        if is_placeholder_secret(os.getenv("SECRETS_MASTER_KEY"), min_len=32):
            raise RuntimeError("SECRETS_MASTER_KEY must be a strong non-placeholder secret in production.")
    elif service == "mcp-runner":
        if is_placeholder_secret(os.getenv("AGENT_INTERNAL_TOKEN")):
            raise RuntimeError("AGENT_INTERNAL_TOKEN must be a strong non-placeholder secret in production.")
    elif service == "agent-runtime":
        if is_placeholder_secret(os.getenv("AGENT_INTERNAL_TOKEN")):
            raise RuntimeError("AGENT_INTERNAL_TOKEN must be a strong non-placeholder secret in production.")
        if not os.getenv("NATS_URL", "").strip():
            raise RuntimeError("NATS_URL is required in production.")
        if not os.getenv("BIFROST_URL", "").strip():
            raise RuntimeError("BIFROST_URL is required in production.")
