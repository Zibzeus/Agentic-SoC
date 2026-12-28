"""Federation registry, Source Health Judge state machine, and Install Readiness evaluator."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    InstallReadinessRead,
    SourceConfigCreate,
    SourceHealthRead,
    SourceHealthState,
    SourceKind,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.db.models import SourceModel

UNHEALTHY_FAILURE_THRESHOLD = 3


def judge_source_health(source: SourceModel) -> SourceHealthState:
    """Compute canonical Source Health state modeled on Vigil's state machine."""
    if not source.enabled:
        return SourceHealthState.SWITCHED_OFF
    if source.last_attempt_at is None:
        return SourceHealthState.NO_ATTEMPT_YET
    if source.consecutive_failures >= UNHEALTHY_FAILURE_THRESHOLD:
        return SourceHealthState.UNHEALTHY
    if source.consecutive_failures > 0:
        return SourceHealthState.FAILING_ONCE
    return SourceHealthState.HEALTHY


def to_source_health_read(source: SourceModel) -> SourceHealthRead:
    state = judge_source_health(source)
    return SourceHealthRead(
        id=source.id,
        tenant_id=source.tenant_id,
        name=source.name,
        kind=SourceKind(source.kind),
        enabled=source.enabled,
        autonomy_tier=source.autonomy_tier,  # type: ignore[arg-type]
        health_state=state,
        consecutive_failures=source.consecutive_failures,
        dropped_total=source.dropped_total,
        last_attempt_wib=format_wib(source.last_attempt_at),
        last_data_wib=format_wib(source.last_data_at),
        last_error=source.last_error or NOT_RECORDED,
    )


async def create_or_update_source(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: SourceConfigCreate,
) -> SourceHealthRead:
    sid = payload.id or f"src-{payload.kind.value}-{uuid.uuid4().hex[:8]}"
    existing = await session.get(SourceModel, sid)
    if existing:
        if existing.tenant_id != tenant_id:
            raise PermissionError("Cross-tenant source modification forbidden.")
        existing.name = payload.name
        existing.kind = payload.kind.value
        existing.config_json = payload.config
        existing.enabled = payload.enabled
        existing.health_state = judge_source_health(existing).value
        row = existing
    else:
        row = SourceModel(
            id=sid,
            tenant_id=tenant_id,
            name=payload.name,
            kind=payload.kind.value,
            config_json=payload.config,
            enabled=payload.enabled,
            autonomy_tier=payload.autonomy_tier.value,
            health_state=(
                SourceHealthState.NO_ATTEMPT_YET.value
                if payload.enabled
                else SourceHealthState.SWITCHED_OFF.value
            ),
        )
        session.add(row)
    await session.commit()
    await session.refresh(row)
    return to_source_health_read(row)


async def list_sources(session: AsyncSession, *, tenant_id: str = "default-soc") -> list[SourceHealthRead]:
    stmt = select(SourceModel).where(SourceModel.tenant_id == tenant_id).order_by(SourceModel.created_at.asc())
    rows = (await session.execute(stmt)).scalars().all()
    return [to_source_health_read(r) for r in rows]


async def record_source_attempt(
    session: AsyncSession,
    *,
    source: SourceModel,
    succeeded: bool,
    received_data: bool = False,
    error_message: str | None = None,
) -> SourceModel:
    now = utc_now()
    source.last_attempt_at = now
    if succeeded:
        source.consecutive_failures = 0
        source.last_error = None
        if received_data:
            source.last_data_at = now
    else:
        source.consecutive_failures += 1
        source.last_error = error_message or "Sync failed"
    source.health_state = judge_source_health(source).value
    await session.commit()
    await session.refresh(source)
    return source


async def evaluate_install_readiness(
    session: AsyncSession,
    *,
    tenant_id: str,
    nats_connected: bool,
    bifrost_url: str,
) -> InstallReadinessRead:
    sources = await list_sources(session, tenant_id=tenant_id)
    enabled = [s for s in sources if s.enabled]
    unhealthy = [s for s in enabled if s.health_state == SourceHealthState.UNHEALTHY]
    checks: dict[str, dict[str, Any]] = {
        "database": {"ok": True, "detail": "Connected"},
        "sources_configured": {
            "ok": len(enabled) > 0,
            "detail": f"{len(enabled)} enabled source(s)" if enabled else "No alert sources enabled yet",
        },
        "source_health": {
            "ok": len(unhealthy) == 0,
            "detail": f"{len(unhealthy)} unhealthy source(s)" if unhealthy else "No unhealthy sources",
        },
        "nats_jetstream": {
            "ok": nats_connected,
            "detail": "Connected" if nats_connected else "Fallback mode (NATS unreachable)",
        },
        "bifrost_gateway": {
            "ok": bool(bifrost_url),
            "detail": bifrost_url or NOT_RECORDED,
        },
    }
    ready = checks["database"]["ok"] and checks["sources_configured"]["ok"] and checks["source_health"]["ok"]
    summary = (
        "Platform ready for operations."
        if ready
        else "Setup incomplete: enable at least one healthy alert source."
    )
    return InstallReadinessRead(ready=ready, checks=checks, summary=summary)
