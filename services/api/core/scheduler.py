"""Always-on tenant background scheduler (CISA KEV, SLA watchdog, TAXII 2.1, SIEM REST poll)."""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.config import is_production
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.stix_taxii import sync_cisa_kev_feed, sync_taxii_feed
from services.api.db.models import IntegrationModel, ScheduledJobModel, TaxiiFeedModel
from services.api.deps import set_tenant_rls
from services.connectors.pull_adapters import PULL_ADAPTER_IDS

logger = logging.getLogger(__name__)

DEFAULT_JOBS: tuple[dict[str, Any], ...] = (
    {
        "slug": "cisa_kev",
        "job_kind": "cisa_kev",
        "name": "CISA KEV Auto-Sync",
        "interval_minutes": 1440,
        "enabled": True,
        "config": {"limit": 100},
    },
    {
        "slug": "public_ti_sync",
        "job_kind": "public_ti_sync",
        "name": "Public TI Feeds (Feodo / CINS / Blocklist.de)",
        "interval_minutes": 360,
        "enabled": True,
        "config": {"feeds": ["feodo", "cins"], "limit": 50},
    },
    {
        "slug": "sla_watchdog",
        "job_kind": "sla_watchdog",
        "name": "Case SLA Breach Watchdog",
        "interval_minutes": 5,
        "enabled": True,
        "config": {},
    },
    {
        "slug": "taxii_sync",
        "job_kind": "taxii_sync",
        "name": "TAXII 2.1 Enabled Feeds Sync",
        "interval_minutes": 360,
        "enabled": False,
        "config": {"limit": 100},
    },
    {
        "slug": "siem_poll",
        "job_kind": "siem_poll",
        "name": "SIEM REST Sources Poll",
        "interval_minutes": 15,
        "enabled": False,
        "config": {},
    },
)


def _job_id(tenant_id: str, slug: str) -> str:
    return f"job-{slug}" if tenant_id == "default-soc" else f"job-{slug}-{tenant_id[:8]}"


def _serialize_job(row: ScheduledJobModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "job_kind": row.job_kind,
        "name": row.name,
        "interval_minutes": row.interval_minutes,
        "enabled": bool(row.enabled),
        "config": dict(row.config_json or {}),
        "last_run_at_wib": format_wib(row.last_run_at) if row.last_run_at else NOT_RECORDED,
        "next_run_at_wib": format_wib(row.next_run_at) if row.next_run_at else NOT_RECORDED,
        "last_status": row.last_status,
        "last_summary": row.last_summary,
        "updated_by": row.updated_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


async def ensure_default_jobs(session: AsyncSession, *, tenant_id: str) -> None:
    await set_tenant_rls(session, tenant_id)
    existing = {
        r.job_kind
        for r in (
            await session.execute(select(ScheduledJobModel).where(ScheduledJobModel.tenant_id == tenant_id))
        ).scalars().all()
    }
    added = False
    now = utc_now()
    for spec in DEFAULT_JOBS:
        if spec["job_kind"] in existing:
            continue
        session.add(
            ScheduledJobModel(
                id=_job_id(tenant_id, spec["slug"]),
                tenant_id=tenant_id,
                job_kind=spec["job_kind"],
                name=spec["name"],
                interval_minutes=spec["interval_minutes"],
                enabled=spec["enabled"],
                config_json=dict(spec["config"]),
                next_run_at=now + timedelta(minutes=spec["interval_minutes"]) if spec["enabled"] else None,
                last_status="never",
                last_summary="",
                updated_by="system",
                updated_at=now,
            )
        )
        added = True
    if added:
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
        await set_tenant_rls(session, tenant_id)


async def list_scheduled_jobs(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    await ensure_default_jobs(session, tenant_id=tenant_id)
    rows = (
        await session.execute(
            select(ScheduledJobModel)
            .where(ScheduledJobModel.tenant_id == tenant_id)
            .order_by(ScheduledJobModel.name.asc())
        )
    ).scalars().all()
    return [_serialize_job(r) for r in rows]


async def update_scheduled_job(
    session: AsyncSession,
    *,
    tenant_id: str,
    job_id: str,
    interval_minutes: int | None = None,
    enabled: bool | None = None,
    config: dict[str, Any] | None = None,
    actor: str,
) -> dict[str, Any]:
    await ensure_default_jobs(session, tenant_id=tenant_id)
    row = await session.get(ScheduledJobModel, job_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Scheduled job '{job_id}' not found.")
    if interval_minutes is not None:
        row.interval_minutes = max(1, min(10080, int(interval_minutes)))
    if enabled is not None:
        row.enabled = bool(enabled)
    if config is not None:
        row.config_json = dict(config)
    now = utc_now()
    row.next_run_at = now + timedelta(minutes=row.interval_minutes) if row.enabled else None
    row.updated_by = actor
    row.updated_at = now
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="scheduler.job_updated",
        actor=actor,
        payload={"job_id": job_id, "enabled": row.enabled, "interval_minutes": row.interval_minutes},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    await session.refresh(row)
    return _serialize_job(row)


async def run_scheduled_job_now(
    session: AsyncSession,
    *,
    tenant_id: str,
    job_id: str,
    actor: str = "scheduler",
) -> dict[str, Any]:
    from services.api.core.correlation import evaluate_sla_watchdog

    await ensure_default_jobs(session, tenant_id=tenant_id)
    row = await session.get(ScheduledJobModel, job_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Scheduled job '{job_id}' not found.")

    status_str = "ok"
    summary = ""
    try:
        if row.job_kind == "cisa_kev":
            limit = int((row.config_json or {}).get("limit", 100))
            res = await sync_cisa_kev_feed(session, tenant_id=tenant_id, actor=actor, limit=limit)
            summary = f"CISA KEV v{res.get('catalog_version')}: +{res['ingested']} new, {res['skipped']} skipped, {res['resweep_matches']} hit(s)."
        elif row.job_kind == "sla_watchdog":
            res = await evaluate_sla_watchdog(session, tenant_id=tenant_id, actor=actor)
            summary = f"Checked {res['open_cases']} open case(s), newly breached={res['newly_breached']}."
        elif row.job_kind == "taxii_sync":
            feeds = (
                await session.execute(
                    select(TaxiiFeedModel).where(
                        TaxiiFeedModel.tenant_id == tenant_id,
                        TaxiiFeedModel.enabled.is_(True),
                    )
                )
            ).scalars().all()
            total_new = 0
            for f in feeds:
                r = await sync_taxii_feed(session, tenant_id=tenant_id, feed_id=f.id, actor=actor)
                total_new += int(r.get("ingested", 0))
            summary = f"Synced {len(feeds)} enabled TAXII feed(s), +{total_new} new IOC(s)."
        elif row.job_kind == "public_ti_sync":
            from services.api.core.enrichment import sync_public_ti_feed

            cfg = dict(row.config_json or {})
            feed_list = list(cfg.get("feeds") or ["feodo", "cins"])
            lim = int(cfg.get("limit", 50))
            added_total = 0
            for fk in feed_list:
                r = await sync_public_ti_feed(
                    session, tenant_id=tenant_id, feed_kind=str(fk), actor=actor, limit=lim
                )
                added_total += int(r.get("ingested", 0))
            summary = f"Synced {len(feed_list)} public TI feed(s) ({', '.join(map(str, feed_list))}): +{added_total} new IOC(s)."
        elif row.job_kind == "siem_poll":
            from services.api.core.integrations import pull_integration_alerts

            int_rows = (
                await session.execute(
                    select(IntegrationModel).where(
                        IntegrationModel.tenant_id == tenant_id,
                        IntegrationModel.enabled.is_(True),
                    )
                )
            ).scalars().all()
            targets = [i for i in int_rows if (i.base_id or i.id).lower() in PULL_ADAPTER_IDS]
            if not targets:
                summary = "No enabled pull integrations configured (add CrowdStrike, ExtraHop, Wazuh, Elastic, Splunk, or Graylog)."
            else:
                pulled_new = 0
                errs: list[str] = []
                for it in targets:
                    try:
                        pr = await pull_integration_alerts(
                            session, tenant_id=tenant_id, integration_id=it.id, actor=actor, limit=50
                        )
                        pulled_new += int(pr.get("ingested", 0))
                    except Exception as exc:
                        errs.append(f"{it.id}: {str(exc)[:60]}")
                summary = f"Polled {len(targets)} pull connector(s): +{pulled_new} new finding(s)." + (
                    f" Errors: {'; '.join(errs)}" if errs else ""
                )
                if errs and pulled_new == 0:
                    status_str = "error"
        else:
            status_str = "error"
            summary = f"Unknown job_kind '{row.job_kind}'."
    except Exception as exc:
        status_str = "error"
        summary = str(exc)[:240]

    await set_tenant_rls(session, tenant_id)
    refreshed = await session.get(ScheduledJobModel, job_id)
    now = utc_now()
    if refreshed is not None:
        refreshed.last_run_at = now
        refreshed.next_run_at = now + timedelta(minutes=refreshed.interval_minutes) if refreshed.enabled else None
        refreshed.last_status = status_str
        refreshed.last_summary = summary
        refreshed.updated_at = now
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="scheduler.job_ran",
        actor=actor,
        payload={"job_id": job_id, "job_kind": row.job_kind, "status": status_str, "summary": summary},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    return _serialize_job(await session.get(ScheduledJobModel, job_id))  # type: ignore[arg-type]


async def scheduler_background_loop(app: Any) -> None:
    """Periodic background loop ticking every 60s in production or when SCHEDULER_ENABLED=true."""
    if not is_production() and os.getenv("SCHEDULER_ENABLED", "false").lower() not in {"1", "true", "yes"}:
        return
    default_tid = os.getenv("DEFAULT_TENANT_ID", "default-soc")
    await asyncio.sleep(15)
    while True:
        try:
            async with app.state.db.session_maker() as session:
                await ensure_default_jobs(session, tenant_id=default_tid)
                now = utc_now()
                rows = (
                    await session.execute(
                        select(ScheduledJobModel).where(
                            ScheduledJobModel.tenant_id == default_tid,
                            ScheduledJobModel.enabled.is_(True),
                        )
                    )
                ).scalars().all()
                due_ids = [r.id for r in rows if r.next_run_at is None or r.next_run_at <= now]
                for jid in due_ids:
                    await run_scheduled_job_now(session, tenant_id=default_tid, job_id=jid, actor="system:scheduler")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Scheduler tick error: %s", exc)
        await asyncio.sleep(60)
