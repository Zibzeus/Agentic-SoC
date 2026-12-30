"""Outbound Alerting Channels, Background Scheduler, and SLA Summary routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import Role
from services.api.core.alerting import (
    create_channel,
    delete_channel,
    list_channels,
    list_deliveries,
    test_channel,
)
from services.api.core.correlation import get_sla_summary
from services.api.core.scheduler import (
    list_scheduled_jobs,
    run_scheduled_job_now,
    update_scheduled_job,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["alerting-scheduler-sla"])
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


class AlertChannelCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    channel_type: str = Field(min_length=1, max_length=32)
    target_url: str = Field(default="", max_length=1000)
    secret: str = Field(default="", max_length=1000)
    chat_id: str = Field(default="", max_length=160)
    events: list[str] = Field(default_factory=list)
    enabled: bool = True


class ScheduledJobPatchRequest(BaseModel):
    interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    enabled: bool | None = None
    config: dict[str, Any] | None = None


@router.get("/alerting/channels")
async def api_list_alert_channels(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_channels(session, tenant_id=actor.tenant_id)


@router.post("/alerting/channels", status_code=status.HTTP_201_CREATED)
async def api_create_alert_channel(
    payload: AlertChannelCreateRequest,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await create_channel(
            session,
            tenant_id=actor.tenant_id,
            name=payload.name,
            channel_type=payload.channel_type,
            target_url=payload.target_url,
            secret=payload.secret,
            chat_id=payload.chat_id,
            events=payload.events or None,
            enabled=payload.enabled,
            actor=actor.username,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/alerting/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_alert_channel(
    channel_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_channel(session, tenant_id=actor.tenant_id, channel_id=channel_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/alerting/channels/{channel_id}/test")
async def api_test_alert_channel(
    channel_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await test_channel(session, tenant_id=actor.tenant_id, channel_id=channel_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/alerting/deliveries")
async def api_list_alert_deliveries(
    limit: int = Query(default=50, ge=1, le=200),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_deliveries(session, tenant_id=actor.tenant_id, limit=limit)


@router.get("/scheduler/jobs")
async def api_list_scheduler_jobs(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_scheduled_jobs(session, tenant_id=actor.tenant_id)


@router.patch("/scheduler/jobs/{job_id}")
async def api_patch_scheduler_job(
    job_id: str,
    payload: ScheduledJobPatchRequest,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await update_scheduled_job(
            session,
            tenant_id=actor.tenant_id,
            job_id=job_id,
            interval_minutes=payload.interval_minutes,
            enabled=payload.enabled,
            config=payload.config,
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/scheduler/jobs/{job_id}/run")
async def api_run_scheduler_job(
    job_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await run_scheduled_job_now(session, tenant_id=actor.tenant_id, job_id=job_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/sla/summary")
async def api_get_sla_summary(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    return await get_sla_summary(session, tenant_id=actor.tenant_id)


@router.get("/onboarding/checklist")
async def api_get_onboarding_checklist(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    from sqlalchemy import func, select

    from packages.shared.runtime_config import get_bool_setting
    from services.api.db.models import (
        AIProviderConfigModel,
        IntegrationModel,
        IOCModel,
        NotificationChannelModel,
    )
    from services.connectors.pull_adapters import CONTAINMENT_ADAPTER_IDS, PULL_ADAPTER_IDS

    tid = actor.tenant_id
    ints = (
        await session.execute(
            select(IntegrationModel).where(IntegrationModel.tenant_id == tid, IntegrationModel.enabled.is_(True))
        )
    ).scalars().all()
    pull_count = sum(1 for i in ints if (i.base_id or i.id).lower() in PULL_ADAPTER_IDS)
    contain_count = sum(1 for i in ints if (i.base_id or i.id).lower() in CONTAINMENT_ADAPTER_IDS)
    syslog_on = get_bool_setting("syslog_listener_enabled", "SYSLOG_LISTENER_ENABLED", True)
    ioc_count = int(
        (await session.execute(select(func.count(IOCModel.id)).where(IOCModel.tenant_id == tid))).scalar() or 0
    )
    ai_cfg = await session.get(AIProviderConfigModel, tid)
    ai_ready = bool(ai_cfg and (ai_cfg.tier_models_json or ai_cfg.providers_json))
    ch_count = int(
        (
            await session.execute(
                select(func.count(NotificationChannelModel.id)).where(
                    NotificationChannelModel.tenant_id == tid,
                    NotificationChannelModel.enabled.is_(True),
                )
            )
        ).scalar()
        or 0
    )
    dry_run = get_bool_setting("containment_dry_run", "CONTAINMENT_DRY_RUN", True)

    items = [
        {
            "key": "telemetry",
            "title": "Telemetry Source Connected",
            "ok": pull_count > 0 or syslog_on,
            "detail": f"{pull_count} pull connector(s) · Syslog :5514 {'ON' if syslog_on else 'OFF'}",
            "tab": "sources",
        },
        {
            "key": "threat_intel",
            "title": "Live Threat Intel Populated",
            "ok": ioc_count > 0,
            "detail": f"{ioc_count} real IOC(s) loaded (CISA KEV / public feeds / TAXII)",
            "tab": "learning",
        },
        {
            "key": "ai_gateway",
            "title": "AI Gateway (Bifrost) Ready",
            "ok": ai_ready,
            "detail": "Tier models & provider sync configured" if ai_ready else "Configure AI provider in Bifrost",
            "tab": "ai",
        },
        {
            "key": "alerting",
            "title": "Outbound Alerting Channel",
            "ok": ch_count > 0,
            "detail": f"{ch_count} active channel(s)" if ch_count > 0 else "Add Telegram, Slack, Discord, Teams, or Webhook",
            "tab": "alerts",
        },
        {
            "key": "containment",
            "title": "4-Eyes Containment Posture",
            "ok": contain_count > 0,
            "detail": f"{contain_count} connector(s) · Mode: {'DRY-RUN' if dry_run else 'LIVE'}",
            "tab": "config",
        },
    ]
    ready_count = sum(1 for item in items if item["ok"])
    return {
        "ready_count": ready_count,
        "total_count": len(items),
        "pct": round((ready_count / len(items)) * 100),
        "items": items,
    }


class EvidenceCrawlRequest(BaseModel):
    trigger_mode: str = "manual"
    run_ai_synthesis: bool | None = None


@router.post("/findings/{finding_id}/crawl", status_code=status.HTTP_201_CREATED)
async def api_crawl_finding_evidence(
    finding_id: str,
    request: Request,
    payload: EvidenceCrawlRequest | None = None,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    from services.api.core.evidence_crawler import run_active_evidence_crawl

    try:
        res = await run_active_evidence_crawl(
            session,
            tenant_id=actor.tenant_id,
            finding_id=finding_id,
            actor=actor.username,
            trigger_mode=(payload.trigger_mode if payload else "manual"),
            run_ai_synthesis=(payload.run_ai_synthesis if payload else None),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", res.get("case_id") or finding_id)
    return res


@router.post("/cases/{case_id}/crawl", status_code=status.HTTP_201_CREATED)
async def api_crawl_case_evidence(
    case_id: str,
    request: Request,
    payload: EvidenceCrawlRequest | None = None,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    from services.api.core.evidence_crawler import run_active_evidence_crawl

    try:
        res = await run_active_evidence_crawl(
            session,
            tenant_id=actor.tenant_id,
            case_id=case_id,
            actor=actor.username,
            trigger_mode=(payload.trigger_mode if payload else "manual"),
            run_ai_synthesis=(payload.run_ai_synthesis if payload else None),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return res


@router.get("/evidence-crawls")
async def api_list_evidence_crawls(
    finding_id: str | None = None,
    case_id: str | None = None,
    limit: int = 30,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    from services.api.core.evidence_crawler import list_evidence_crawls

    return await list_evidence_crawls(
        session, tenant_id=actor.tenant_id, finding_id=finding_id, case_id=case_id, limit=limit
    )


@router.get("/datafeed/status")
async def api_get_datafeed_status(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    from services.api.core.evidence_crawler import get_datafeed_status

    return await get_datafeed_status(session, tenant_id=actor.tenant_id)
