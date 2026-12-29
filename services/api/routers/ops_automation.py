"""Outbound Alerting Channels, Background Scheduler, and SLA Summary routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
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
