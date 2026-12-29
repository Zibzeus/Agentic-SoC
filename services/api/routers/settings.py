"""Admin-only Web Runtime Platform Config API + internal sync endpoint."""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.runtime_config import get_runtime_overrides
from packages.shared.schemas import Role
from services.api.core.settings import (
    get_settings_view,
    reset_platform_settings,
    update_platform_settings,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


class SettingsUpdatePayload(BaseModel):
    updates: dict[str, Any] = Field(default_factory=dict)


@router.get("")
async def api_get_settings(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    return await get_settings_view(
        session,
        tenant_id=actor.tenant_id,
        can_edit=(actor.role == Role.ADMIN.value),
    )


@router.put("")
async def api_update_settings(
    payload: SettingsUpdatePayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(Role.ADMIN.value)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        updated = await update_platform_settings(
            session,
            tenant_id=actor.tenant_id,
            updates=payload.updates,
            actor=actor.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "settings.updated", actor.tenant_id)
    return updated


@router.post("/reset")
async def api_reset_settings(
    request: Request,
    actor: AuthContext = Depends(require_roles(Role.ADMIN.value)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    updated = await reset_platform_settings(
        session,
        tenant_id=actor.tenant_id,
        actor=actor.username,
    )
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "settings.updated", actor.tenant_id)
    return updated


@router.get("/runtime-effective")
async def api_runtime_effective(
    x_internal_token: str | None = Header(default=None, alias="X-Agent-Internal-Token"),
) -> dict[str, Any]:
    secret = (os.getenv("AGENT_INTERNAL_TOKEN") or "").strip()
    if not secret or not x_internal_token or not hmac.compare_digest(x_internal_token, secret):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Internal token required.")
    return {"overrides": get_runtime_overrides()}
