"""Integrations Hub, Custom MCP JSON Import, MCP Surface, and AI Models routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    AIProviderConfigRead,
    AIProviderSaveRequest,
    IntegrationRead,
    IntegrationSaveRequest,
    IntegrationTestResult,
    McpJsonImportRequest,
    Role,
)
from services.api.core.bifrost_sync import fetch_bifrost_models, sync_providers_to_bifrost
from services.api.core.integrations import (
    delete_integration,
    discover_ai_provider_models,
    discover_integration_tools,
    get_ai_provider_config,
    get_mcp_surface_info,
    import_mcp_json,
    invoke_integration_tool,
    list_integrations,
    pull_integration_alerts,
    rotate_tenant_secrets,
    save_ai_provider_config,
    save_integration,
    set_integration_enabled,
    test_integration,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["integrations-ai"])

_WRITE_ROLES = [Depends(require_roles(Role.ADMIN.value, Role.TIER2_ANALYST.value))]
_ADMIN_ONLY = [Depends(require_roles(Role.ADMIN.value))]


class ToggleEnabledRequest(BaseModel):
    enabled: bool


class IntegrationToolCallRequest(BaseModel):
    tool: str
    arguments: dict[str, Any] = {}


class AIProviderDiscoverRequest(BaseModel):
    base_url: str | None = None
    api_key: str | None = None


@router.get("/integrations", response_model=list[IntegrationRead])
async def api_list_integrations(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[IntegrationRead]:
    return await list_integrations(session, tenant_id=actor.tenant_id)


@router.put("/integrations/{integration_id}", response_model=IntegrationRead, dependencies=_WRITE_ROLES)
async def api_save_integration(
    integration_id: str,
    payload: IntegrationSaveRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> IntegrationRead:
    try:
        return await save_integration(
            session,
            tenant_id=actor.tenant_id,
            integration_id=integration_id,
            payload=payload,
            actor=actor.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.put("/integrations/{integration_id}/enabled", response_model=IntegrationRead, dependencies=_WRITE_ROLES)
async def api_toggle_integration(
    integration_id: str,
    req: ToggleEnabledRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> IntegrationRead:
    try:
        return await set_integration_enabled(
            session,
            tenant_id=actor.tenant_id,
            integration_id=integration_id,
            enabled=req.enabled,
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/integrations/{integration_id}/test", response_model=IntegrationTestResult)
async def api_test_integration(
    integration_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> IntegrationTestResult:
    try:
        return await test_integration(session, tenant_id=actor.tenant_id, integration_id=integration_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


class IntegrationPullRequest(BaseModel):
    limit: int = 50


@router.post("/integrations/{integration_id}/pull", dependencies=_WRITE_ROLES)
async def api_pull_integration_alerts(
    integration_id: str,
    request: Request,
    req: IntegrationPullRequest | None = None,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await pull_integration_alerts(
            session,
            tenant_id=actor.tenant_id,
            integration_id=integration_id,
            actor=actor.username,
            limit=(req.limit if req else 50),
            nats=getattr(request.app.state, "nats", None),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Pull failed: {exc}") from exc


@router.post("/integrations/{integration_id}/discover", dependencies=_WRITE_ROLES)
async def api_discover_integration_tools(
    integration_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await discover_integration_tools(
            session, tenant_id=actor.tenant_id, integration_id=integration_id
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/integrations/{integration_id}/call", dependencies=_WRITE_ROLES)
async def api_call_integration_tool(
    integration_id: str,
    req: IntegrationToolCallRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await invoke_integration_tool(
            session,
            tenant_id=actor.tenant_id,
            integration_id=integration_id,
            tool_name=req.tool,
            arguments=req.arguments,
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/admin/secrets/rotate", dependencies=_ADMIN_ONLY)
async def api_rotate_secrets(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    return await rotate_tenant_secrets(session, tenant_id=actor.tenant_id, actor=actor.username)


@router.delete("/integrations/{integration_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=_WRITE_ROLES)
async def api_delete_integration(
    integration_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_integration(session, tenant_id=actor.tenant_id, integration_id=integration_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/integrations/import-mcp-json", dependencies=_WRITE_ROLES)
async def api_import_mcp_json(
    req: McpJsonImportRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await import_mcp_json(
            session, tenant_id=actor.tenant_id, raw_json=req.raw_json, actor=actor.username
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/mcp/surface")
async def api_mcp_surface(actor: AuthContext = Depends(get_current_actor)) -> dict[str, Any]:
    return get_mcp_surface_info()


@router.get("/ai/providers", response_model=AIProviderConfigRead)
async def api_get_ai_providers(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> AIProviderConfigRead:
    return await get_ai_provider_config(session, tenant_id=actor.tenant_id)


@router.put("/ai/providers", response_model=AIProviderConfigRead, dependencies=_WRITE_ROLES)
async def api_save_ai_providers(
    payload: AIProviderSaveRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> AIProviderConfigRead:
    return await save_ai_provider_config(
        session, tenant_id=actor.tenant_id, payload=payload, actor=actor.username
    )


@router.post("/ai/providers/{provider_name}/discover", dependencies=_WRITE_ROLES)
async def api_discover_ai_provider_models(
    provider_name: str,
    payload: AIProviderDiscoverRequest | None = None,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await discover_ai_provider_models(
            session,
            tenant_id=actor.tenant_id,
            provider_name=provider_name,
            base_url_override=payload.base_url if payload else None,
            api_key_override=payload.api_key if payload else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ai/providers/sync-bifrost", dependencies=_WRITE_ROLES)
async def api_sync_ai_providers_bifrost(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    return await sync_providers_to_bifrost(session, tenant_id=actor.tenant_id)


@router.get("/ai/bifrost/models")
async def api_list_bifrost_models(actor: AuthContext = Depends(get_current_actor)) -> dict[str, Any]:
    return await fetch_bifrost_models()
