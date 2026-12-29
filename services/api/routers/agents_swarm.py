"""CRUD & orchestration API routes for Custom Agents, Skills Library, and Agent Swarms."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import Role
from services.api.core.agents_swarm import (
    audit_existing_skill,
    create_custom_agent,
    create_skill,
    create_swarm,
    delete_custom_agent,
    delete_skill,
    delete_swarm,
    import_skill,
    list_curated_catalog,
    list_custom_agents,
    list_skills,
    list_swarm_runs,
    list_swarms,
    preview_skill_import,
    run_agent_swarm,
    set_agent_skills,
    update_custom_agent,
    update_skill,
    update_swarm,
)
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1", tags=["agents-swarms"])

WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


class SkillPayload(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    category: str = "general"
    description: str = ""
    instructions: str = ""
    required_tools: list[str] = Field(default_factory=list)
    enabled: bool = True


class SkillImportPayload(BaseModel):
    raw_markdown: str | None = None
    github_url: str | None = None
    catalog_slug: str | None = None


class AgentPayload(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    tier: str = Field(default="L2", pattern="^(L1|L2|L3|l1|l2|l3)$")
    description: str = ""
    system_prompt: str = ""
    autonomy_cap: str = "enrich_triage"
    max_steps: int = Field(default=6, ge=1, le=30)
    model_override: str = ""
    tools: list[str] = Field(default_factory=list)
    skill_ids: list[str] = Field(default_factory=list)
    enabled: bool = True


class AgentSkillsAttachPayload(BaseModel):
    skill_ids: list[str] = Field(default_factory=list)


class SwarmPayload(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    coordinator_agent_id: str
    member_agent_ids: list[str] = Field(default_factory=list)
    max_rounds: int = Field(default=2, ge=1, le=6)
    budget_usd: float | None = Field(default=None, ge=0.1, le=50.0)
    enabled: bool = True


class SwarmRunPayload(BaseModel):
    target_type: str = "case"
    target_id: str
    objective: str = ""


# --- Skills ---


@router.get("/skills")
async def api_list_skills(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_skills(session, tenant_id=actor.tenant_id)


@router.get("/skills/catalog")
async def api_list_skill_catalog(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_curated_catalog(session, tenant_id=actor.tenant_id)


@router.post("/skills/preview")
async def api_preview_skill_import(
    payload: SkillImportPayload,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
) -> dict[str, Any]:
    try:
        return await preview_skill_import(
            raw_markdown=payload.raw_markdown,
            github_url=payload.github_url,
            catalog_slug=payload.catalog_slug,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Skill fetch failed: {exc}") from exc


@router.post("/skills/import", status_code=status.HTTP_201_CREATED)
async def api_import_skill(
    payload: SkillImportPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        res = await import_skill(
            session,
            tenant_id=actor.tenant_id,
            actor=actor.username,
            raw_markdown=payload.raw_markdown,
            github_url=payload.github_url,
            catalog_slug=payload.catalog_slug,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Skill import failed: {exc}") from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", res["skill"]["id"])
    return res


@router.post("/skills", status_code=status.HTTP_201_CREATED)
async def api_create_skill(
    payload: SkillPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        created = await create_skill(session, tenant_id=actor.tenant_id, data=payload.model_dump(), actor=actor.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", created["id"])
    return created


@router.post("/skills/{skill_id}/audit")
async def api_audit_skill(
    skill_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await audit_existing_skill(session, tenant_id=actor.tenant_id, skill_id=skill_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.put("/skills/{skill_id}")
async def api_update_skill(
    skill_id: str,
    payload: dict[str, Any],
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        updated = await update_skill(session, tenant_id=actor.tenant_id, skill_id=skill_id, data=payload, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", skill_id)
    return updated


@router.delete("/skills/{skill_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_skill(
    skill_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_skill(session, tenant_id=actor.tenant_id, skill_id=skill_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", skill_id)


# --- Custom Agents ---


@router.get("/agents/custom")
async def api_list_custom_agents(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_custom_agents(session, tenant_id=actor.tenant_id)


@router.post("/agents/custom", status_code=status.HTTP_201_CREATED)
async def api_create_custom_agent(
    payload: AgentPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        created = await create_custom_agent(session, tenant_id=actor.tenant_id, data=payload.model_dump(), actor=actor.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", created["id"])
    return created


@router.put("/agents/custom/{agent_id}")
async def api_update_custom_agent(
    agent_id: str,
    payload: dict[str, Any],
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        updated = await update_custom_agent(session, tenant_id=actor.tenant_id, agent_id=agent_id, data=payload, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", agent_id)
    return updated


@router.put("/agents/custom/{agent_id}/skills")
async def api_attach_agent_skills(
    agent_id: str,
    payload: AgentSkillsAttachPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        updated = await set_agent_skills(
            session, tenant_id=actor.tenant_id, agent_id=agent_id, skill_ids=payload.skill_ids, actor=actor.username
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", agent_id)
    return updated


@router.delete("/agents/custom/{agent_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_custom_agent(
    agent_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_custom_agent(session, tenant_id=actor.tenant_id, agent_id=agent_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "agent.updated", agent_id)


# --- Agent Swarms ---


@router.get("/swarms")
async def api_list_swarms(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_swarms(session, tenant_id=actor.tenant_id)


@router.get("/swarms/runs")
async def api_list_swarm_runs(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_swarm_runs(session, tenant_id=actor.tenant_id)


@router.post("/swarms", status_code=status.HTTP_201_CREATED)
async def api_create_swarm(
    payload: SwarmPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        created = await create_swarm(session, tenant_id=actor.tenant_id, data=payload.model_dump(), actor=actor.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "swarm.updated", created["id"])
    return created


@router.put("/swarms/{swarm_id}")
async def api_update_swarm(
    swarm_id: str,
    payload: dict[str, Any],
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        updated = await update_swarm(session, tenant_id=actor.tenant_id, swarm_id=swarm_id, data=payload, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "swarm.updated", swarm_id)
    return updated


@router.delete("/swarms/{swarm_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_swarm(
    swarm_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_swarm(session, tenant_id=actor.tenant_id, swarm_id=swarm_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "swarm.updated", swarm_id)


@router.post("/swarms/{swarm_id}/run", status_code=status.HTTP_201_CREATED)
async def api_run_swarm(
    swarm_id: str,
    payload: SwarmRunPayload,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        run = await run_agent_swarm(
            session,
            tenant_id=actor.tenant_id,
            swarm_id=swarm_id,
            target_type=payload.target_type,
            target_id=payload.target_id,
            objective=payload.objective,
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "swarm.updated", run["id"])
    return run
