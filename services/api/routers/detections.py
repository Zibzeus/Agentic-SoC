"""Detection Engineering Studio routes (Sigma / YARA CRUD, AI Draft, Live Scanner, Export)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import Role
from services.api.core.deep_hunt import FinOpsBudgetExceededError
from services.api.core.detections import (
    create_detection_rule,
    delete_detection_rule,
    generate_ai_detection_rule,
    list_detection_rules,
    scan_detection_rule,
    update_detection_rule,
)
from services.api.db.models import DetectionRuleModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1/detections", tags=["detection-studio"])
WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


class DetectionRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    rule_type: str = Field(default="sigma", pattern="^(sigma|yara)$")
    severity: str = Field(default="high", max_length=24)
    description: str = Field(default="", max_length=1000)
    rule_content: str = Field(min_length=10, max_length=32000)
    mitre_techniques: list[str] = Field(default_factory=list)


class DetectionRuleUpdate(BaseModel):
    name: str | None = None
    severity: str | None = None
    description: str | None = None
    rule_content: str | None = None
    mitre_techniques: list[str] | None = None
    enabled: bool | None = None


class DetectionAiGenerateRequest(BaseModel):
    rule_type: str = Field(default="sigma", pattern="^(sigma|yara)$")
    prompt_context: str = Field(min_length=3, max_length=1500)
    case_id: str | None = None
    finding_id: str | None = None


@router.get("/rules")
async def api_list_rules(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict[str, Any]]:
    return await list_detection_rules(session, tenant_id=actor.tenant_id)


@router.post("/rules", status_code=status.HTTP_201_CREATED)
async def api_create_rule(
    payload: DetectionRuleCreate,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await create_detection_rule(
            session,
            tenant_id=actor.tenant_id,
            name=payload.name,
            rule_type=payload.rule_type,
            severity=payload.severity,
            description=payload.description,
            rule_content=payload.rule_content,
            mitre_techniques=payload.mitre_techniques,
            actor=actor.username,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/rules/{rule_id}")
async def api_update_rule(
    rule_id: str,
    payload: DetectionRuleUpdate,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await update_detection_rule(
            session,
            tenant_id=actor.tenant_id,
            rule_id=rule_id,
            data=payload.model_dump(exclude_none=True),
            actor=actor.username,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_delete_rule(
    rule_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    try:
        await delete_detection_rule(session, tenant_id=actor.tenant_id, rule_id=rule_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/rules/{rule_id}/scan")
async def api_scan_rule(
    rule_id: str,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await scan_detection_rule(session, tenant_id=actor.tenant_id, rule_id=rule_id, actor=actor.username)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/rules/{rule_id}/export")
async def api_export_rule(
    rule_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> PlainTextResponse:
    row = await session.get(DetectionRuleModel, rule_id)
    if row is None or row.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    ext = "yml" if row.rule_type == "sigma" else "yar"
    return PlainTextResponse(
        content=row.rule_content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{row.id}.{ext}"'},
    )


@router.post("/rules/ai-generate")
async def api_ai_generate_rule(
    payload: DetectionAiGenerateRequest,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await generate_ai_detection_rule(
            session,
            tenant_id=actor.tenant_id,
            rule_type=payload.rule_type,
            prompt_context=payload.prompt_context,
            case_id=payload.case_id,
            finding_id=payload.finding_id,
            actor=actor.username,
        )
    except FinOpsBudgetExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI rule generation failed: {exc}") from exc
