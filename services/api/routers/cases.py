"""Case management, interactive Epistemic Brief actions, export, and replay routes."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    ApprovalRead,
    CaseContainmentPropose,
    CaseCreate,
    CaseEvidenceClaimCreate,
    CaseHypothesisUpdate,
    CaseRead,
    CaseUpdate,
    CaseVerdictSubmit,
    EpistemicBrief,
    LedgerEntryRead,
    Role,
)
from services.api.core.cases import (
    add_case_claim,
    create_case,
    export_case_bundle,
    get_case,
    list_cases,
    propose_case_containment,
    render_case_markdown,
    save_epistemic_brief,
    submit_case_verdict,
    update_case,
    update_case_hypothesis,
)
from services.api.core.correlation import auto_correlate_findings, generate_case_ai_brief
from services.api.core.governance import list_ledger_entries
from services.api.core.graph import build_case_attack_graph
from services.api.deps import AuthContext, get_current_actor, get_tenant_db, require_roles

router = APIRouter(prefix="/api/v1/cases", tags=["cases"])

WRITER_ROLES = (
    Role.ADMIN.value,
    Role.CONTAINMENT_APPROVER.value,
    Role.TIER2_ANALYST.value,
    Role.TIER1_ANALYST.value,
)


@router.get("", response_model=list[CaseRead])
async def api_list_cases(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[CaseRead]:
    return await list_cases(session, tenant_id=actor.tenant_id)


@router.post("", response_model=CaseRead, status_code=status.HTTP_201_CREATED)
async def api_create_case(
    payload: CaseCreate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    payload = payload.model_copy(update={"tenant_id": actor.tenant_id})
    created = await create_case(session, payload=payload, actor=actor.username)
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", created.id)
    return created


@router.get("/{case_id}", response_model=CaseRead)
async def api_get_case(
    case_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    found = await get_case(session, case_id=case_id, tenant_id=actor.tenant_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return found


@router.patch("/{case_id}", response_model=CaseRead)
async def api_update_case(
    case_id: str,
    patch: CaseUpdate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await update_case(
        session, case_id=case_id, tenant_id=actor.tenant_id, patch=patch, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated


@router.put("/{case_id}/brief", response_model=CaseRead)
async def api_save_brief(
    case_id: str,
    brief: EpistemicBrief,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await save_epistemic_brief(
        session, case_id=case_id, tenant_id=actor.tenant_id, brief=brief, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated


@router.post("/{case_id}/claims", response_model=CaseRead, status_code=status.HTTP_201_CREATED)
async def api_add_claim(
    case_id: str,
    payload: CaseEvidenceClaimCreate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await add_case_claim(
        session, case_id=case_id, tenant_id=actor.tenant_id, payload=payload, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated


@router.patch("/{case_id}/hypotheses/{index}", response_model=CaseRead)
async def api_update_hypothesis(
    case_id: str,
    index: int,
    payload: CaseHypothesisUpdate,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    try:
        updated = await update_case_hypothesis(
            session,
            case_id=case_id,
            tenant_id=actor.tenant_id,
            index=index,
            payload=payload,
            actor=actor.username,
        )
    except IndexError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated


@router.post("/{case_id}/verdict", response_model=CaseRead)
async def api_submit_verdict(
    case_id: str,
    payload: CaseVerdictSubmit,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    updated = await submit_case_verdict(
        session, case_id=case_id, tenant_id=actor.tenant_id, payload=payload, actor=actor.username
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated


@router.post("/{case_id}/containment", response_model=ApprovalRead, status_code=status.HTTP_201_CREATED)
async def api_propose_containment(
    case_id: str,
    payload: CaseContainmentPropose,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> ApprovalRead:
    approval = await propose_case_containment(
        session,
        case_id=case_id,
        tenant_id=actor.tenant_id,
        payload=payload,
        actor=actor.username,
        proposer_id=actor.user_id,
    )
    if approval is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "approval.updated", approval.id)
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return approval


@router.get("/{case_id}/export")
async def api_export_case(
    case_id: str,
    fmt: Literal["json", "md"] = Query(default="json", alias="format"),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
):
    bundle = await export_case_bundle(session, case_id=case_id, tenant_id=actor.tenant_id)
    if bundle is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    if fmt == "md":
        return PlainTextResponse(
            content=render_case_markdown(bundle),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{case_id}.md"'},
        )
    return JSONResponse(
        content=bundle,
        headers={"Content-Disposition": f'attachment; filename="{case_id}.json"'},
    )


@router.get("/{case_id}/replay", response_model=list[LedgerEntryRead])
async def api_case_replay(
    case_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[LedgerEntryRead]:
    return await list_ledger_entries(session, tenant_id=actor.tenant_id, case_id=case_id, limit=300)


@router.get("/{case_id}/graph")
async def api_case_graph(
    case_id: str,
    from_node: str | None = Query(default=None),
    to_node: str | None = Query(default=None),
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    graph = await build_case_attack_graph(
        session,
        case_id=case_id,
        tenant_id=actor.tenant_id,
        from_node=from_node,
        to_node=to_node,
    )
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return graph


@router.post("/auto-correlate")
async def api_auto_correlate(
    request: Request,
    window_minutes: int = Query(default=60, ge=5, le=1440),
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    res = await auto_correlate_findings(
        session, tenant_id=actor.tenant_id, actor=actor.username, window_minutes=window_minutes
    )
    if res["linked_findings"] > 0:
        await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", "auto-correlate")
    return res


@router.post("/{case_id}/ai-brief", response_model=CaseRead)
async def api_generate_case_ai_brief(
    case_id: str,
    request: Request,
    actor: AuthContext = Depends(require_roles(*WRITER_ROLES)),
    session: AsyncSession = Depends(get_tenant_db),
) -> CaseRead:
    try:
        updated = await generate_case_ai_brief(
            session, tenant_id=actor.tenant_id, case_id=case_id, actor=actor.username
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"AI Brief generation failed: {exc}") from exc
    if updated is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    await request.app.state.nats.publish_ui_event(actor.tenant_id, "case.updated", case_id)
    return updated
