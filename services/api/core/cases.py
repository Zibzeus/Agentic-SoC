"""Case lifecycle and Epistemic Investigation Brief management (zero-fabrication enforced)."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    CaseCreate,
    CaseRead,
    CaseStatus,
    CaseUpdate,
    EpistemicBrief,
    HypothesisItem,
    Severity,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import CaseModel, FindingModel


def default_epistemic_brief(finding_count: int) -> EpistemicBrief:
    """Create an honest initial Epistemic Brief with zero fabricated evidence."""
    return EpistemicBrief(
        verdict="inconclusive",
        confidence_pct=None,
        summary=(
            f"{finding_count} correlated alert(s) attached. Initial epistemic analysis pending."
            if finding_count
            else "No telemetry attached yet."
        ),
        hypotheses=[
            HypothesisItem(
                statement="Observed activity represents genuine unauthorized behavior.",
                falsification_criteria="Verified change ticket or signed admin automation matches exact timestamp and host.",
                status="open",
            ),
            HypothesisItem(
                statement="Observed activity is benign operational noise or scanner traffic.",
                falsification_criteria="Process lineage shows untrusted parent, persistence creation, or outbound C2.",
                status="open",
            ),
        ],
        claims=[],
        would_settle_it=[
            "EDR process tree for the affected host within +/-15 minutes of alert timestamp.",
            "Identity provider sign-in telemetry confirming user/session legitimacy.",
            "Outbound network flow or DNS logs for the implicated IP/domain.",
        ],
        what_it_cannot_see=[
            "Uncollected kernel/memory forensic dumps from endpoints.",
            "Decrypted TLS application payload bodies beyond metadata/flow.",
            "Unmanaged, offline, or un-onboarded devices outside connected sources.",
        ],
        measured_telemetry={
            "alerts_correlated": finding_count,
            "edr_process_tree": NOT_RECORDED,
            "network_pcap": NOT_RECORDED,
            "identity_signin_logs": NOT_RECORDED,
        },
        next_steps=[
            "Run incident-response workflow to enrich evidence from connected MCP tools.",
            "If confirmed malicious, submit containment proposal to 4-Eyes approval queue.",
        ],
    )


async def _finding_count(session: AsyncSession, case_id: str) -> int:
    stmt = select(func.count(FindingModel.id)).where(FindingModel.case_id == case_id)
    return int((await session.execute(stmt)).scalar_one() or 0)


def _to_case_read(row: CaseModel, count: int) -> CaseRead:
    brief_data = row.epistemic_brief_json or {}
    brief = EpistemicBrief.model_validate(brief_data) if brief_data else default_epistemic_brief(count)
    return CaseRead(
        id=row.id,
        tenant_id=row.tenant_id,
        title=row.title,
        status=CaseStatus(row.status),
        severity=Severity(row.severity),
        verdict=row.verdict,
        confidence_pct=row.confidence_pct,
        epistemic_brief=brief,
        assigned_to=row.assigned_to,
        finding_count=count,
        created_at=row.created_at,
        created_at_wib=format_wib(row.created_at),
        updated_at=row.updated_at,
        updated_at_wib=format_wib(row.updated_at),
    )


async def create_case(
    session: AsyncSession,
    *,
    payload: CaseCreate,
    actor: str = "analyst",
) -> CaseRead:
    now = utc_now()
    cid = f"case-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"
    attached = 0
    brief = default_epistemic_brief(len(payload.finding_ids))
    row = CaseModel(
        id=cid,
        tenant_id=payload.tenant_id,
        title=payload.title,
        status=CaseStatus.PLANNED.value,
        severity=payload.severity.value,
        verdict=brief.verdict,
        confidence_pct=brief.confidence_pct,
        epistemic_brief_json=brief.model_dump(),
        assigned_to=payload.assigned_to,
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    await session.flush()

    for fid in payload.finding_ids:
        f = await session.get(FindingModel, fid)
        if f and f.tenant_id == payload.tenant_id:
            f.case_id = cid
            f.triage_bucket = "investigating"
            attached += 1

    if attached != len(payload.finding_ids):
        brief.measured_telemetry["alerts_correlated"] = attached
        row.epistemic_brief_json = brief.model_dump()

    await append_ledger_entry(
        session,
        tenant_id=payload.tenant_id,
        event_type="case.created",
        actor=actor,
        case_id=cid,
        payload={"title": payload.title, "severity": payload.severity.value, "attached_findings": attached},
    )
    await session.commit()
    await session.refresh(row)
    return _to_case_read(row, attached)


async def list_cases(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    limit: int = 100,
) -> list[CaseRead]:
    stmt = (
        select(CaseModel)
        .where(CaseModel.tenant_id == tenant_id)
        .order_by(CaseModel.updated_at.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    results: list[CaseRead] = []
    for r in rows:
        results.append(_to_case_read(r, await _finding_count(session, r.id)))
    return results


async def get_case(session: AsyncSession, *, case_id: str, tenant_id: str) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    return _to_case_read(row, await _finding_count(session, row.id))


async def update_case(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    patch: CaseUpdate,
    actor: str,
) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    if patch.title is not None:
        row.title = patch.title
    if patch.status is not None:
        row.status = patch.status.value
    if patch.severity is not None:
        row.severity = patch.severity.value
    if patch.assigned_to is not None:
        row.assigned_to = patch.assigned_to
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.updated",
        actor=actor,
        case_id=case_id,
        payload=patch.model_dump(exclude_none=True),
    )
    await session.commit()
    await session.refresh(row)
    return _to_case_read(row, await _finding_count(session, row.id))


async def save_epistemic_brief(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    brief: EpistemicBrief,
    actor: str,
) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    row.verdict = brief.verdict
    row.confidence_pct = brief.confidence_pct
    row.epistemic_brief_json = brief.model_dump()
    if brief.verdict and brief.verdict != "inconclusive":
        row.status = CaseStatus.VERDICT.value
    else:
        row.status = CaseStatus.INVESTIGATING.value
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.brief_updated",
        actor=actor,
        case_id=case_id,
        payload={
            "verdict": brief.verdict,
            "confidence_pct": brief.confidence_pct,
            "hypotheses_count": len(brief.hypotheses),
            "would_settle_it_count": len(brief.would_settle_it),
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_case_read(row, await _finding_count(session, row.id))
