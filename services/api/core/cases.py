"""Case lifecycle, Epistemic Brief actions, export bundle, and Markdown report (zero-fabrication enforced)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.pqc import pqc_capabilities, sign_ml_dsa_65
from packages.shared.schemas import (
    ApprovalRead,
    ApprovalRequestCreate,
    CaseContainmentPropose,
    CaseCreate,
    CaseEvidenceClaimCreate,
    CaseHypothesisUpdate,
    CaseRead,
    CaseStatus,
    CaseUpdate,
    CaseVerdictSubmit,
    ClaimVerification,
    EpistemicBrief,
    HypothesisItem,
    Severity,
    VerdictMemoryCreate,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry, create_approval_request
from services.api.core.memory import store_verdict_memory
from services.api.db.models import CaseModel, DecisionLedgerModel, FindingModel


def _utc_iso(dt: datetime | None) -> str:
    if dt is None:
        return NOT_RECORDED
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _iso_to_wib(raw: str) -> str:
    if not raw or raw == NOT_RECORDED:
        return NOT_RECORDED
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return format_wib(parsed)


def _canonical_json_hashes(payload: dict[str, Any]) -> tuple[str, str]:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest(), hashlib.sha3_512(encoded).hexdigest()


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


def _load_brief(row: CaseModel, count: int) -> EpistemicBrief:
    brief_data = row.epistemic_brief_json or {}
    return EpistemicBrief.model_validate(brief_data) if brief_data else default_epistemic_brief(count)


def _to_case_read(row: CaseModel, count: int) -> CaseRead:
    brief = _load_brief(row, count)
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
    row.status = (
        CaseStatus.VERDICT.value
        if brief.verdict and brief.verdict != "inconclusive"
        else CaseStatus.INVESTIGATING.value
    )
    if row.sla_ack_at is None:
        row.sla_ack_at = utc_now()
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


async def add_case_claim(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    payload: CaseEvidenceClaimCreate,
    actor: str,
) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    count = await _finding_count(session, row.id)
    brief = _load_brief(row, count)
    claim_item = ClaimVerification(
        claim=payload.claim.strip(),
        evidence_ref=payload.evidence_ref.strip(),
        status=payload.status,
    )
    brief.claims.append(claim_item)
    row.epistemic_brief_json = brief.model_dump()
    if row.status == CaseStatus.PLANNED.value:
        row.status = CaseStatus.INVESTIGATING.value
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.claim_added",
        actor=actor,
        case_id=case_id,
        payload=claim_item.model_dump(),
    )
    await session.commit()
    await session.refresh(row)
    return _to_case_read(row, count)


async def update_case_hypothesis(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    index: int,
    payload: CaseHypothesisUpdate,
    actor: str,
) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    count = await _finding_count(session, row.id)
    brief = _load_brief(row, count)
    if index < 0 or index >= len(brief.hypotheses):
        raise IndexError(f"Hypothesis index {index} out of range.")
    hyp = brief.hypotheses[index]
    prev_status = hyp.status
    hyp.status = payload.status
    hyp.reason = payload.reason.strip()
    row.epistemic_brief_json = brief.model_dump()
    if row.status == CaseStatus.PLANNED.value:
        row.status = CaseStatus.INVESTIGATING.value
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.hypothesis_updated",
        actor=actor,
        case_id=case_id,
        payload={
            "index": index,
            "statement": hyp.statement,
            "from_status": prev_status,
            "to_status": hyp.status,
            "reason": hyp.reason,
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_case_read(row, count)


async def submit_case_verdict(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    payload: CaseVerdictSubmit,
    actor: str,
) -> CaseRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    findings = (
        await session.execute(
            select(FindingModel)
            .where(FindingModel.tenant_id == tenant_id, FindingModel.case_id == case_id)
            .order_by(FindingModel.created_at.asc())
        )
    ).scalars().all()
    count = len(findings)
    brief = _load_brief(row, count)
    brief.verdict = payload.verdict
    brief.confidence_pct = payload.confidence_pct
    brief.summary = payload.summary.strip()

    row.verdict = payload.verdict
    row.confidence_pct = payload.confidence_pct
    row.epistemic_brief_json = brief.model_dump()
    row.status = CaseStatus.CLOSED.value if payload.close_case else CaseStatus.VERDICT.value
    now = utc_now()
    if row.sla_ack_at is None:
        row.sla_ack_at = now
    if payload.close_case and row.sla_resolved_at is None:
        row.sla_resolved_at = now
    row.updated_at = now

    entity_key = (payload.entity_key or "").strip()
    if not entity_key and findings:
        entity_key = (findings[0].entity_host or findings[0].entity_ip or "").strip()
    if not entity_key:
        entity_key = case_id

    mitre = list(payload.mitre_techniques)
    if not mitre:
        seen: set[str] = set()
        for f in findings:
            for tech in f.mitre_techniques_json or []:
                if tech not in seen:
                    seen.add(tech)
                    mitre.append(tech)

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="case.verdict_submitted",
        actor=actor,
        case_id=case_id,
        payload={
            "verdict": payload.verdict,
            "confidence_pct": payload.confidence_pct,
            "close_case": payload.close_case,
            "entity_key": entity_key,
        },
    )
    await session.commit()

    await store_verdict_memory(
        session,
        tenant_id=tenant_id,
        payload=VerdictMemoryCreate(
            case_id=case_id,
            entity_key=entity_key,
            mitre_techniques=mitre,
            verdict=payload.verdict,
            confidence_pct=payload.confidence_pct,
            summary=brief.summary,
        ),
        actor=actor,
    )
    await session.refresh(row)
    return _to_case_read(row, count)


async def propose_case_containment(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    payload: CaseContainmentPropose,
    actor: str,
    proposer_id: str,
) -> ApprovalRead | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    return await create_approval_request(
        session,
        tenant_id=tenant_id,
        req=ApprovalRequestCreate(
            case_id=case_id,
            action_type=payload.action_type,
            target_connector=payload.target_connector,
            parameters=payload.parameters,
            reason=payload.reason,
            requested_by=actor,
        ),
        actor=actor,
        proposer_id=proposer_id,
    )


def _serialize_ledger_row(r: DecisionLedgerModel) -> dict[str, Any]:
    return {
        "seq": r.seq,
        "id": r.id,
        "tenant_id": r.tenant_id,
        "run_id": r.run_id,
        "case_id": r.case_id,
        "event_type": r.event_type,
        "actor": r.actor,
        "payload": r.payload_json or {},
        "prev_hash": r.prev_hash,
        "entry_hash": r.entry_hash,
        "created_at": _utc_iso(r.created_at),
    }


async def export_case_bundle(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
) -> dict[str, Any] | None:
    row = await session.get(CaseModel, case_id)
    if row is None or row.tenant_id != tenant_id:
        return None

    findings = (
        await session.execute(
            select(FindingModel)
            .where(FindingModel.tenant_id == tenant_id, FindingModel.case_id == case_id)
            .order_by(FindingModel.created_at.asc())
        )
    ).scalars().all()
    case_ledger_rows = (
        await session.execute(
            select(DecisionLedgerModel)
            .where(DecisionLedgerModel.tenant_id == tenant_id, DecisionLedgerModel.case_id == case_id)
            .order_by(DecisionLedgerModel.seq.asc())
        )
    ).scalars().all()

    chain_stmt = select(DecisionLedgerModel).where(DecisionLedgerModel.tenant_id == tenant_id)
    if case_ledger_rows:
        chain_stmt = chain_stmt.where(DecisionLedgerModel.seq <= case_ledger_rows[-1].seq)
    tenant_chain_rows = (await session.execute(chain_stmt.order_by(DecisionLedgerModel.seq.asc()))).scalars().all()

    brief = _load_brief(row, len(findings))
    bundle_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "exported_at": _utc_iso(utc_now()),
        "case": {
            "id": row.id,
            "tenant_id": row.tenant_id,
            "title": row.title,
            "status": row.status,
            "severity": row.severity,
            "verdict": row.verdict,
            "confidence_pct": row.confidence_pct,
            "assigned_to": row.assigned_to,
            "finding_count": len(findings),
            "created_at": _utc_iso(row.created_at),
            "updated_at": _utc_iso(row.updated_at),
            "epistemic_brief": brief.model_dump(),
        },
        "findings": [
            {
                "id": f.id,
                "source_id": f.source_id,
                "external_id": f.external_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "entity_host": f.entity_host,
                "entity_ip": f.entity_ip,
                "entity_user": f.entity_user,
                "kill_chain_stage": f.kill_chain_stage,
                "mitre_techniques": list(f.mitre_techniques_json or []),
                "iocs": list(f.iocs_json or []),
                "risk_score": f.risk_score,
                "created_at": _utc_iso(f.created_at),
            }
            for f in findings
        ],
        "case_ledger": [_serialize_ledger_row(r) for r in case_ledger_rows],
        "tenant_ledger_chain": [_serialize_ledger_row(r) for r in tenant_chain_rows],
    }
    digest_sha256, digest_sha3_512 = _canonical_json_hashes(bundle_payload)
    result: dict[str, Any] = {
        **bundle_payload,
        "bundle_sha256": digest_sha256,
        "bundle_sha3_512": digest_sha3_512,
    }
    if pqc_capabilities()["ml_dsa_65"]:
        sig_msg = f"agentic-soc-bundle:v1:{digest_sha256}:{digest_sha3_512}".encode()
        result["pqc_signature"] = sign_ml_dsa_65(sig_msg)
    return result


def render_case_markdown(bundle: dict[str, Any]) -> str:
    case = bundle["case"]
    brief = case["epistemic_brief"]
    confidence = NOT_RECORDED if case["confidence_pct"] is None else f"{case['confidence_pct']}%"
    lines: list[str] = [
        f"# Case Forensic Report — {case['title']}",
        "",
        f"- **Case ID:** `{case['id']}`",
        f"- **Tenant:** `{case['tenant_id']}`",
        f"- **Status:** `{case['status']}`",
        f"- **Severity:** `{case['severity']}`",
        f"- **Verdict:** `{case['verdict']}` (Confidence: **{confidence}**)",
        f"- **Created (WIB):** {_iso_to_wib(case['created_at'])}",
        f"- **Updated (WIB):** {_iso_to_wib(case['updated_at'])}",
        f"- **Exported (WIB):** {_iso_to_wib(bundle['exported_at'])}",
        f"- **Bundle SHA-256:** `{bundle['bundle_sha256']}`",
        f"- **Bundle SHA3-512:** `{bundle.get('bundle_sha3_512') or NOT_RECORDED}`",
        (
            f"- **PQC Signature:** `{bundle['pqc_signature']['alg']} ({bundle['pqc_signature']['standard']}) "
            f"key_id={bundle['pqc_signature']['key_id']}`"
            if bundle.get("pqc_signature")
            else f"- **PQC Signature:** {NOT_RECORDED}"
        ),
        "",
        "## Executive Summary",
        "",
        brief.get("summary") or NOT_RECORDED,
        "",
        "## Hypotheses & Falsification Criteria",
        "",
    ]
    for idx, h in enumerate(brief.get("hypotheses") or [], start=1):
        reason = f" — Reason: {h['reason']}" if h.get("reason") else ""
        lines.append(f"{idx}. **[{h['status'].upper()}]** {h['statement']}{reason}")
        lines.append(f"   - Falsified if: {h['falsification_criteria']}")

    lines.extend(["", "## Evidence Claims", ""])
    claims = brief.get("claims") or []
    if not claims:
        lines.append(f"- {NOT_RECORDED}")
    else:
        for c in claims:
            lines.append(f"- **[{c['status'].upper()}]** {c['claim']} (`{c['evidence_ref']}`)")

    lines.extend(["", "## Would Settle It", ""])
    for item in brief.get("would_settle_it") or [NOT_RECORDED]:
        lines.append(f"- {item}")

    lines.extend(["", "## What It Cannot See", ""])
    for spot in brief.get("what_it_cannot_see") or [NOT_RECORDED]:
        lines.append(f"- {spot}")

    lines.extend(["", f"## Correlated Findings ({len(bundle['findings'])})", ""])
    if not bundle["findings"]:
        lines.append(f"- {NOT_RECORDED}")
    else:
        for f in bundle["findings"]:
            entity = f["entity_host"] or f["entity_ip"] or NOT_RECORDED
            lines.append(
                f"- `{f['id']}` **[{f['severity'].upper()}]** {f['title']} "
                f"(entity: `{entity}`, risk: `{f['risk_score']}`, time: {_iso_to_wib(f['created_at'])})"
            )

    lines.extend(["", f"## SHA-256 Decision Ledger ({len(bundle['case_ledger'])} case entries)", ""])
    if not bundle["case_ledger"]:
        lines.append(f"- {NOT_RECORDED}")
    else:
        for entry in bundle["case_ledger"]:
            lines.append(
                f"- seq `{entry['seq']}` `{entry['event_type']}` by `{entry['actor']}` "
                f"at {_iso_to_wib(entry['created_at'])} — `sha256:{entry['entry_hash'][:16]}…`"
            )

    lines.extend(["", f"Verify offline: `python3 tools/verify_bundle.py {case['id']}.json`", ""])
    return "\n".join(lines)
