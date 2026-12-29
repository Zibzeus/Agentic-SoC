"""Tiered autonomy, Demotion Invariant, HITL/4-Eyes approval gate, and SHA-256 hash-chained ledger."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.runtime_config import get_bool_setting
from packages.shared.schemas import (
    AUTONOMY_ORDER,
    DESTRUCTIVE_ACTIONS,
    ApprovalDecisionRequest,
    ApprovalRead,
    ApprovalRequestCreate,
    ApprovalStatus,
    AutonomyTier,
    LedgerEntryRead,
    LedgerVerificationResult,
    Role,
)
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.auth import FOUR_EYES_APPROVER_ROLES
from services.api.db.models import ApprovalModel, DecisionLedgerModel, SourceModel

GENESIS_HASH = "0" * 64


class AutonomyViolationError(PermissionError):
    """Raised when an automated actor attempts to promote autonomy or violate policy."""


class ApprovalPolicyError(ValueError):
    """Raised when a 4-Eyes or role invariant is violated during approval processing."""


def _compute_entry_hash(
    *,
    seq_marker: str,
    entry_id: str,
    tenant_id: str,
    run_id: str | None,
    case_id: str | None,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq_marker": seq_marker,
            "id": entry_id,
            "tenant_id": tenant_id,
            "run_id": run_id,
            "case_id": case_id,
            "event_type": event_type,
            "actor": actor,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def append_ledger_entry(
    session: AsyncSession,
    *,
    tenant_id: str,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
    run_id: str | None = None,
    case_id: str | None = None,
) -> DecisionLedgerModel:
    stmt = (
        select(DecisionLedgerModel)
        .where(DecisionLedgerModel.tenant_id == tenant_id)
        .order_by(DecisionLedgerModel.seq.desc())
        .limit(1)
    )
    prev = (await session.execute(stmt)).scalar_one_or_none()
    prev_hash = prev.entry_hash if prev else GENESIS_HASH
    entry_id = f"led-{uuid.uuid4().hex[:12]}"
    entry_hash = _compute_entry_hash(
        seq_marker=entry_id,
        entry_id=entry_id,
        tenant_id=tenant_id,
        run_id=run_id,
        case_id=case_id,
        event_type=event_type,
        actor=actor,
        payload=payload,
        prev_hash=prev_hash,
    )
    row = DecisionLedgerModel(
        id=entry_id,
        tenant_id=tenant_id,
        run_id=run_id,
        case_id=case_id,
        event_type=event_type,
        actor=actor,
        payload_json=payload,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=utc_now(),
    )
    session.add(row)
    await session.flush()
    return row


async def list_ledger_entries(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    case_id: str | None = None,
    limit: int = 200,
) -> list[LedgerEntryRead]:
    stmt = select(DecisionLedgerModel).where(DecisionLedgerModel.tenant_id == tenant_id)
    if case_id:
        stmt = stmt.where(DecisionLedgerModel.case_id == case_id)
    stmt = stmt.order_by(DecisionLedgerModel.seq.desc()).limit(limit)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        LedgerEntryRead(
            seq=r.seq,
            id=r.id,
            tenant_id=r.tenant_id,
            run_id=r.run_id,
            case_id=r.case_id,
            event_type=r.event_type,
            actor=r.actor,
            payload=r.payload_json or {},
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
            created_at_wib=format_wib(r.created_at),
        )
        for r in rows
    ]


async def verify_ledger_chain(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
) -> LedgerVerificationResult:
    stmt = (
        select(DecisionLedgerModel)
        .where(DecisionLedgerModel.tenant_id == tenant_id)
        .order_by(DecisionLedgerModel.seq.asc())
    )
    rows = (await session.execute(stmt)).scalars().all()
    expected_prev = GENESIS_HASH
    for r in rows:
        if r.prev_hash != expected_prev:
            return LedgerVerificationResult(
                valid=False,
                checked_entries=len(rows),
                broken_seq=r.seq,
                message=f"Hash chain link broken at seq={r.seq}: prev_hash mismatch.",
            )
        recomputed = _compute_entry_hash(
            seq_marker=r.id,
            entry_id=r.id,
            tenant_id=r.tenant_id,
            run_id=r.run_id,
            case_id=r.case_id,
            event_type=r.event_type,
            actor=r.actor,
            payload=r.payload_json or {},
            prev_hash=r.prev_hash,
        )
        if r.entry_hash != recomputed:
            return LedgerVerificationResult(
                valid=False,
                checked_entries=len(rows),
                broken_seq=r.seq,
                message=f"Payload tampered at seq={r.seq}: entry_hash mismatch.",
            )
        expected_prev = r.entry_hash
    return LedgerVerificationResult(
        valid=True,
        checked_entries=len(rows),
        broken_seq=None,
        message=f"SHA-256 ledger chain intact across {len(rows)} entries.",
    )


async def update_source_autonomy(
    session: AsyncSession,
    *,
    source_id: str,
    tenant_id: str,
    target_tier: AutonomyTier,
    reason: str,
    actor: str,
    actor_type: str,
    actor_role: str,
) -> SourceModel:
    """Enforce the Autonomy Demotion Invariant: only human admins may promote autonomy."""
    source = await session.get(SourceModel, source_id)
    if source is None or source.tenant_id != tenant_id:
        raise LookupError(f"Source '{source_id}' not found")

    current_tier = AutonomyTier(source.autonomy_tier)
    is_promotion = AUTONOMY_ORDER[target_tier] > AUTONOMY_ORDER[current_tier]
    is_demotion = AUTONOMY_ORDER[target_tier] < AUTONOMY_ORDER[current_tier]

    if is_promotion:
        if actor_type != "human":
            raise AutonomyViolationError(
                "Autonomy Demotion Invariant violated: automated actors may only demote autonomy, never promote."
            )
        if actor_role != Role.ADMIN.value:
            raise AutonomyViolationError("Only a human admin may promote a source's autonomy tier.")

    source.autonomy_tier = target_tier.value
    event_type = (
        "autonomy.promoted" if is_promotion else "autonomy.demoted" if is_demotion else "autonomy.reaffirmed"
    )
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type=event_type,
        actor=actor,
        payload={
            "source_id": source_id,
            "from_tier": current_tier.value,
            "to_tier": target_tier.value,
            "actor_type": actor_type,
            "reason": reason,
        },
    )
    await session.commit()
    await session.refresh(source)
    return source


def _to_approval_read(row: ApprovalModel) -> ApprovalRead:
    return ApprovalRead(
        id=row.id,
        tenant_id=row.tenant_id,
        case_id=row.case_id,
        run_id=row.run_id,
        action_type=row.action_type,
        target_connector=row.target_connector,
        parameters=row.parameters_json or {},
        destructive=row.destructive,
        required_approvals=row.required_approvals,
        status=ApprovalStatus(row.status),
        requested_by=row.requested_by,
        proposer_id=row.proposer_id,
        approvers=list(row.approvers_json or []),
        rejected_by=row.rejected_by,
        reason=row.reason,
        execution_result=row.execution_result_json,
        created_at_wib=format_wib(row.created_at),
        executed_at_wib=format_wib(row.executed_at),
    )


async def create_approval_request(
    session: AsyncSession,
    *,
    tenant_id: str,
    req: ApprovalRequestCreate,
    actor: str,
    proposer_id: str | None = None,
) -> ApprovalRead:
    destructive = req.action_type.lower() in DESTRUCTIVE_ACTIONS
    required = 2 if destructive else 1
    approval_id = f"apr-{uuid.uuid4().hex[:12]}"
    row = ApprovalModel(
        id=approval_id,
        tenant_id=tenant_id,
        case_id=req.case_id,
        run_id=req.run_id,
        action_type=req.action_type,
        target_connector=req.target_connector,
        parameters_json=req.parameters,
        destructive=destructive,
        required_approvals=required,
        status=ApprovalStatus.PENDING.value,
        requested_by=actor or req.requested_by,
        proposer_id=proposer_id,
        approvers_json=[],
        reason=req.reason,
        created_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="approval.requested",
        actor=actor or req.requested_by,
        case_id=req.case_id,
        run_id=req.run_id,
        payload={
            "approval_id": approval_id,
            "action_type": req.action_type,
            "destructive": destructive,
            "required_approvals": required,
            "target_connector": req.target_connector,
            "proposer_id": proposer_id,
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_approval_read(row)


async def list_approvals(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    status: str | None = None,
) -> list[ApprovalRead]:
    stmt = select(ApprovalModel).where(ApprovalModel.tenant_id == tenant_id)
    if status:
        stmt = stmt.where(ApprovalModel.status == status)
    stmt = stmt.order_by(ApprovalModel.created_at.desc())
    rows = (await session.execute(stmt)).scalars().all()
    return [_to_approval_read(r) for r in rows]


async def decide_approval(
    session: AsyncSession,
    *,
    approval_id: str,
    tenant_id: str,
    decision_req: ApprovalDecisionRequest,
    actor: str,
    actor_role: str,
    actor_id: str | None = None,
) -> ApprovalRead:
    if actor_role not in FOUR_EYES_APPROVER_ROLES:
        raise ApprovalPolicyError(
            f"Role '{actor_role}' cannot approve or reject containment actions; requires admin or containment_approver."
        )
    row = await session.get(ApprovalModel, approval_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Approval '{approval_id}' not found")
    if row.status != ApprovalStatus.PENDING.value:
        raise ApprovalPolicyError(f"Approval '{approval_id}' is already {row.status}.")
    if actor == row.requested_by or (actor_id and row.proposer_id and actor_id == row.proposer_id):
        raise ApprovalPolicyError(
            "4-Eyes separation of duties violated: proposer cannot approve their own containment request."
        )

    approvers = list(row.approvers_json or [])
    if decision_req.decision == "reject":
        row.status = ApprovalStatus.REJECTED.value
        row.rejected_by = actor
        event_type = "approval.rejected"
    else:
        if actor in approvers:
            raise ApprovalPolicyError(
                f"4-Eyes violation: user '{actor}' has already approved this request; a second distinct approver is required."
            )
        approvers.append(actor)
        row.approvers_json = approvers
        if len(approvers) >= row.required_approvals:
            row.status = ApprovalStatus.APPROVED.value
            row.executed_at = utc_now()
            row.execution_result_json = {
                "dispatch": "ready_for_dispatch",
                "idempotency_key": row.id,
                "target_connector": row.target_connector,
                "action_type": row.action_type,
                "note": "Quorum met. Ready for safe idempotent containment dispatch.",
            }
            event_type = "approval.approved_final"
        else:
            event_type = "approval.approved_partial"

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type=event_type,
        actor=actor,
        case_id=row.case_id,
        run_id=row.run_id,
        payload={
            "approval_id": row.id,
            "decision": decision_req.decision,
            "approvers": approvers,
            "required_approvals": row.required_approvals,
            "status": row.status,
            "comment": decision_req.comment,
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_approval_read(row)


async def dispatch_approved_action(
    session: AsyncSession,
    *,
    approval_id: str,
    tenant_id: str,
    actor: str,
) -> ApprovalRead:
    """Idempotently dispatch a quorum-approved containment action (dry-run by default)."""
    row = await session.get(ApprovalModel, approval_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Approval '{approval_id}' not found")
    if row.status == ApprovalStatus.EXECUTED.value:
        return _to_approval_read(row)
    approvers = list(row.approvers_json or [])
    if row.status not in {ApprovalStatus.APPROVED.value, ApprovalStatus.FAILED.value} or len(approvers) < row.required_approvals:
        raise ApprovalPolicyError(
            f"Approval '{approval_id}' cannot be dispatched: status={row.status}, "
            f"approvers={len(approvers)}/{row.required_approvals}."
        )

    dry_run = get_bool_setting("containment_dry_run", "CONTAINMENT_DRY_RUN", True)
    base_url = os.getenv("SIEM_BASE_URL", "").strip()
    now = utc_now()

    if dry_run:
        row.status = ApprovalStatus.EXECUTED.value
        row.executed_at = now
        row.execution_result_json = {
            "mode": "dry_run",
            "idempotency_key": row.id,
            "target_connector": row.target_connector,
            "action_type": row.action_type,
            "parameters": row.parameters_json or {},
            "dispatched_by": actor,
            "note": "Safe dry-run completed (CONTAINMENT_DRY_RUN=true).",
        }
        event_type = "approval.dispatched"
    else:
        from sqlalchemy import select as sa_select

        from services.api.core.integrations import _decrypt_integration_secrets
        from services.api.db.models import IntegrationModel
        from services.connectors.pull_adapters import execute_connector_containment
        from services.connectors.siem_generic import GenericSiemConnector
        from services.mcp_runner.main import _assert_egress_allowed

        int_rows = (
            await session.execute(
                sa_select(IntegrationModel).where(
                    IntegrationModel.tenant_id == tenant_id,
                    IntegrationModel.enabled.is_(True),
                )
            )
        ).scalars().all()
        target_key = (row.target_connector or "").lower().strip()
        matched_int = next(
            (i for i in int_rows if i.id.lower() == target_key or (i.base_id or "").lower() == target_key),
            None,
        )

        if matched_int is not None:
            try:
                adapter_id = (matched_int.base_id or matched_int.id).lower().strip()
                secrets = _decrypt_integration_secrets(matched_int)
                result = await execute_connector_containment(
                    adapter_id,
                    dict(matched_int.config_json or {}),
                    secrets,
                    action_type=row.action_type,
                    parameters=row.parameters_json or {},
                    idempotency_key=row.id,
                )
                row.status = ApprovalStatus.EXECUTED.value
                row.executed_at = now
                row.execution_result_json = {
                    "mode": "live",
                    "adapter": adapter_id,
                    "integration_id": matched_int.id,
                    "idempotency_key": row.id,
                    "target_connector": row.target_connector,
                    "action_type": row.action_type,
                    "dispatched_by": actor,
                    "response": result,
                }
                event_type = "approval.dispatched"
            except Exception as exc:
                row.status = ApprovalStatus.FAILED.value
                row.execution_result_json = {
                    "mode": "live",
                    "integration_id": matched_int.id,
                    "idempotency_key": row.id,
                    "target_connector": row.target_connector,
                    "action_type": row.action_type,
                    "dispatched_by": actor,
                    "error": str(getattr(exc, "detail", exc)),
                }
                event_type = "approval.dispatch_failed"
        elif base_url:
            try:
                _assert_egress_allowed(base_url)
                conn = GenericSiemConnector(
                    base_url=base_url,
                    api_token=os.getenv("SIEM_API_TOKEN") or None,
                )
                result = await conn.execute_approved_action(
                    row.action_type,
                    row.parameters_json or {},
                    idempotency_key=row.id,
                )
                row.status = ApprovalStatus.EXECUTED.value
                row.executed_at = now
                row.execution_result_json = {
                    "mode": "live",
                    "idempotency_key": row.id,
                    "target_connector": row.target_connector,
                    "action_type": row.action_type,
                    "dispatched_by": actor,
                    "response": result,
                }
                event_type = "approval.dispatched"
            except Exception as exc:
                row.status = ApprovalStatus.FAILED.value
                row.execution_result_json = {
                    "mode": "live",
                    "idempotency_key": row.id,
                    "target_connector": row.target_connector,
                    "action_type": row.action_type,
                    "dispatched_by": actor,
                    "error": str(getattr(exc, "detail", exc)),
                }
                event_type = "approval.dispatch_failed"
        else:
            row.status = ApprovalStatus.EXECUTED.value
            row.executed_at = now
            row.execution_result_json = {
                "mode": "dry_run",
                "idempotency_key": row.id,
                "target_connector": row.target_connector,
                "action_type": row.action_type,
                "parameters": row.parameters_json or {},
                "dispatched_by": actor,
                "note": "No enabled containment integration or SIEM_BASE_URL configured; completed as dry-run.",
            }
            event_type = "approval.dispatched"

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type=event_type,
        actor=actor,
        case_id=row.case_id,
        run_id=row.run_id,
        payload={
            "approval_id": row.id,
            "idempotency_key": row.id,
            "status": row.status,
            "mode": row.execution_result_json.get("mode"),
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_approval_read(row)
