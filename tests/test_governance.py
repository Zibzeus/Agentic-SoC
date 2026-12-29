"""Tests for Autonomy Demotion Invariant, 4-Eyes Approval Gate, and SHA-256 Hash-Chained Ledger."""

import pytest
from sqlalchemy import update

from packages.shared.schemas import (
    ApprovalDecisionRequest,
    ApprovalRequestCreate,
    ApprovalStatus,
    AutonomyTier,
    Role,
    SourceConfigCreate,
    SourceKind,
)
from services.api.core.federation import create_or_update_source
from services.api.core.governance import (
    ApprovalPolicyError,
    AutonomyViolationError,
    append_ledger_entry,
    create_approval_request,
    decide_approval,
    update_source_autonomy,
    verify_ledger_chain,
)
from services.api.db.models import DecisionLedgerModel
from services.api.db.session import DatabaseManager


@pytest.mark.asyncio
async def test_autonomy_demotion_invariant() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        src = await create_or_update_source(
            session,
            tenant_id="default-soc",
            payload=SourceConfigCreate(
                id="src-test",
                name="Test Source",
                kind=SourceKind.WEBHOOK,
                autonomy_tier=AutonomyTier.ENRICH_TRIAGE,
            ),
        )
        # Automated agent can DEMOTE
        demoted = await update_source_autonomy(
            session,
            source_id=src.id,
            tenant_id="default-soc",
            target_tier=AutonomyTier.OBSERVE,
            reason="Low confidence",
            actor="agent:runtime",
            actor_type="agent",
            actor_role=Role.TIER2_ANALYST.value,
        )
        assert demoted.autonomy_tier == AutonomyTier.OBSERVE.value

        # Automated agent CANNOT PROMOTE
        with pytest.raises(AutonomyViolationError):
            await update_source_autonomy(
                session,
                source_id=src.id,
                tenant_id="default-soc",
                target_tier=AutonomyTier.PROPOSE_RESPONSE,
                reason="Attempt self-promotion",
                actor="agent:runtime",
                actor_type="agent",
                actor_role=Role.ADMIN.value,
            )

        # Non-admin human CANNOT PROMOTE
        with pytest.raises(AutonomyViolationError):
            await update_source_autonomy(
                session,
                source_id=src.id,
                tenant_id="default-soc",
                target_tier=AutonomyTier.ENRICH_TRIAGE,
                reason="Analyst promotion",
                actor="alice",
                actor_type="human",
                actor_role=Role.TIER1_ANALYST.value,
            )

        # Human admin CAN PROMOTE
        promoted = await update_source_autonomy(
            session,
            source_id=src.id,
            tenant_id="default-soc",
            target_tier=AutonomyTier.ENRICH_TRIAGE,
            reason="Admin restored tier",
            actor="root-admin",
            actor_type="human",
            actor_role=Role.ADMIN.value,
        )
        assert promoted.autonomy_tier == AutonomyTier.ENRICH_TRIAGE.value
    await db.dispose()


@pytest.mark.asyncio
async def test_four_eyes_approval_gate() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        apr = await create_approval_request(
            session,
            tenant_id="default-soc",
            req=ApprovalRequestCreate(
                action_type="isolate_host",
                target_connector="generic_siem",
                parameters={"agent_id": "win-host-01"},
                reason="Confirmed C2 beacon",
            ),
            actor="agent:responder",
        )
        assert apr.destructive is True
        assert apr.required_approvals == 2

        # Non-approver role rejected
        with pytest.raises(ApprovalPolicyError):
            await decide_approval(
                session,
                approval_id=apr.id,
                tenant_id="default-soc",
                decision_req=ApprovalDecisionRequest(decision="approve"),
                actor="t1-analyst",
                actor_role=Role.TIER1_ANALYST.value,
            )

        # First valid approval stays pending (1/2)
        step1 = await decide_approval(
            session,
            approval_id=apr.id,
            tenant_id="default-soc",
            decision_req=ApprovalDecisionRequest(decision="approve", comment="First review"),
            actor="approver-a",
            actor_role=Role.CONTAINMENT_APPROVER.value,
        )
        assert step1.status == ApprovalStatus.PENDING
        assert step1.approvers == ["approver-a"]

        # Same approver cannot approve twice
        with pytest.raises(ApprovalPolicyError):
            await decide_approval(
                session,
                approval_id=apr.id,
                tenant_id="default-soc",
                decision_req=ApprovalDecisionRequest(decision="approve"),
                actor="approver-a",
                actor_role=Role.CONTAINMENT_APPROVER.value,
            )

        # Second distinct approver completes 4-Eyes (2/2)
        step2 = await decide_approval(
            session,
            approval_id=apr.id,
            tenant_id="default-soc",
            decision_req=ApprovalDecisionRequest(decision="approve", comment="Second review"),
            actor="approver-b",
            actor_role=Role.ADMIN.value,
        )
        assert step2.status == ApprovalStatus.APPROVED
        assert step2.approvers == ["approver-a", "approver-b"]
    await db.dispose()


@pytest.mark.asyncio
async def test_sha256_ledger_chain_detects_tampering() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        e1 = await append_ledger_entry(
            session, tenant_id="default-soc", event_type="evt.one", actor="sys", payload={"k": 1}
        )
        await append_ledger_entry(
            session, tenant_id="default-soc", event_type="evt.two", actor="sys", payload={"k": 2}
        )
        await session.commit()

        ok = await verify_ledger_chain(session, tenant_id="default-soc")
        assert ok.valid is True
        assert ok.checked_entries == 2

        # Tamper payload of entry 1
        await session.execute(
            update(DecisionLedgerModel)
            .where(DecisionLedgerModel.id == e1.id)
            .values(payload_json={"k": 999})
        )
        await session.commit()

        bad = await verify_ledger_chain(session, tenant_id="default-soc")
        assert bad.valid is False
        assert bad.broken_seq == e1.seq
    await db.dispose()
