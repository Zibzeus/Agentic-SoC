"""Live integration tests against real PostgreSQL RLS + NATS JetStream (run inside container)."""

import os
import uuid

import pytest
from sqlalchemy import text

from packages.shared.nats_client import SUBJECT_FINDING_INGESTED, NatsBus
from packages.shared.schemas import (
    ApprovalDecisionRequest,
    ApprovalRequestCreate,
    ApprovalStatus,
    FindingCreate,
    Role,
    Severity,
    SourceConfigCreate,
    SourceKind,
)
from services.api.core.federation import create_or_update_source
from services.api.core.governance import create_approval_request, decide_approval, verify_ledger_chain
from services.api.core.triage import ingest_finding
from services.api.db.session import DatabaseManager
from services.api.deps import set_tenant_rls

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_LIVE_INTEGRATION") != "1",
    reason="Set RUN_LIVE_INTEGRATION=1 inside Docker network to run live Postgres/NATS tests.",
)


@pytest.mark.asyncio
async def test_live_postgres_rls_and_four_eyes() -> None:
    db = DatabaseManager(os.environ["DATABASE_URL"])
    ta = f"rls-a-{uuid.uuid4().hex[:6]}"
    tb = f"rls-b-{uuid.uuid4().hex[:6]}"
    async with db.session_maker() as session:
        # Insert tenant A row under RLS
        await set_tenant_rls(session, ta)
        src_a = await create_or_update_source(
            session, tenant_id=ta, payload=SourceConfigCreate(name="A", kind=SourceKind.WEBHOOK)
        )
        await ingest_finding(
            session,
            payload=FindingCreate(
                tenant_id=ta,
                source_id=src_a.id,
                title="Tenant A secret alert",
                severity=Severity.HIGH,
                entity_host="a-host",
            ),
        )
        # Re-bind RLS because commit may reset transaction-local state; session-level set_config persists
        await set_tenant_rls(session, tb)
        rows_seen_by_b = (await session.execute(text("SELECT id, title FROM findings"))).all()
        assert len(rows_seen_by_b) == 0, f"RLS leak detected: {rows_seen_by_b}"

        await set_tenant_rls(session, ta)
        rows_seen_by_a = (await session.execute(text("SELECT id, title FROM findings"))).all()
        assert len(rows_seen_by_a) == 1

        # Verify 4-Eyes and ledger integrity on live PostgreSQL
        apr = await create_approval_request(
            session,
            tenant_id=ta,
            req=ApprovalRequestCreate(action_type="isolate_host", reason="Live PG test"),
            actor="agent:responder",
        )
        p1 = await decide_approval(
            session,
            approval_id=apr.id,
            tenant_id=ta,
            decision_req=ApprovalDecisionRequest(decision="approve"),
            actor="approver-1",
            actor_role=Role.CONTAINMENT_APPROVER.value,
        )
        assert p1.status == ApprovalStatus.PENDING
        p2 = await decide_approval(
            session,
            approval_id=apr.id,
            tenant_id=ta,
            decision_req=ApprovalDecisionRequest(decision="approve"),
            actor="approver-2",
            actor_role=Role.ADMIN.value,
        )
        assert p2.status == ApprovalStatus.APPROVED
        ver = await verify_ledger_chain(session, tenant_id=ta)
        assert ver.valid is True
    # Auto-cleanup temporary RLS test tenants so live DB stays clean
    async with db.session_maker() as session:
        for tid in (ta, tb):
            await set_tenant_rls(session, tid)
            for tbl in ("decision_ledger", "approvals", "findings", "sources"):
                await session.execute(text(f"DELETE FROM {tbl} WHERE tenant_id = :tid"), {"tid": tid})
        await session.commit()
    await db.dispose()


@pytest.mark.asyncio
async def test_live_nats_jetstream_publish() -> None:
    bus = NatsBus(os.environ["NATS_URL"])
    assert await bus.connect() is True
    try:
        published = await bus.publish(
            SUBJECT_FINDING_INGESTED, {"tenant_id": "itest", "finding_id": "f-itest", "autonomy_tier": "observe"}
        )
        assert published is True
    finally:
        await bus.close()
