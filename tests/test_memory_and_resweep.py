"""Tests for System of Learning verdict memory recall and Retrospective TI Re-Sweep."""

import pytest

from packages.shared.schemas import (
    FindingCreate,
    IOCItemCreate,
    Severity,
    SourceConfigCreate,
    SourceKind,
    VerdictMemoryCreate,
)
from services.api.core.federation import create_or_update_source
from services.api.core.memory import recall_verdicts, store_verdict_memory
from services.api.core.threat_intel import add_ioc
from services.api.core.triage import ingest_finding
from services.api.db.session import DatabaseManager


@pytest.mark.asyncio
async def test_verdict_memory_recall() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        await store_verdict_memory(
            session,
            tenant_id="default-soc",
            payload=VerdictMemoryCreate(
                entity_key="app-01.prod",
                mitre_techniques=["T1059", "T1071"],
                verdict="true_positive",
                confidence_pct=92,
                summary="Encoded PowerShell beacon to external C2 server.",
            ),
        )
        await store_verdict_memory(
            session,
            tenant_id="default-soc",
            payload=VerdictMemoryCreate(
                entity_key="printer-02",
                mitre_techniques=["T1046"],
                verdict="false_positive",
                confidence_pct=85,
                summary="Authorized internal SNMP inventory scan.",
            ),
        )

        hits = await recall_verdicts(session, tenant_id="default-soc", query="app-01.prod T1059 beacon")
        assert len(hits) == 2
        assert hits[0].entity_key == "app-01.prod"
        assert hits[0].verdict == "true_positive"
    await db.dispose()


@pytest.mark.asyncio
async def test_retrospective_ti_resweep_matches_old_findings() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        await create_or_update_source(
            session,
            tenant_id="default-soc",
            payload=SourceConfigCreate(id="src-wh", name="WH", kind=SourceKind.WEBHOOK),
        )
        old_finding = await ingest_finding(
            session,
            payload=FindingCreate(
                tenant_id="default-soc",
                source_id="src-wh",
                title="Normal outbound TLS connection",
                severity=Severity.LOW,
                entity_host="web-01",
                entity_ip="203.0.113.77",
            ),
        )

        # Later a new threat-intel IOC arrives for that IP
        _, resweep = await add_ioc(
            session,
            tenant_id="default-soc",
            payload=IOCItemCreate(
                ioc_type="ip",
                value="203.0.113.77",
                source="CISA-KEV-feed",
                severity=Severity.CRITICAL,
                auto_resweep=True,
            ),
        )
        assert resweep is not None
        assert resweep.swept_findings == 1
        assert resweep.new_matches == 1
        assert resweep.matches[0].finding_id == old_finding.id
    await db.dispose()
