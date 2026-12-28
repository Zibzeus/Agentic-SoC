"""Tests for 7-stage Kill Chain, Device Triage, WIB timestamps, multi-tenancy, and Epistemic Briefs."""

import pytest

from packages.shared.schemas import (
    FindingCreate,
    KillChainStage,
    Severity,
    SourceConfigCreate,
    SourceKind,
    TriageActionRequest,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.cases import get_case
from services.api.core.federation import create_or_update_source
from services.api.core.triage import (
    apply_triage_action,
    build_device_triage,
    classify_kill_chain,
    ingest_finding,
)
from services.api.db.session import DatabaseManager


def test_wib_formatting_and_kill_chain() -> None:
    assert format_wib(None) == NOT_RECORDED
    assert format_wib(utc_now()).endswith("WIB")
    assert (
        classify_kill_chain("LSASS credential dumping", "", ["T1003"])
        == KillChainStage.DEFENSE_EVASION_CRED
    )
    assert classify_kill_chain("Outbound ransomware exfil C2", "", []) == KillChainStage.EXFIL_IMPACT


@pytest.mark.asyncio
async def test_device_triage_grouping_and_tenant_isolation() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        await create_or_update_source(
            session,
            tenant_id="tenant-a",
            payload=SourceConfigCreate(id="src-a", name="A", kind=SourceKind.WEBHOOK),
        )
        await create_or_update_source(
            session,
            tenant_id="tenant-b",
            payload=SourceConfigCreate(id="src-b", name="B", kind=SourceKind.WEBHOOK),
        )
        await ingest_finding(
            session,
            payload=FindingCreate(
                tenant_id="tenant-a",
                source_id="src-a",
                title="Suspicious PowerShell execution",
                severity=Severity.HIGH,
                entity_host="FIN-SRV-01",
                entity_ip="10.10.1.5",
                mitre_techniques=["T1059"],
            ),
        )
        await ingest_finding(
            session,
            payload=FindingCreate(
                tenant_id="tenant-a",
                source_id="src-a",
                title="LSASS dump attempt detected",
                severity=Severity.CRITICAL,
                entity_host="FIN-SRV-01",
                entity_ip="10.10.1.5",
                mitre_techniques=["T1003"],
            ),
        )
        await ingest_finding(
            session,
            payload=FindingCreate(
                tenant_id="tenant-b",
                source_id="src-b",
                title="Port scan",
                severity=Severity.LOW,
                entity_host="OTHER-HOST",
                entity_ip="10.20.0.9",
            ),
        )

        devices_a = await build_device_triage(session, tenant_id="tenant-a")
        assert len(devices_a) == 1
        assert devices_a[0].finding_count == 2
        assert len(devices_a[0].kill_chain_stages) == 2

        devices_b = await build_device_triage(session, tenant_id="tenant-b")
        assert len(devices_b) == 1
        assert devices_b[0].entity_host == "OTHER-HOST"

        action = await apply_triage_action(
            session,
            tenant_id="tenant-a",
            req=TriageActionRequest(entity_key="FIN-SRV-01", action="investigate"),
            actor="analyst-1",
        )
        assert action["case_id"] is not None
        case = await get_case(session, case_id=action["case_id"], tenant_id="tenant-a")
        assert case is not None
        assert case.finding_count == 2
        assert case.epistemic_brief.measured_telemetry["edr_process_tree"] == NOT_RECORDED
        assert len(case.epistemic_brief.would_settle_it) >= 1
    await db.dispose()
