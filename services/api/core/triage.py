"""Alert fusion, 7-stage kill chain classifier, entity risk rollup, and human-first device triage."""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    KILL_CHAIN_ORDER,
    CaseCreate,
    DeviceTriageBucket,
    DeviceTriageRow,
    FindingCreate,
    FindingRead,
    KillChainStage,
    Severity,
    TriageActionRequest,
)
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import DeviceTriageStateModel, FindingModel

SEVERITY_WEIGHT: dict[str, int] = {
    Severity.CRITICAL.value: 90,
    Severity.HIGH.value: 70,
    Severity.MEDIUM.value: 45,
    Severity.LOW.value: 20,
    Severity.INFO.value: 5,
}

_KILL_CHAIN_KEYWORDS: list[tuple[KillChainStage, tuple[str, ...]]] = [
    (KillChainStage.EXFIL_IMPACT, ("exfil", "ransom", "encrypt", "wiper", "c2", "t1041", "t1486", "t1071")),
    (KillChainStage.LATERAL_MOVEMENT, ("lateral", "psexec", "rdp", "smb", "winrm", "ssh", "t1021", "t1570")),
    (
        KillChainStage.DEFENSE_EVASION_CRED,
        ("lsass", "mimikatz", "credential", "kerberoast", "tamper", "bypass", "t1003", "t1558", "t1562"),
    ),
    (
        KillChainStage.PERSISTENCE_PRIVESC,
        ("persist", "cron", "systemd", "registry", "sudo", "privesc", "scheduled", "t1053", "t1547", "t1548"),
    ),
    (
        KillChainStage.EXECUTION,
        ("powershell", "cmd.exe", "bash", "curl", "python", "script", "exec", "t1059", "t1204"),
    ),
    (KillChainStage.INITIAL_ACCESS, ("phish", "exploit", "cve-", "brute", "login", "t1566", "t1190", "t1110")),
    (KillChainStage.RECON, ("scan", "nmap", "probe", "enum", "recon", "discovery", "t1046", "t1595")),
]


def classify_kill_chain(title: str, description: str, mitre_techniques: list[str]) -> KillChainStage:
    haystack = " ".join([title, description, *mitre_techniques]).lower()
    for stage, keywords in _KILL_CHAIN_KEYWORDS:
        if any(kw in haystack for kw in keywords):
            return stage
    return KillChainStage.EXECUTION


def compute_risk_score(severity: Severity, kill_chain_stage: KillChainStage, ioc_count: int) -> int:
    base = SEVERITY_WEIGHT.get(severity.value, 40)
    stage_idx = KILL_CHAIN_ORDER.index(kill_chain_stage)
    bonus = min(10, stage_idx * 2 + ioc_count * 2)
    return min(100, base + bonus)


def entity_key_for(host: str, ip: str) -> str:
    return (host or ip or "unknown-entity").strip().lower()


def to_finding_read(row: FindingModel) -> FindingRead:
    return FindingRead(
        id=row.id,
        tenant_id=row.tenant_id,
        source_id=row.source_id,
        external_id=row.external_id,
        title=row.title,
        description=row.description,
        severity=Severity(row.severity),
        entity_host=row.entity_host,
        entity_ip=row.entity_ip,
        entity_user=row.entity_user,
        kill_chain_stage=KillChainStage(row.kill_chain_stage),
        mitre_techniques=list(row.mitre_techniques_json or []),
        iocs=list(row.iocs_json or []),
        risk_score=row.risk_score,
        triage_bucket=DeviceTriageBucket(row.triage_bucket),
        case_id=row.case_id,
        created_at=row.created_at,
        created_at_wib=format_wib(row.created_at),
    )


async def ingest_finding(
    session: AsyncSession,
    *,
    payload: FindingCreate,
    actor: str = "system:ingest",
) -> FindingRead:
    stage = classify_kill_chain(payload.title, payload.description, payload.mitre_techniques)
    risk = compute_risk_score(payload.severity, stage, len(payload.iocs))
    bucket = (
        DeviceTriageBucket.RECOMMENDED.value
        if risk >= 80
        else DeviceTriageBucket.NEEDS_LOOK.value
        if risk >= 45
        else DeviceTriageBucket.WATCHING.value
    )
    fid = f"f-{utc_now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}"
    row = FindingModel(
        id=fid,
        tenant_id=payload.tenant_id,
        source_id=payload.source_id,
        external_id=payload.external_id,
        title=payload.title,
        description=payload.description,
        severity=payload.severity.value,
        entity_host=payload.entity_host,
        entity_ip=payload.entity_ip,
        entity_user=payload.entity_user,
        kill_chain_stage=stage.value,
        mitre_techniques_json=payload.mitre_techniques,
        iocs_json=payload.iocs,
        risk_score=risk,
        triage_bucket=bucket,
        raw_payload_json=payload.raw_payload,
        created_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=payload.tenant_id,
        event_type="finding.ingested",
        actor=actor,
        payload={
            "finding_id": fid,
            "source_id": payload.source_id,
            "severity": payload.severity.value,
            "kill_chain_stage": stage.value,
            "risk_score": risk,
            "entity_key": entity_key_for(payload.entity_host, payload.entity_ip),
        },
    )
    await session.commit()
    await session.refresh(row)
    return to_finding_read(row)


async def list_findings(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    limit: int = 100,
) -> list[FindingRead]:
    stmt = (
        select(FindingModel)
        .where(FindingModel.tenant_id == tenant_id)
        .order_by(FindingModel.created_at.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [to_finding_read(r) for r in rows]


async def build_device_triage(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    bucket_filter: str | None = None,
) -> list[DeviceTriageRow]:
    findings_stmt = (
        select(FindingModel)
        .where(FindingModel.tenant_id == tenant_id)
        .order_by(FindingModel.created_at.desc())
    )
    findings = (await session.execute(findings_stmt)).scalars().all()

    state_stmt = select(DeviceTriageStateModel).where(DeviceTriageStateModel.tenant_id == tenant_id)
    state_map = {s.entity_key: s for s in (await session.execute(state_stmt)).scalars().all()}

    grouped: dict[str, list[FindingModel]] = defaultdict(list)
    for f in findings:
        grouped[entity_key_for(f.entity_host, f.entity_ip)].append(f)

    rows: list[DeviceTriageRow] = []
    for ekey, items in grouped.items():
        latest = items[0]
        max_risk = max(i.risk_score for i in items)
        max_sev_str = max(items, key=lambda x: SEVERITY_WEIGHT.get(x.severity, 0)).severity
        stages = sorted(
            {KillChainStage(i.kill_chain_stage) for i in items},
            key=lambda s: KILL_CHAIN_ORDER.index(s),
        )
        progress_pct = round((len(stages) / len(KILL_CHAIN_ORDER)) * 100)
        mitres = sorted({m for i in items for m in (i.mitre_techniques_json or [])})

        state = state_map.get(ekey)
        if state:
            bucket = DeviceTriageBucket(state.bucket)
            snooze_wib = format_wib(state.snooze_until)
        elif any(i.case_id for i in items):
            bucket = DeviceTriageBucket.INVESTIGATING
            snooze_wib = format_wib(None)
        elif max_risk >= 80 or len(stages) >= 2:
            bucket = DeviceTriageBucket.RECOMMENDED
            snooze_wib = format_wib(None)
        elif max_risk >= 45:
            bucket = DeviceTriageBucket.NEEDS_LOOK
            snooze_wib = format_wib(None)
        else:
            bucket = DeviceTriageBucket.WATCHING
            snooze_wib = format_wib(None)

        if bucket_filter and bucket.value != bucket_filter:
            continue

        rows.append(
            DeviceTriageRow(
                entity_key=ekey,
                entity_host=latest.entity_host or ekey,
                entity_ip=latest.entity_ip,
                bucket=bucket,
                finding_count=len(items),
                max_risk_score=max_risk,
                max_severity=Severity(max_sev_str),
                kill_chain_stages=stages,
                kill_chain_progress_pct=progress_pct,
                mitre_techniques=mitres,
                what_is_new=latest.title,
                snooze_until_wib=snooze_wib,
                latest_finding_wib=format_wib(latest.created_at),
            )
        )
    rows.sort(key=lambda r: (r.max_risk_score, r.finding_count), reverse=True)
    return rows


async def apply_triage_action(
    session: AsyncSession,
    *,
    tenant_id: str,
    req: TriageActionRequest,
    actor: str,
) -> dict:
    from services.api.core.cases import create_case

    ekey = req.entity_key.strip().lower()
    state = await session.get(DeviceTriageStateModel, (tenant_id, ekey))
    if state is None:
        state = DeviceTriageStateModel(tenant_id=tenant_id, entity_key=ekey)
        session.add(state)

    created_case_id: str | None = None
    if req.action == "investigate":
        state.bucket = DeviceTriageBucket.INVESTIGATING.value
        state.snooze_until = None
        f_stmt = select(FindingModel).where(FindingModel.tenant_id == tenant_id)
        all_f = (await session.execute(f_stmt)).scalars().all()
        matched = [f for f in all_f if entity_key_for(f.entity_host, f.entity_ip) == ekey]
        max_sev = (
            max(matched, key=lambda x: SEVERITY_WEIGHT.get(x.severity, 0)).severity
            if matched
            else Severity.MEDIUM.value
        )
        case = await create_case(
            session,
            payload=CaseCreate(
                tenant_id=tenant_id,
                title=f"Investigation: {ekey}",
                severity=Severity(max_sev),
                finding_ids=[f.id for f in matched],
                assigned_to=actor,
            ),
            actor=actor,
        )
        created_case_id = case.id
    elif req.action == "watch":
        state.bucket = DeviceTriageBucket.WATCHING.value
        state.snooze_until = None
    elif req.action == "snooze":
        state.bucket = DeviceTriageBucket.WATCHING.value
        state.snooze_until = utc_now() + timedelta(days=req.days)
    elif req.action == "dismiss":
        state.bucket = DeviceTriageBucket.NOT_A_CONCERN.value
        state.snooze_until = None

    state.note = req.note
    state.updated_by = actor
    state.updated_at = utc_now()

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type=f"triage.{req.action}",
        actor=actor,
        case_id=created_case_id,
        payload={"entity_key": ekey, "bucket": state.bucket, "note": req.note, "days": req.days},
    )
    await session.commit()
    return {
        "entity_key": ekey,
        "action": req.action,
        "bucket": state.bucket,
        "case_id": created_case_id,
        "snooze_until_wib": format_wib(state.snooze_until),
    }
