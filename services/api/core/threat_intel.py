"""Threat Intel IOC/CISA KEV watchlist and Retrospective Historical Re-Sweep engine."""

from __future__ import annotations

import json
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import (
    IOCItemCreate,
    IOCItemRead,
    Severity,
    TIResweepMatchRead,
    TIResweepResult,
)
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import FindingModel, IOCModel, TIResweepMatchModel


def _to_ioc_read(row: IOCModel) -> IOCItemRead:
    return IOCItemRead(
        id=row.id,
        tenant_id=row.tenant_id,
        ioc_type=row.ioc_type,
        value=row.value,
        source=row.source,
        severity=Severity(row.severity),
        cve_id=row.cve_id,
        description=row.description,
        created_at_wib=format_wib(row.created_at),
    )


async def add_ioc(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: IOCItemCreate,
    actor: str = "analyst",
) -> tuple[IOCItemRead, TIResweepResult | None]:
    ioc_id = f"ioc-{uuid.uuid4().hex[:12]}"
    row = IOCModel(
        id=ioc_id,
        tenant_id=tenant_id,
        ioc_type=payload.ioc_type,
        value=payload.value.strip(),
        source=payload.source,
        severity=payload.severity.value,
        cve_id=payload.cve_id,
        description=payload.description,
        created_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ti.ioc_added",
        actor=actor,
        payload={"ioc_id": ioc_id, "ioc_type": row.ioc_type, "value": row.value, "cve_id": row.cve_id},
    )
    await session.commit()
    await session.refresh(row)

    resweep_result = None
    if payload.auto_resweep:
        resweep_result = await run_retrospective_resweep(
            session, tenant_id=tenant_id, ioc_ids=[row.id], actor=actor
        )
    return _to_ioc_read(row), resweep_result


async def list_iocs(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    q: str | None = None,
    source: str | None = None,
    ioc_type: str | None = None,
) -> list[IOCItemRead]:
    stmt = select(IOCModel).where(IOCModel.tenant_id == tenant_id)
    if source and source.strip():
        stmt = stmt.where(IOCModel.source == source.strip())
    if ioc_type and ioc_type.strip():
        stmt = stmt.where(IOCModel.ioc_type == ioc_type.strip().lower())
    stmt = stmt.order_by(IOCModel.created_at.desc())
    rows = (await session.execute(stmt)).scalars().all()
    if q and q.strip():
        needle = q.strip().lower()
        rows = [
            r
            for r in rows
            if needle in (r.value or "").lower()
            or needle in (r.description or "").lower()
            or needle in (r.source or "").lower()
            or needle in (r.cve_id or "").lower()
        ]
    return [_to_ioc_read(r) for r in rows]


async def delete_ioc(
    session: AsyncSession,
    *,
    tenant_id: str,
    ioc_id: str,
    actor: str = "analyst",
) -> None:
    row = await session.get(IOCModel, ioc_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"IOC '{ioc_id}' not found.")
    value = row.value
    source = row.source
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ti.ioc_deleted",
        actor=actor,
        payload={"ioc_id": ioc_id, "value": value, "source": source},
    )
    await session.commit()


async def run_retrospective_resweep(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
    ioc_ids: list[str] | None = None,
    actor: str = "system:ti_resweep",
) -> TIResweepResult:
    """Scan previously ingested findings against IOC/CISA KEV entries and record hits."""
    ioc_stmt = select(IOCModel).where(IOCModel.tenant_id == tenant_id)
    if ioc_ids:
        ioc_stmt = ioc_stmt.where(IOCModel.id.in_(ioc_ids))
    iocs = (await session.execute(ioc_stmt)).scalars().all()

    f_stmt = select(FindingModel).where(FindingModel.tenant_id == tenant_id)
    findings = (await session.execute(f_stmt)).scalars().all()

    existing_stmt = select(TIResweepMatchModel).where(TIResweepMatchModel.tenant_id == tenant_id)
    existing_keys = {
        (m.ioc_id, m.finding_id, m.matched_field) for m in (await session.execute(existing_stmt)).scalars().all()
    }

    created: list[TIResweepMatchRead] = []
    for ioc in iocs:
        needle = ioc.value.lower().strip()
        if not needle:
            continue
        for f in findings:
            candidates = {
                "entity_ip": f.entity_ip,
                "entity_host": f.entity_host,
                "iocs": " ".join(f.iocs_json or []),
                "title": f.title,
                "description": f.description,
                "raw_payload": json.dumps(f.raw_payload_json or {}, default=str),
            }
            for field_name, haystack in candidates.items():
                if not haystack or needle not in haystack.lower():
                    continue
                key = (ioc.id, f.id, field_name)
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                mid = f"hit-{uuid.uuid4().hex[:12]}"
                hit = TIResweepMatchModel(
                    id=mid,
                    tenant_id=tenant_id,
                    ioc_id=ioc.id,
                    finding_id=f.id,
                    case_id=f.case_id,
                    matched_field=field_name,
                    matched_value=ioc.value,
                    created_at=utc_now(),
                )
                session.add(hit)
                created.append(
                    TIResweepMatchRead(
                        id=mid,
                        ioc_id=ioc.id,
                        ioc_value=ioc.value,
                        finding_id=f.id,
                        case_id=f.case_id,
                        matched_field=field_name,
                        matched_value=ioc.value,
                        created_at_wib=format_wib(hit.created_at),
                    )
                )
                break  # One match per (ioc, finding) keeps signal crisp

    if created:
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="ti.resweep_hits",
            actor=actor,
            payload={"swept_findings": len(findings), "new_matches": len(created)},
        )
    await session.commit()
    return TIResweepResult(swept_findings=len(findings), new_matches=len(created), matches=created)


async def list_resweep_matches(
    session: AsyncSession,
    *,
    tenant_id: str = "default-soc",
) -> list[TIResweepMatchRead]:
    stmt = (
        select(TIResweepMatchModel, IOCModel.value)
        .join(IOCModel, IOCModel.id == TIResweepMatchModel.ioc_id)
        .where(TIResweepMatchModel.tenant_id == tenant_id)
        .order_by(TIResweepMatchModel.created_at.desc())
    )
    rows = (await session.execute(stmt)).all()
    return [
        TIResweepMatchRead(
            id=m.id,
            ioc_id=m.ioc_id,
            ioc_value=ioc_val,
            finding_id=m.finding_id,
            case_id=m.case_id,
            matched_field=m.matched_field,
            matched_value=m.matched_value,
            created_at_wib=format_wib(m.created_at),
        )
        for m, ioc_val in rows
    ]
