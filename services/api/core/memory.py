"""System of Learning: verdict memory storage and semantic/entity similarity recall."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.llm_gateway import cosine_similarity, deterministic_embedding
from packages.shared.schemas import VerdictMemoryCreate, VerdictMemoryMatch
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.db.models import VerdictMemoryModel


async def store_verdict_memory(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: VerdictMemoryCreate,
    actor: str = "analyst",
) -> VerdictMemoryMatch:
    entity_key = payload.entity_key.strip().lower()
    text = f"{entity_key} {' '.join(payload.mitre_techniques)} {payload.verdict} {payload.summary}"
    vec = deterministic_embedding(text, dim=64)
    now = utc_now()

    existing: VerdictMemoryModel | None = None
    if payload.case_id:
        stmt = (
            select(VerdictMemoryModel)
            .where(
                VerdictMemoryModel.tenant_id == tenant_id,
                VerdictMemoryModel.case_id == payload.case_id,
            )
            .limit(1)
        )
        existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing is not None:
        existing.entity_key = entity_key
        existing.mitre_techniques_json = payload.mitre_techniques
        existing.verdict = payload.verdict
        existing.confidence_pct = payload.confidence_pct
        existing.summary = payload.summary
        existing.embedding_json = vec
        existing.created_at = now
        row = existing
        event_type = "memory.verdict_updated"
    else:
        mid = f"mem-{uuid.uuid4().hex[:12]}"
        row = VerdictMemoryModel(
            id=mid,
            tenant_id=tenant_id,
            case_id=payload.case_id,
            entity_key=entity_key,
            mitre_techniques_json=payload.mitre_techniques,
            verdict=payload.verdict,
            confidence_pct=payload.confidence_pct,
            summary=payload.summary,
            embedding_json=vec,
            created_at=now,
        )
        session.add(row)
        event_type = "memory.verdict_stored"

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type=event_type,
        actor=actor,
        case_id=payload.case_id,
        payload={
            "memory_id": row.id,
            "entity_key": row.entity_key,
            "verdict": row.verdict,
            "confidence_pct": row.confidence_pct,
        },
    )
    await session.commit()
    await session.refresh(row)
    return VerdictMemoryMatch(
        id=row.id,
        case_id=row.case_id,
        entity_key=row.entity_key,
        mitre_techniques=list(row.mitre_techniques_json or []),
        verdict=row.verdict,
        confidence_pct=row.confidence_pct,
        summary=row.summary,
        similarity=1.0,
        created_at_wib=format_wib(row.created_at),
    )


async def recall_verdicts(
    session: AsyncSession,
    *,
    tenant_id: str,
    query: str,
    top_k: int = 5,
) -> list[VerdictMemoryMatch]:
    stmt = select(VerdictMemoryModel).where(VerdictMemoryModel.tenant_id == tenant_id)
    rows = (await session.execute(stmt)).scalars().all()
    q_vec = deterministic_embedding(query, dim=64)
    q_lower = query.lower()

    scored: list[VerdictMemoryMatch] = []
    for r in rows:
        vec = list(r.embedding_json or [])
        sim = cosine_similarity(q_vec, vec)
        # Mild entity/MITRE exact-match boost so historical verdicts for the same host surface first
        if r.entity_key and r.entity_key in q_lower:
            sim = min(1.0, sim + 0.25)
        for tech in r.mitre_techniques_json or []:
            if tech.lower() in q_lower:
                sim = min(1.0, sim + 0.15)
        scored.append(
            VerdictMemoryMatch(
                id=r.id,
                case_id=r.case_id,
                entity_key=r.entity_key,
                mitre_techniques=list(r.mitre_techniques_json or []),
                verdict=r.verdict,
                confidence_pct=r.confidence_pct,
                summary=r.summary,
                similarity=round(sim, 4),
                created_at_wib=format_wib(r.created_at),
            )
        )
    scored.sort(key=lambda m: m.similarity, reverse=True)
    return scored[:top_k]
