"""Bounded Deep Hunt engine with hard max_rounds, max_tokens, and $ budget caps."""

from __future__ import annotations

import os
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.llm_gateway import (
    BifrostClient,
    is_zero_cost_model,
    select_model,
)
from packages.shared.schemas import (
    DeepHuntCreate,
    DeepHuntRead,
    DeepHuntRoundRead,
    EpistemicBrief,
    FinOpsSummaryRead,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.memory import recall_verdicts
from services.api.db.models import (
    CaseModel,
    DeepHuntModel,
    FindingModel,
    IOCModel,
    LLMUsageLedgerModel,
)

DEFAULT_BLIND_SPOTS = [
    "Uncollected kernel/memory forensic dumps from endpoints.",
    "Decrypted TLS application payload bodies beyond metadata/flow.",
    "Unmanaged, offline, or un-onboarded devices outside connected sources.",
    "External SaaS/cloud audit logs not wired into Federation sources.",
]


def _to_hunt_read(row: DeepHuntModel) -> DeepHuntRead:
    return DeepHuntRead(
        id=row.id,
        tenant_id=row.tenant_id,
        case_id=row.case_id,
        hypothesis=row.hypothesis,
        model=row.model,
        status=row.status,
        stop_reason=row.stop_reason,
        rounds_completed=row.rounds_completed,
        max_rounds=row.max_rounds,
        tokens_used=row.tokens_used,
        max_tokens=row.max_tokens,
        spent_usd=round(float(row.spent_usd), 6),
        budget_usd=round(float(row.budget_usd), 6),
        what_this_checks=list(row.what_this_checks_json or []),
        what_it_cannot_see=list(row.what_it_cannot_see_json or []),
        rounds=[DeepHuntRoundRead.model_validate(r) for r in (row.rounds_json or [])],
        created_by=row.created_by,
        created_at_wib=format_wib(row.created_at),
    )


async def run_bounded_deep_hunt(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: DeepHuntCreate,
    actor: str,
    bifrost: BifrostClient | None = None,
) -> DeepHuntRead:
    model = (payload.model or select_model("hunt")).strip()
    client = bifrost or BifrostClient(
        base_url=os.getenv("BIFROST_URL", "http://127.0.0.1:7108"),
        default_model=model,
    )
    hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"

    what_this_checks = [
        "Normalized tenant findings (title, description, host, IP, MITRE techniques).",
        "Local IOC & CISA KEV watchlist overlaps.",
        "System of Learning historical verdict memory.",
    ]
    what_it_cannot_see = list(DEFAULT_BLIND_SPOTS)

    findings = (
        await session.execute(select(FindingModel).where(FindingModel.tenant_id == tenant_id))
    ).scalars().all()
    iocs = (
        await session.execute(select(IOCModel).where(IOCModel.tenant_id == tenant_id))
    ).scalars().all()

    tokens_used = 0
    spent_usd = 0.0
    rounds: list[dict[str, Any]] = []
    stop_reason = "max_rounds_reached"
    terms = [t.lower() for t in payload.hypothesis.split() if len(t) >= 3][:8]

    for rnd in range(1, payload.max_rounds + 1):
        # Enforce hard caps BEFORE issuing any LLM call.
        if tokens_used >= payload.max_tokens:
            stop_reason = "token_cap_reached"
            break
        if payload.budget_usd <= 0.0 and not is_zero_cost_model(model) and not payload.mock_mode:
            stop_reason = "budget_cap_reached"
            break
        if spent_usd >= payload.budget_usd and not is_zero_cost_model(model):
            stop_reason = "budget_cap_reached"
            break

        query_term = terms[(rnd - 1) % len(terms)] if terms else payload.hypothesis.lower()
        matched_findings = [
            f
            for f in findings
            if query_term in f"{f.title} {f.description} {f.entity_host} {f.entity_ip} {' '.join(f.mitre_techniques_json or [])}".lower()
        ]
        matched_iocs = [
            i for i in iocs if query_term in f"{i.value} {i.description} {i.cve_id or ''}".lower()
        ]
        recalled = await recall_verdicts(session, tenant_id=tenant_id, query=f"{payload.hypothesis} {query_term}", top_k=3)

        remaining_tokens = max(1, payload.max_tokens - tokens_used)
        if payload.mock_mode:
            mode = "mock"
            synthesis = (
                f"Mock round {rnd} on '{query_term}': {len(matched_findings)} finding(s), "
                f"{len(matched_iocs)} IOC(s), {len(recalled)} historical verdict(s) checked."
            )
            p_tok = min(remaining_tokens, max(32, len(payload.hypothesis) // 4 + 24))
            c_tok = min(max(1, remaining_tokens - p_tok), max(24, len(synthesis) // 4))
            call_usd = 0.0
        else:
            llm_resp = await client.chat_completion(
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a Bounded Deep Hunt SOC analyst. Cite only provided counts. "
                            "Never fabricate missing logs; report 'Not recorded' when absent."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"Hypothesis: {payload.hypothesis}\nRound {rnd} focus: {query_term}\n"
                            f"Matches: findings={len(matched_findings)}, iocs={len(matched_iocs)}, "
                            f"recalled_verdicts={len(recalled)}. Summarize next check concisely."
                        ),
                    },
                ],
                model=model,
                max_tokens=min(remaining_tokens, 512),
            )
            mode = str(llm_resp.get("mode", "bifrost"))
            synthesis = str(llm_resp["content"])
            usage = llm_resp["usage"]
            p_tok = int(usage["prompt_tokens"])
            c_tok = int(usage["completion_tokens"])
            call_usd = float(usage["estimated_usd"])

        total_tok = p_tok + c_tok
        tokens_used += total_tok
        spent_usd = round(spent_usd + call_usd, 6)

        session.add(
            LLMUsageLedgerModel(
                id=f"llm-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant_id,
                hunt_id=hunt_id,
                model=model,
                mode=mode,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                total_tokens=total_tok,
                estimated_usd=call_usd,
                created_at=utc_now(),
            )
        )
        rounds.append(
            {
                "round": rnd,
                "query": query_term,
                "matched_findings": len(matched_findings),
                "matched_iocs": len(matched_iocs),
                "recalled_verdicts": len(recalled),
                "tokens_used": total_tok,
                "estimated_usd": call_usd,
                "synthesis": synthesis,
            }
        )

        if tokens_used >= payload.max_tokens:
            stop_reason = "token_cap_reached"
            break
        if spent_usd >= payload.budget_usd and not is_zero_cost_model(model):
            stop_reason = "budget_cap_reached"
            break

    status = "stopped_budget" if stop_reason == "budget_cap_reached" else "completed"
    row = DeepHuntModel(
        id=hunt_id,
        tenant_id=tenant_id,
        case_id=payload.case_id,
        hypothesis=payload.hypothesis,
        model=model,
        status=status,
        stop_reason=stop_reason,
        rounds_completed=len(rounds),
        max_rounds=payload.max_rounds,
        tokens_used=tokens_used,
        max_tokens=payload.max_tokens,
        spent_usd=spent_usd,
        budget_usd=payload.budget_usd,
        what_this_checks_json=what_this_checks,
        what_it_cannot_see_json=what_it_cannot_see,
        rounds_json=rounds,
        created_by=actor,
        created_at=utc_now(),
    )
    session.add(row)

    # Propagate blind spots honestly onto the attached case's Epistemic Brief.
    if payload.case_id:
        case = await session.get(CaseModel, payload.case_id)
        if case and case.tenant_id == tenant_id:
            brief = EpistemicBrief.model_validate(case.epistemic_brief_json or {})
            merged = list(dict.fromkeys([*brief.what_it_cannot_see, *what_it_cannot_see]))
            brief.what_it_cannot_see = merged
            case.epistemic_brief_json = brief.model_dump()
            case.updated_at = utc_now()

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="hunt.deep_completed",
        actor=actor,
        case_id=payload.case_id,
        payload={
            "hunt_id": hunt_id,
            "model": model,
            "rounds_completed": len(rounds),
            "tokens_used": tokens_used,
            "spent_usd": spent_usd,
            "stop_reason": stop_reason,
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_hunt_read(row)


async def list_deep_hunts(session: AsyncSession, *, tenant_id: str, limit: int = 50) -> list[DeepHuntRead]:
    stmt = (
        select(DeepHuntModel)
        .where(DeepHuntModel.tenant_id == tenant_id)
        .order_by(DeepHuntModel.created_at.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).scalars().all()
    return [_to_hunt_read(r) for r in rows]


async def get_deep_hunt(session: AsyncSession, *, hunt_id: str, tenant_id: str) -> DeepHuntRead | None:
    row = await session.get(DeepHuntModel, hunt_id)
    if row is None or row.tenant_id != tenant_id:
        return None
    return _to_hunt_read(row)


async def get_finops_summary(session: AsyncSession, *, tenant_id: str) -> FinOpsSummaryRead:
    rows = (
        await session.execute(select(LLMUsageLedgerModel).where(LLMUsageLedgerModel.tenant_id == tenant_id))
    ).scalars().all()
    if not rows:
        return FinOpsSummaryRead(
            total_calls=0,
            total_tokens=0,
            total_spent_usd=NOT_RECORDED,
            by_model={},
            zero_cost_share_pct=NOT_RECORDED,
        )
    by_model: dict[str, dict[str, Any]] = {}
    zero_calls = 0
    total_tokens = 0
    total_usd = 0.0
    for r in rows:
        entry = by_model.setdefault(r.model, {"calls": 0, "tokens": 0, "spent_usd": 0.0})
        entry["calls"] += 1
        entry["tokens"] += int(r.total_tokens)
        entry["spent_usd"] = round(entry["spent_usd"] + float(r.estimated_usd), 6)
        total_tokens += int(r.total_tokens)
        total_usd += float(r.estimated_usd)
        if float(r.estimated_usd) == 0.0:
            zero_calls += 1
    return FinOpsSummaryRead(
        total_calls=len(rows),
        total_tokens=total_tokens,
        total_spent_usd=round(total_usd, 6),
        by_model=by_model,
        zero_cost_share_pct=round((zero_calls / len(rows)) * 100, 1),
    )
