"""Bounded Deep Hunt engine with FinOps tenant budget policy & Ollama auto-fallback."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.llm_gateway import (
    BifrostClient,
    is_zero_cost_model,
)
from packages.shared.schemas import (
    DeepHuntCreate,
    DeepHuntRead,
    DeepHuntRoundRead,
    EpistemicBrief,
    FinOpsPolicyRead,
    FinOpsPolicyUpdate,
    FinOpsSummaryRead,
    FinOpsUsageStatusRead,
)
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.llm_runtime import _LOCAL_OLLAMA_SEMAPHORE, resolve_tier_model
from services.api.core.memory import recall_verdicts
from services.api.db.models import (
    CaseModel,
    DeepHuntModel,
    FindingModel,
    FinOpsPolicyModel,
    IOCModel,
    LLMUsageLedgerModel,
)

DEFAULT_BLIND_SPOTS = [
    "Uncollected kernel/memory forensic dumps from endpoints.",
    "Decrypted TLS application payload bodies beyond metadata/flow.",
    "Unmanaged, offline, or un-onboarded devices outside connected sources.",
    "External SaaS/cloud audit logs not wired into Federation sources.",
]


class FinOpsBudgetExceededError(RuntimeError):
    """Raised when a tenant hits 100% FinOps cap and Ollama fallback is disabled or unavailable."""


def _to_policy_read(row: FinOpsPolicyModel | None, tenant_id: str) -> FinOpsPolicyRead:
    if row is None:
        return FinOpsPolicyRead(
            tenant_id=tenant_id,
            daily_budget_usd=5.0,
            monthly_budget_usd=100.0,
            daily_token_limit=200000,
            warn_pct=70,
            critical_pct=90,
            ollama_fallback_enabled=True,
            ollama_fallback_model="ollama/llama3.1:8b",
            updated_by="default",
            updated_at_wib=NOT_RECORDED,
        )
    return FinOpsPolicyRead(
        tenant_id=row.tenant_id,
        daily_budget_usd=float(row.daily_budget_usd),
        monthly_budget_usd=float(row.monthly_budget_usd),
        daily_token_limit=int(row.daily_token_limit),
        warn_pct=int(row.warn_pct),
        critical_pct=int(row.critical_pct),
        ollama_fallback_enabled=bool(row.ollama_fallback_enabled),
        ollama_fallback_model=row.ollama_fallback_model,
        updated_by=row.updated_by,
        updated_at_wib=format_wib(row.updated_at),
    )


async def get_finops_policy(session: AsyncSession, *, tenant_id: str) -> FinOpsPolicyRead:
    row = await session.get(FinOpsPolicyModel, tenant_id)
    return _to_policy_read(row, tenant_id)


async def upsert_finops_policy(
    session: AsyncSession,
    *,
    tenant_id: str,
    payload: FinOpsPolicyUpdate,
    actor: str,
) -> FinOpsPolicyRead:
    if payload.warn_pct >= payload.critical_pct:
        raise ValueError("warn_pct must be strictly lower than critical_pct.")
    row = await session.get(FinOpsPolicyModel, tenant_id)
    if row is None:
        row = FinOpsPolicyModel(tenant_id=tenant_id)
        session.add(row)
    row.daily_budget_usd = float(payload.daily_budget_usd)
    row.monthly_budget_usd = float(payload.monthly_budget_usd)
    row.daily_token_limit = int(payload.daily_token_limit)
    row.warn_pct = int(payload.warn_pct)
    row.critical_pct = int(payload.critical_pct)
    row.ollama_fallback_enabled = bool(payload.ollama_fallback_enabled)
    row.ollama_fallback_model = payload.ollama_fallback_model.strip()
    row.updated_by = actor
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="finops.policy_updated",
        actor=actor,
        payload={
            "daily_budget_usd": row.daily_budget_usd,
            "monthly_budget_usd": row.monthly_budget_usd,
            "daily_token_limit": row.daily_token_limit,
            "warn_pct": row.warn_pct,
            "critical_pct": row.critical_pct,
            "ollama_fallback_enabled": row.ollama_fallback_enabled,
            "ollama_fallback_model": row.ollama_fallback_model,
        },
    )
    await session.commit()
    await session.refresh(row)
    return _to_policy_read(row, tenant_id)


async def evaluate_finops_budget(session: AsyncSession, *, tenant_id: str) -> FinOpsUsageStatusRead:
    policy = await get_finops_policy(session, tenant_id=tenant_id)
    now = utc_now()
    day_start = datetime(now.year, now.month, now.day, tzinfo=UTC)
    month_start = datetime(now.year, now.month, 1, tzinfo=UTC)

    rows = (
        await session.execute(select(LLMUsageLedgerModel).where(LLMUsageLedgerModel.tenant_id == tenant_id))
    ).scalars().all()

    daily_usd = 0.0
    monthly_usd = 0.0
    daily_tokens = 0
    for r in rows:
        created = r.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        if created >= month_start:
            monthly_usd += float(r.estimated_usd)
        if created >= day_start:
            daily_usd += float(r.estimated_usd)
            daily_tokens += int(r.total_tokens)

    daily_usd = round(daily_usd, 6)
    monthly_usd = round(monthly_usd, 6)
    daily_pct = round((daily_usd / policy.daily_budget_usd) * 100.0, 1) if policy.daily_budget_usd > 0 else 100.0
    monthly_pct = round((monthly_usd / policy.monthly_budget_usd) * 100.0, 1) if policy.monthly_budget_usd > 0 else 100.0
    token_pct = round((daily_tokens / policy.daily_token_limit) * 100.0, 1) if policy.daily_token_limit > 0 else 100.0
    max_pct = max(daily_pct, monthly_pct, token_pct)

    if (
        daily_usd >= policy.daily_budget_usd
        or monthly_usd >= policy.monthly_budget_usd
        or daily_tokens >= policy.daily_token_limit
    ):
        budget_status = "exceeded"
    elif max_pct >= policy.critical_pct:
        budget_status = "critical"
    elif max_pct >= policy.warn_pct:
        budget_status = "warning"
    else:
        budget_status = "ok"

    return FinOpsUsageStatusRead(
        policy=policy,
        daily_spent_usd=daily_usd,
        monthly_spent_usd=monthly_usd,
        daily_tokens_used=daily_tokens,
        daily_pct=daily_pct,
        monthly_pct=monthly_pct,
        token_pct=token_pct,
        max_pct=max_pct,
        status=budget_status,
    )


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
        routing_note=row.routing_note or "",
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
    if payload.model and payload.model.strip():
        model, _ = await resolve_tier_model(
            session, tenant_id=tenant_id, tier="hunt", explicit_model=payload.model
        )
    else:
        model, _ = await resolve_tier_model(session, tenant_id=tenant_id, tier="hunt")
    client = bifrost or BifrostClient(
        base_url=os.getenv("BIFROST_URL", "http://127.0.0.1:7108"),
        default_model=model,
        timeout_seconds=180.0,
    )
    hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"
    routing_note = ""
    fallback_active = False

    if not payload.mock_mode and not is_zero_cost_model(model):
        budget = await evaluate_finops_budget(session, tenant_id=tenant_id)
        if budget.status in {"warning", "critical"}:
            routing_note = f"budget_{budget.status}:{budget.max_pct}%"
            await append_ledger_entry(
                session,
                tenant_id=tenant_id,
                event_type="finops.budget_warning",
                actor=actor,
                case_id=payload.case_id,
                payload={"hunt_id": hunt_id, "status": budget.status, "max_pct": budget.max_pct},
            )
        elif budget.status == "exceeded":
            if budget.policy.ollama_fallback_enabled and budget.policy.ollama_fallback_model:
                original_model = model
                model = budget.policy.ollama_fallback_model
                fallback_active = True
                routing_note = f"budget_auto_fallback_ollama:{model}"
                await append_ledger_entry(
                    session,
                    tenant_id=tenant_id,
                    event_type="finops.ollama_fallback",
                    actor=actor,
                    case_id=payload.case_id,
                    payload={
                        "hunt_id": hunt_id,
                        "original_model": original_model,
                        "fallback_model": model,
                        "max_pct": budget.max_pct,
                    },
                )
            else:
                raise FinOpsBudgetExceededError(
                    "Tenant FinOps budget cap reached and Ollama auto-fallback is disabled."
                )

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
            hunt_messages = [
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
            ]
            try:
                if model.lower().startswith("ollama/"):
                    async with _LOCAL_OLLAMA_SEMAPHORE:
                        llm_resp = await client.chat_completion(
                            messages=hunt_messages,
                            model=model,
                            max_tokens=min(remaining_tokens, 512),
                        )
                else:
                    llm_resp = await client.chat_completion(
                        messages=hunt_messages,
                        model=model,
                        max_tokens=min(remaining_tokens, 512),
                    )
            except Exception as exc:
                if fallback_active:
                    raise FinOpsBudgetExceededError(
                        "Tenant FinOps budget cap reached and Ollama fallback is unavailable."
                    ) from exc
                raise
            mode = str(llm_resp.get("mode", "bifrost"))
            if fallback_active and mode in {"error", "unavailable", "offline"}:
                raise FinOpsBudgetExceededError(
                    "Tenant FinOps budget cap reached and Ollama fallback is unavailable."
                )
            synthesis = str(llm_resp["content"])
            usage = llm_resp["usage"]
            p_tok = int(usage["prompt_tokens"])
            c_tok = int(usage["completion_tokens"])
            call_usd = 0.0 if fallback_active or is_zero_cost_model(model) else float(usage["estimated_usd"])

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
        routing_note=routing_note,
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
            "routing_note": routing_note,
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
