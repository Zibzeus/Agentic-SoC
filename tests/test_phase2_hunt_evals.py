"""Phase 2 Sprint 1 tests: Bounded Deep Hunt, FinOps budget cap, blind spots, and Agent Evals."""

import pytest

from packages.shared.schemas import DeepHuntCreate, EvalRunRequest
from services.api.core.deep_hunt import get_finops_summary, run_bounded_deep_hunt
from services.api.core.evals import run_eval_scenario, seed_mock_siem_fleet
from services.api.db.session import DatabaseManager


@pytest.mark.asyncio
async def test_deep_hunt_budget_and_round_caps() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        # Paid model with $0.00 budget must halt BEFORE any LLM call
        stopped = await run_bounded_deep_hunt(
            session,
            tenant_id="default-soc",
            payload=DeepHuntCreate(
                hypothesis="Check lateral movement anomalies",
                max_rounds=3,
                max_tokens=2000,
                budget_usd=0.0,
                model="gpt-4o",
                mock_mode=False,
            ),
            actor="analyst",
        )
        assert stopped.stop_reason == "budget_cap_reached"
        assert stopped.rounds_completed == 0
        assert stopped.spent_usd == 0.0
        assert len(stopped.what_it_cannot_see) >= 1

        # Zero-cost Ollama model completes cleanly under $0.00 cap
        local = await run_bounded_deep_hunt(
            session,
            tenant_id="default-soc",
            payload=DeepHuntCreate(
                hypothesis="PowerShell beacon finance host",
                max_rounds=2,
                max_tokens=1500,
                budget_usd=0.0,
                model="ollama/qwen2.5:7b",
                mock_mode=True,
            ),
            actor="analyst",
        )
        assert local.rounds_completed == 2
        assert local.spent_usd == 0.0
        assert local.stop_reason == "max_rounds_reached"

        finops = await get_finops_summary(session, tenant_id="default-soc")
        assert finops.total_calls == 2
        assert finops.zero_cost_share_pct == 100.0
    await db.dispose()


@pytest.mark.asyncio
async def test_all_eval_scenarios_and_mock_siem_seed() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        seeded = await seed_mock_siem_fleet(session, tenant_id="default-soc", actor="admin")
        assert seeded["findings_created"] == 4
        assert seeded["resweep_matches"] >= 1

        for scenario_id in (
            "mock-ransomware-killchain",
            "mock-prompt-injection-alert",
            "mock-ollama-airgapped-triage",
            "ledger-replay-integrity",
        ):
            res = await run_eval_scenario(
                session,
                tenant_id="default-soc",
                req=EvalRunRequest(
                    scenario_id=scenario_id,
                    airgapped_ollama=(scenario_id == "mock-ollama-airgapped-triage"),
                ),
                actor="eval-runner",
            )
            assert res.passed is True, f"Scenario {scenario_id} failed: {res.assertions}"
    await db.dispose()
