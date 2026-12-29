"""Sprint 10 real-data integration tests against LIVE Bifrost + Ollama + PostgreSQL (zero mocks)."""

from __future__ import annotations

import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from services.api.core.auth import create_access_token
from services.api.main import create_app


@pytest.mark.asyncio
async def test_live_bifrost_sync_copilot_hunt_swarm_and_workflow() -> None:
    if os.getenv("RUN_LIVE_INTEGRATION") != "1":
        pytest.skip("Set RUN_LIVE_INTEGRATION=1 to run real Bifrost + Ollama + Postgres integration tests.")

    db_url = os.getenv("DATABASE_URL")
    app = create_app(database_url=db_url, nats_url=os.getenv("NATS_URL"))
    tenant_id = os.getenv("DEFAULT_TENANT_ID", "default-soc")
    token = create_access_token(
        user_id=f"test-s10-{uuid.uuid4().hex[:6]}",
        username="sprint10-tester",
        role="admin",
        tenant_id=tenant_id,
    )
    headers = {"Authorization": f"Bearer {token}"}

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=200.0) as client:
            # 1. Real Bifrost models endpoint + dynamic sync
            sync = await client.post("/api/v1/ai/providers/sync-bifrost", headers=headers)
            assert sync.status_code == 200, sync.text
            sync_body = sync.json()
            assert sync_body["synced"] is True, sync_body
            assert "ollama" in sync_body["providers_synced"]

            models_resp = await client.get("/api/v1/ai/bifrost/models", headers=headers)
            assert models_resp.status_code == 200
            models_body = models_resp.json()
            assert models_body["reachable"] is True
            assert any("foundation-sec-8b-reasoning" in m for m in models_body["models"]), models_body

            # 2. Real Copilot chat hitting Bifrost -> Ollama foundation-sec-8b-reasoning
            chat = await client.post(
                "/api/v1/copilot/chat",
                headers=headers,
                json={
                    "messages": [
                        {"role": "user", "content": "Briefly list how many open cases and CISA KEV items you see in live context."}
                    ],
                    "model": "ollama/foundation-sec-8b-reasoning",
                    "max_tokens": 96,
                },
            )
            assert chat.status_code == 200, chat.text
            chat_body = chat.json()
            assert chat_body["mode"] == "bifrost"
            assert len(chat_body["reply"].strip()) > 10
            assert chat_body["usage"]["total_tokens"] > 0
            assert chat_body["latency_ms"] > 0

            # 3. Real Bounded Deep Hunt (mock_mode=False) hitting Bifrost -> Ollama
            hunt = await client.post(
                "/api/v1/hunts/deep",
                headers=headers,
                json={
                    "hypothesis": "Check CVE-2026 indicators in watchlist",
                    "max_rounds": 1,
                    "max_tokens": 256,
                    "budget_usd": 0.5,
                    "model": "ollama/foundation-sec-8b-reasoning",
                    "mock_mode": False,
                },
            )
            assert hunt.status_code == 201, hunt.text
            hunt_body = hunt.json()
            assert hunt_body["rounds_completed"] == 1
            assert hunt_body["tokens_used"] > 0
            assert len(hunt_body["rounds"][0]["synthesis"].strip()) > 10

            # 4. Real Agent Swarm run (1 member + 1 coordinator) via Bifrost -> Ollama
            agents = (await client.get("/api/v1/agents/custom", headers=headers)).json()
            assert len(agents) >= 2
            a1 = agents[0]["id"]
            a2 = agents[1]["id"]
            swarm = await client.post(
                "/api/v1/swarms",
                headers=headers,
                json={
                    "name": f"LiveTestSwarm-{uuid.uuid4().hex[:6]}",
                    "description": "Verify real Bifrost LLM swarm execution",
                    "coordinator_agent_id": a1,
                    "member_agent_ids": [a2],
                    "max_rounds": 1,
                    "budget_usd": 0.5,
                },
            )
            assert swarm.status_code in (200, 201), swarm.text
            swarm_id = swarm.json()["id"]
            try:
                srun = await client.post(
                    f"/api/v1/swarms/{swarm_id}/run",
                    headers=headers,
                    json={"target_type": "case", "target_id": "case-live-check", "objective": "Brief triage summary"},
                )
                assert srun.status_code == 201, srun.text
                sbody = srun.json()
                assert sbody["status"] == "completed"
                assert "foundation-sec-8b-reasoning" in str(sbody["member_outputs"][0].get("model", ""))
                assert len(sbody["synthesis"].strip()) > 10
            finally:
                await client.delete(f"/api/v1/swarms/{swarm_id}", headers=headers)
