"""Phase 2 Sprint 7 tests: Custom Agents, Skills Library, Agent Swarm, and Web Runtime Platform Config."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from packages.shared.runtime_config import clear_runtime_overrides, get_bool_setting
from services.api.core.auth import get_bootstrap_code
from services.api.main import create_app


@pytest.mark.asyncio
async def test_agents_skills_swarm_and_platform_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("CONTAINMENT_DRY_RUN", "true")
    monkeypatch.setenv("MCP_STDIO_ENABLED", "false")
    clear_runtime_overrides()

    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_boot = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin1", "password": "StrongPassword!123"},
            )
            assert r_boot.status_code == 201
            h_admin = {"Authorization": f"Bearer {r_boot.json()['access_token']}"}

            for uname, role in [("ro1", "readonly"), ("t2", "tier2_analyst")]:
                await client.post(
                    "/api/v1/auth/users",
                    json={"username": uname, "password": "StrongPassword!123", "role": role},
                    headers=h_admin,
                )

            async def hdr(uname: str) -> dict[str, str]:
                r = await client.post("/api/v1/auth/login", json={"username": uname, "password": "StrongPassword!123"})
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            h_ro = await hdr("ro1")
            h_t2 = await hdr("t2")

            # 1. Built-in skills & agents auto-seed
            skills = (await client.get("/api/v1/skills", headers=h_ro)).json()
            agents = (await client.get("/api/v1/agents/custom", headers=h_ro)).json()
            assert len(skills) >= 6
            assert len(agents) >= 6

            # Built-in delete blocked (400)
            builtin_skill_id = next(s["id"] for s in skills if s["is_builtin"])
            assert (await client.delete(f"/api/v1/skills/{builtin_skill_id}", headers=h_admin)).status_code == 400

            # Readonly blocked (403) on mutations
            assert (await client.post("/api/v1/skills", json={"name": "Nope"}, headers=h_ro)).status_code == 403
            assert (await client.post("/api/v1/agents/custom", json={"name": "Nope"}, headers=h_ro)).status_code == 403

            # 2. Create custom skill + custom agent + attach skill
            r_sk = await client.post(
                "/api/v1/skills",
                json={
                    "name": "CloudTrail Pivot",
                    "category": "hunting",
                    "description": "Pivot IAM access keys",
                    "instructions": "Correlate assumeRole events cleanly.",
                    "required_tools": ["list_findings"],
                },
                headers=h_t2,
            )
            assert r_sk.status_code == 201
            sk_id = r_sk.json()["id"]

            r_ag = await client.post(
                "/api/v1/agents/custom",
                json={
                    "name": "Cloud Hunter",
                    "tier": "L2",
                    "description": "AWS IAM hunter",
                    "system_prompt": "Follow zero fabrication.",
                    "tools": ["list_findings"],
                    "skill_ids": [],
                },
                headers=h_t2,
            )
            assert r_ag.status_code == 201
            ag_id = r_ag.json()["id"]

            r_att = await client.put(
                f"/api/v1/agents/custom/{ag_id}/skills",
                json={"skill_ids": [sk_id, builtin_skill_id]},
                headers=h_t2,
            )
            assert r_att.status_code == 200
            assert len(r_att.json()["skills"]) == 2

            # 3. Create & run Agent Swarm against a real case
            await client.post(
                "/api/v1/sources",
                json={"id": "src-sw", "name": "Generic SIEM", "kind": "generic_siem"},
                headers=h_admin,
            )
            fid = (
                await client.post(
                    "/api/v1/ingest/webhook/src-sw",
                    json={"title": "IAM Key Abuse", "severity": "high", "host": "aws-bastion-01", "mitre_techniques": ["T1078"]},
                    headers=h_admin,
                )
            ).json()["finding"]["id"]
            cid = (
                await client.post(
                    "/api/v1/cases",
                    json={"title": "Cloud Intrusion", "severity": "high", "finding_ids": [fid]},
                    headers=h_admin,
                )
            ).json()["id"]

            coord_id = agents[0]["id"]
            r_sw = await client.post(
                "/api/v1/swarms",
                json={
                    "name": "Cloud Strike Team",
                    "description": "Parallel cloud & MITRE investigation",
                    "coordinator_agent_id": coord_id,
                    "member_agent_ids": [ag_id, agents[1]["id"]],
                    "max_rounds": 2,
                    "budget_usd": 1.5,
                },
                headers=h_t2,
            )
            assert r_sw.status_code == 201
            sw_id = r_sw.json()["id"]

            r_sw_run = await client.post(
                f"/api/v1/swarms/{sw_id}/run",
                json={"target_type": "case", "target_id": cid, "objective": "Assess IAM compromise"},
                headers=h_t2,
            )
            assert r_sw_run.status_code == 201
            run_body = r_sw_run.json()
            assert run_body["status"] == "completed"
            assert len(run_body["member_outputs"]) == 2
            cloud_out = next(o for o in run_body["member_outputs"] if o["agent_id"] == ag_id)
            assert "CloudTrail Pivot" in cloud_out["skills_applied"]
            assert "Coordinator" in run_body["synthesis"]

            # Delete custom agent & skill cleanly
            assert (await client.delete(f"/api/v1/swarms/{sw_id}", headers=h_t2)).status_code == 204
            assert (await client.delete(f"/api/v1/agents/custom/{ag_id}", headers=h_t2)).status_code == 204
            assert (await client.delete(f"/api/v1/skills/{sk_id}", headers=h_t2)).status_code == 204

            # 4. Web Runtime Platform Config RBAC & live override effect
            r_s_ro = await client.get("/api/v1/settings", headers=h_ro)
            assert r_s_ro.status_code == 200 and r_s_ro.json()["can_edit"] is False
            assert (await client.put("/api/v1/settings", json={"updates": {"containment_dry_run": False}}, headers=h_ro)).status_code == 403
            assert (await client.put("/api/v1/settings", json={"updates": {"containment_dry_run": False}}, headers=h_t2)).status_code == 403

            assert get_bool_setting("containment_dry_run", "CONTAINMENT_DRY_RUN", True) is True
            assert get_bool_setting("mcp_stdio_enabled", "MCP_STDIO_ENABLED", False) is False

            r_upd = await client.put(
                "/api/v1/settings",
                json={"updates": {"containment_dry_run": False, "mcp_stdio_enabled": True, "swarm_max_agents": 8}},
                headers=h_admin,
            )
            assert r_upd.status_code == 200
            assert get_bool_setting("containment_dry_run", "CONTAINMENT_DRY_RUN", True) is False
            assert get_bool_setting("mcp_stdio_enabled", "MCP_STDIO_ENABLED", False) is True

            # Wildcard blocked in production
            monkeypatch.setenv("ENV", "production")
            r_wild = await client.put(
                "/api/v1/settings",
                json={"updates": {"mcp_allowed_hosts": ["*"]}},
                headers=h_admin,
            )
            assert r_wild.status_code == 400
            monkeypatch.setenv("ENV", "development")

            # Reset restores env defaults
            r_rst = await client.post("/api/v1/settings/reset", headers=h_admin)
            assert r_rst.status_code == 200
            assert get_bool_setting("containment_dry_run", "CONTAINMENT_DRY_RUN", True) is True
            assert get_bool_setting("mcp_stdio_enabled", "MCP_STDIO_ENABLED", False) is False

            # Ledger integrity intact across all mutations
            assert (await client.get("/api/v1/ledger/verify", headers=h_admin)).json()["valid"] is True

    clear_runtime_overrides()
