"""Phase 2 Sprint 6 tests: Workflow Engine HITL resume, Attack Graph, /metrics auth, and encrypted backup/restore."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from services.api.core.auth import get_bootstrap_code
from services.api.main import create_app
from tools.backup_restore import create_backup, restore_backup, verify_backup


@pytest.mark.asyncio
async def test_workflow_hitl_pause_resume_attack_graph_and_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("METRICS_SCRAPE_TOKEN", "scrape-secret-123456")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Bootstrap admin + create analyst, approver2, readonly
            r_boot = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin1", "password": "StrongPassword!123"},
            )
            assert r_boot.status_code == 201
            h_admin = {"Authorization": f"Bearer {r_boot.json()['access_token']}"}

            for uname, role in [("ro1", "readonly"), ("apr1", "containment_approver"), ("apr2", "containment_approver")]:
                await client.post(
                    "/api/v1/auth/users",
                    json={"username": uname, "password": "StrongPassword!123", "role": role},
                    headers=h_admin,
                )

            async def hdr(uname: str) -> dict[str, str]:
                r = await client.post("/api/v1/auth/login", json={"username": uname, "password": "StrongPassword!123"})
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            h_ro = await hdr("ro1")
            h_apr1 = await hdr("apr1")
            h_apr2 = await hdr("apr2")

            # Seed source, 2 findings sharing host/ip, and 2 cases to test cross-case overlap in Attack Graph
            await client.post(
                "/api/v1/sources",
                json={"id": "src-g", "name": "Generic SIEM", "kind": "generic_siem"},
                headers=h_admin,
            )
            f1 = (
                await client.post(
                    "/api/v1/ingest/webhook/src-g",
                    json={
                        "title": "Encoded PowerShell",
                        "severity": "high",
                        "host": "win-lat-01",
                        "ip": "10.9.9.10",
                        "user": "alice",
                        "mitre_techniques": ["T1059.001"],
                        "iocs": ["evil.invalid"],
                    },
                    headers=h_admin,
                )
            ).json()["finding"]["id"]
            f2 = (
                await client.post(
                    "/api/v1/ingest/webhook/src-g",
                    json={
                        "title": "Lateral SMB Scan",
                        "severity": "medium",
                        "host": "win-lat-01",
                        "ip": "10.9.9.20",
                        "user": "alice",
                    },
                    headers=h_admin,
                )
            ).json()["finding"]["id"]

            case1 = (
                await client.post(
                    "/api/v1/cases",
                    json={"title": "Case Primary", "severity": "high", "finding_ids": [f1]},
                    headers=h_admin,
                )
            ).json()["id"]
            case2 = (
                await client.post(
                    "/api/v1/cases",
                    json={"title": "Case Overlap", "severity": "medium", "finding_ids": [f2]},
                    headers=h_admin,
                )
            ).json()["id"]

            # 1. Readonly blocked on workflow run & resume
            r_ro_run = await client.post(
                "/api/v1/workflows/incident-response/run",
                json={"target_type": "case", "target_id": case1},
                headers=h_ro,
            )
            assert r_ro_run.status_code == 403

            # 2. Launch incident-response -> runs investigate phase, auto-pauses awaiting_approval at contain
            r_run = await client.post(
                "/api/v1/workflows/incident-response/run",
                json={"target_type": "case", "target_id": case1, "execute_inline": True},
                headers=h_admin,
            )
            assert r_run.status_code == 202
            run_body = r_run.json()
            run_id = run_body["id"]
            assert run_body["status"] == "awaiting_approval"
            approval_id = run_body["pending_approval_id"]
            assert approval_id
            assert run_body["phases"][0]["status"] == "completed"
            assert run_body["phases"][1]["status"] == "awaiting_approval"

            # 3. Resume before 4-Eyes quorum -> 409 Conflict
            assert (await client.post(f"/api/v1/runs/{run_id}/resume", headers=h_ro)).status_code == 403
            r_early = await client.post(f"/api/v1/runs/{run_id}/resume", headers=h_admin)
            assert r_early.status_code == 409

            # 4. Two distinct approvers satisfy 4-Eyes quorum -> resume completes workflow
            assert (
                await client.post(f"/api/v1/approvals/{approval_id}/decide", json={"decision": "approve"}, headers=h_apr1)
            ).status_code == 200
            assert (
                await client.post(f"/api/v1/approvals/{approval_id}/decide", json={"decision": "approve"}, headers=h_apr2)
            ).status_code == 200

            r_resumed = await client.post(f"/api/v1/runs/{run_id}/resume", headers=h_admin)
            assert r_resumed.status_code == 200
            assert r_resumed.json()["status"] == "completed"
            assert all(p["status"] == "completed" for p in r_resumed.json()["phases"])

            # Decision ledger integrity intact
            r_led = await client.get("/api/v1/ledger/verify", headers=h_admin)
            assert r_led.status_code == 200 and r_led.json()["valid"] is True

            # 5. Attack Graph (readonly allowed, blast radius + cross-case overlap + shortest path)
            r_graph = await client.get(
                f"/api/v1/cases/{case1}/graph",
                params={"from_node": f"case:{case1}", "to_node": "ioc:evil.invalid"},
                headers=h_ro,
            )
            assert r_graph.status_code == 200
            g = r_graph.json()
            assert g["blast_radius"]["findings"] == 1
            assert g["blast_radius"]["hosts"] == 1
            assert g["blast_radius"]["related_cases"] == 1
            assert any(n["id"] == f"related_case:{case2}" for n in g["nodes"])
            assert g["shortest_path"] == [f"case:{case1}", f"finding:{f1}", "ioc:evil.invalid"]

            # 6. Authenticated Prometheus /metrics
            assert (await client.get("/metrics")).status_code == 401
            assert (await client.get("/metrics", headers={"X-Metrics-Token": "wrong"})).status_code == 401
            r_m_tok = await client.get("/metrics", headers={"X-Metrics-Token": "scrape-secret-123456"})
            assert r_m_tok.status_code == 200
            assert "agentic_soc_http_requests_total" in r_m_tok.text
            assert "agentic_soc_pqc_enabled" in r_m_tok.text
            r_m_jwt = await client.get("/metrics", headers=h_ro)
            assert r_m_jwt.status_code == 200
            assert "agentic_soc_findings_total 2" in r_m_jwt.text


def test_encrypted_backup_verify_tamper_and_restore(tmp_path: Path) -> None:
    pqc_src = tmp_path / "pqc-src"
    pqc_src.mkdir()
    (pqc_src / "ml-dsa-65.key").write_bytes(b"FAKE-PRIVATE-KEY-MATERIAL")
    (pqc_src / "ml-dsa-65.pub").write_bytes(b"FAKE-PUBLIC-KEY-MATERIAL")

    archive = tmp_path / "test.asocbak"
    sql_data = b"CREATE TABLE test_t (id INT);\nINSERT INTO test_t VALUES (42);\n"
    pw = "SuperStrongBackupPass!2026"

    manifest = create_backup(output_path=archive, passphrase=pw, sql_bytes=sql_data, pqc_dir=pqc_src)
    assert "database.sql" in manifest["sha256"]
    assert "pqc-keys/ml-dsa-65.key" in manifest["sha256"]

    # Verify succeeds
    verified = verify_backup(input_path=archive, passphrase=pw)
    assert verified["sha256"] == manifest["sha256"]

    # Wrong passphrase fails
    with pytest.raises(ValueError, match="wrong passphrase"):
        verify_backup(input_path=archive, passphrase="wrong-password")

    # 1-byte tamper detected
    tampered = tmp_path / "tampered.asocbak"
    raw = bytearray(archive.read_bytes())
    raw[-5] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    with pytest.raises(ValueError, match="tampered"):
        verify_backup(input_path=tampered, passphrase=pw)

    # Dry-run does not write files
    pqc_dest = tmp_path / "pqc-restored"
    sql_dest = tmp_path / "restored.sql"
    dry = restore_backup(input_path=archive, passphrase=pw, pqc_dir=pqc_dest, sql_out=sql_dest, confirm=False)
    assert dry["mode"] == "dry_run"
    assert not pqc_dest.exists() and not sql_dest.exists()

    # Confirmed restore writes files with strict 0600 permissions
    conf = restore_backup(input_path=archive, passphrase=pw, pqc_dir=pqc_dest, sql_out=sql_dest, confirm=True)
    assert conf["mode"] == "confirmed"
    assert sql_dest.read_bytes() == sql_data
    assert (pqc_dest / "ml-dsa-65.key").read_bytes() == b"FAKE-PRIVATE-KEY-MATERIAL"
    assert (os.stat(pqc_dest / "ml-dsa-65.key").st_mode & 0o777) == 0o600
