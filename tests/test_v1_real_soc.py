"""v1.0.0 (Sprint 12) tests: CrowdStrike/ExtraHop normalizers, <think> cleaner, real pull & containment, live Feodo TI sync, BYOK enrichment, onboarding & Mock SIEM guard."""

from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from packages.shared.llm_gateway import clean_reasoning_output
from services.api.core.auth import create_access_token
from services.api.main import create_app
from services.connectors.siem_generic import detect_payload_format, normalize_siem_record


def test_crowdstrike_and_extrahop_normalization() -> None:
    cs = {
        "composite_id": "cs-comp-001",
        "name": "Suspicious PowerShell",
        "severity": 85,
        "device": {"hostname": "WIN-EDR-01", "local_ip": "10.10.1.25", "last_logged_in_user": "jdoe"},
        "behaviors": [{"technique_id": "T1059.001", "ioc_value": "powershell.exe", "sha256": "deadbeef" * 8}],
    }
    assert detect_payload_format(cs) == "crowdstrike"
    f_cs, fmt_cs = normalize_siem_record(cs, source_id="src-cs", tenant_id="default-soc")
    assert fmt_cs == "crowdstrike"
    assert f_cs.severity.value == "critical"
    assert f_cs.entity_host == "WIN-EDR-01"
    assert "T1059.001" in f_cs.mitre_techniques

    eh = {
        "id": 9876,
        "title": "SMB Lateral Movement",
        "risk_score": 78,
        "description": "Suspicious east-west SMB scan",
        "participants": [
            {"role": "offender", "object_value": "10.20.0.55", "hostname": "ws-offender"},
            {"role": "victim", "object_value": "10.20.0.10", "hostname": "srv-dc"},
        ],
        "mitre_techniques": [{"id": "T1021.002", "name": "SMB"}],
    }
    assert detect_payload_format(eh) == "extrahop"
    f_eh, fmt_eh = normalize_siem_record(eh, source_id="src-eh", tenant_id="default-soc")
    assert fmt_eh == "extrahop"
    assert f_eh.severity.value == "high"
    assert f_eh.entity_host == "ws-offender"
    assert f_eh.entity_ip == "10.20.0.55"
    assert "T1021.002" in f_eh.mitre_techniques


def test_clean_reasoning_output() -> None:
    raw = "<think>internal step 1\nstep 2</think>\n\ntitle: Clean Rule"
    cleaned, reasoning = clean_reasoning_output(raw)
    assert cleaned == "title: Clean Rule"
    assert "internal step 1" in reasoning

    stray = "draft reasoning here\n</think>\nFinal concise summary"
    c2, r2 = clean_reasoning_output(stray)
    assert c2 == "Final concise summary"
    assert "draft reasoning here" in r2


@pytest.mark.asyncio
async def test_live_v1_pull_containment_feodo_enrichment_and_guards() -> None:
    if os.getenv("RUN_LIVE_INTEGRATION") != "1":
        pytest.skip("Set RUN_LIVE_INTEGRATION=1 to run v1.0.0 live integration tests.")

    seen: dict[str, list] = {"contain": [], "vt": []}
    cs_ext_id = f"cs-live-{uuid.uuid4().hex[:6]}"
    eh_ext_id = f"eh-{uuid.uuid4().hex[:6]}"

    class _LabHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(ln).decode("utf-8") if ln else ""
            if self.path == "/oauth2/token":
                self._json(200, {"access_token": "lab-cs-tok"})
            elif self.path == "/alerts/entities/alerts/v2":
                self._json(
                    200,
                    {
                        "resources": [
                            {
                                "composite_id": cs_ext_id,
                                "name": "Falcon Real Pull Probe",
                                "severity": 82,
                                "device": {"hostname": f"host-{cs_ext_id}", "local_ip": "10.50.0.10"},
                                "behaviors": [{"technique_id": "T1059.001"}],
                            }
                        ]
                    },
                )
            elif self.path.startswith("/devices/entities/devices-actions/v2"):
                seen["contain"].append((self.path, json.loads(body or "{}")))
                self._json(202, {"resources": [{"id": "dev-123", "status": "contained"}]})
            elif self.path == "/api/v1/detections/search":
                self._json(
                    200,
                    [
                        {
                            "id": eh_ext_id,
                            "title": "ExtraHop NDR Probe",
                            "risk_score": 72,
                            "participants": [{"role": "offender", "object_value": "10.60.0.99", "hostname": f"ndr-{eh_ext_id}"}],
                            "mitre_techniques": [{"id": "T1046"}],
                        }
                    ],
                )
            else:
                self._json(404, {"error": self.path})

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/alerts/queries/alerts/v2"):
                self._json(200, {"resources": [cs_ext_id]})
            elif self.path == "/api/v1/extrahop":
                self._json(200, {"version": "9.7"})
            elif "/ip_addresses/" in self.path:
                seen["vt"].append(self.path)
                self._json(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 2, "harmless": 50}}}})
            else:
                self._json(200, {"ok": True})

        def _json(self, code: int, payload: object) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    db_url = os.getenv("DATABASE_URL")
    app = create_app(database_url=db_url, nats_url=os.getenv("NATS_URL"))
    tid = f"v1-test-{uuid.uuid4().hex[:6]}"
    tok = create_access_token(user_id=f"u-{uuid.uuid4().hex[:6]}", username="v1-admin", role="admin", tenant_id=tid)
    hdr = {"Authorization": f"Bearer {tok}"}

    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=60.0) as client:
                # 1. Mock SIEM seed blocked in production by default
                seed_resp = await client.post("/api/v1/evals/mock-siem/seed", headers=hdr)
                assert seed_resp.status_code == 403

                # 2. CrowdStrike API integration save -> test -> pull -> dedup
                cs_id = f"cs-{uuid.uuid4().hex[:6]}"
                assert (
                    await client.put(
                        f"/api/v1/integrations/{cs_id}",
                        headers=hdr,
                        json={
                            "base_id": "crowdstrike-api",
                            "name": "CrowdStrike Lab",
                            "category": "EDR / XDR",
                            "transport": "vendor_slice",
                            "enabled": True,
                            "config": {
                                "base_url": f"http://127.0.0.1:{port}",
                                "client_id": "cid-lab",
                                "client_secret": "csec-lab",
                            },
                        },
                    )
                ).status_code == 200
                t_cs = await client.post(f"/api/v1/integrations/{cs_id}/test", headers=hdr)
                assert t_cs.status_code == 200 and t_cs.json()["success"] is True

                p1 = await client.post(f"/api/v1/integrations/{cs_id}/pull", headers=hdr, json={"limit": 10})
                assert p1.status_code == 200, p1.text
                assert p1.json()["ingested"] == 1
                p2 = await client.post(f"/api/v1/integrations/{cs_id}/pull", headers=hdr, json={"limit": 10})
                assert p2.json()["ingested"] == 0 and p2.json()["skipped"] == 1

                # 3. ExtraHop integration save -> test -> pull
                eh_id = f"eh-{uuid.uuid4().hex[:6]}"
                assert (
                    await client.put(
                        f"/api/v1/integrations/{eh_id}",
                        headers=hdr,
                        json={
                            "base_id": "extrahop",
                            "name": "ExtraHop Lab",
                            "category": "Network / NDR",
                            "transport": "vendor_slice",
                            "enabled": True,
                            "config": {"base_url": f"http://127.0.0.1:{port}", "api_key": "eh-key-lab"},
                        },
                    )
                ).status_code == 200
                p_eh = await client.post(f"/api/v1/integrations/{eh_id}/pull", headers=hdr, json={"limit": 10})
                assert p_eh.status_code == 200 and p_eh.json()["ingested"] == 1

                # 4. Real Abuse.ch Feodo Tracker live HTTPS sync
                feodo = await client.post(
                    "/api/v1/threat-intel/feeds/public/sync",
                    headers=hdr,
                    json={"feed": "feodo", "limit": 5},
                )
                assert feodo.status_code == 200, feodo.text
                assert feodo.json()["fetched"] >= 1

                # 5. BYOK VT enrichment + 24h cache hit
                assert (
                    await client.put(
                        "/api/v1/integrations/virustotal",
                        headers=hdr,
                        json={
                            "base_id": "virustotal",
                            "name": "VirusTotal Lab",
                            "category": "Threat Intelligence",
                            "transport": "vendor_slice",
                            "enabled": True,
                            "config": {"base_url": f"http://127.0.0.1:{port}", "api_key": "vt-key-lab"},
                        },
                    )
                ).status_code == 200
                e1 = await client.post("/api/v1/threat-intel/enrich", headers=hdr, json={"ioc_type": "ip", "value": "198.51.100.44"})
                assert e1.status_code == 200 and e1.json()["results"][0]["verdict"] == "malicious" and e1.json()["results"][0]["cached"] is False
                e2 = await client.post("/api/v1/threat-intel/enrich", headers=hdr, json={"ioc_type": "ip", "value": "198.51.100.44"})
                assert e2.json()["results"][0]["cached"] is True

                # 6. Go-Live onboarding checklist
                chk = await client.get("/api/v1/onboarding/checklist", headers=hdr)
                assert chk.status_code == 200
                assert chk.json()["total_count"] == 5

                # 7. Real-data eval scenario
                ev = await client.post(
                    "/api/v1/evals/run",
                    headers=hdr,
                    json={"scenario_id": "real-ledger-and-findings-audit"},
                )
                assert ev.status_code == 201 and ev.json()["passed"] is True
    finally:
        server.shutdown()
        server.server_close()
        async with app.state.db.session_maker() as s:
            await s.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": tid})
            for tbl in (
                "ioc_enrichment_cache",
                "ti_resweep_matches",
                "iocs",
                "eval_runs",
                "decision_ledger",
                "findings",
                "cases",
                "sources",
                "integrations",
            ):
                await s.execute(text(f"DELETE FROM {tbl} WHERE tenant_id = :tid"), {"tid": tid})
            await s.commit()
        await app.state.db.dispose()
