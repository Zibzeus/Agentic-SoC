"""v1.1.0 (Sprint 13) tests: Smart Gate, Passive Syslog/CEF/Webhook -> Active 3-Stage Evidence Crawl, Read-Only MCP guard."""

from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from services.api.core.auth import create_access_token
from services.api.core.evidence_crawler import is_readonly_mcp_tool
from services.api.main import create_app
from services.connectors.syslog_parser import parse_syslog_line


def test_readonly_mcp_tool_guard() -> None:
    assert is_readonly_mcp_tool("get_host_info") is True
    assert is_readonly_mcp_tool("search_alerts") is True
    assert is_readonly_mcp_tool("lookup_ioc") is True
    assert is_readonly_mcp_tool("isolate_host") is False
    assert is_readonly_mcp_tool("block_ip") is False
    assert is_readonly_mcp_tool("delete_user") is False
    assert is_readonly_mcp_tool("rtr_exec_command") is False
    assert is_readonly_mcp_tool("update_ticket") is False


def test_extrahop_and_crowdstrike_cef_parsing() -> None:
    eh_cef = (
        "<132>CEF:0|ExtraHop|Reveal(x)|9.7|det-42|SMB Lateral Movement|8|"
        "externalId=42 src=10.20.0.55 dhost=srv-dc01 cs1=T1021.002 msg=East-west SMB anomaly"
    )
    f1 = parse_syslog_line(eh_cef)
    assert f1 is not None
    assert f1.external_id == "42"
    assert f1.severity.value == "high"
    assert f1.entity_host == "srv-dc01"
    assert f1.entity_ip == "10.20.0.55"
    assert "T1021.002" in f1.mitre_techniques

    sha = "a" * 64
    cs_cef = (
        f"<130>CEF:0|CrowdStrike|FalconHost|1.0|DetectionSummaryEvent|Credential Dump|9|"
        f"deviceExternalId=cs-99 dhost=WIN-FIN-09 duser=alice fileHash={sha} msg=LSASS T1003.001"
    )
    f2 = parse_syslog_line(cs_cef)
    assert f2 is not None
    assert f2.external_id == "cs-99"
    assert f2.severity.value == "critical"
    assert f2.entity_host == "WIN-FIN-09"
    assert f2.entity_user == "alice"
    assert sha in f2.iocs
    assert "T1003.001" in f2.mitre_techniques


@pytest.mark.asyncio
async def test_live_smart_gate_and_three_stage_evidence_crawl() -> None:
    if os.getenv("RUN_LIVE_INTEGRATION") != "1":
        pytest.skip("Set RUN_LIVE_INTEGRATION=1 to run v1.1.0 live passive/active crawl test.")

    eh_id = "42"
    cs_alert = f"cs-crawl-{uuid.uuid4().hex[:6]}"
    host = f"ws-crawl-{uuid.uuid4().hex[:5]}"

    class _ContextServer(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/oauth2/token":
                self._json(200, {"access_token": "tok-lab"})
            elif self.path == "/alerts/entities/alerts/v2":
                self._json(200, {"resources": [{"composite_id": cs_alert, "name": "Falcon Context Hit", "severity": 88}]})
            elif self.path == "/devices/entities/devices/v2":
                self._json(200, {"resources": [{"device_id": "dev-77", "hostname": host, "os_version": "Win11", "status": "normal"}]})
            elif self.path == "/api/v1/devices/search":
                self._json(200, [{"id": 501, "display_name": host, "ipaddr4": "10.30.0.77"}])
            else:
                self._json(404, {"error": self.path})

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/devices/queries/devices/v1"):
                self._json(200, {"resources": ["dev-77"]})
            elif self.path == f"/api/v1/detections/{eh_id}":
                self._json(200, {"id": 42, "title": "ExtraHop Detail Hit", "risk_score": 84})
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

    server = HTTPServer(("127.0.0.1", 0), _ContextServer)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    db_url = os.getenv("DATABASE_URL")
    app = create_app(database_url=db_url, nats_url=os.getenv("NATS_URL"))
    tid = f"v11-test-{uuid.uuid4().hex[:6]}"
    tok = create_access_token(user_id=f"u-{uuid.uuid4().hex[:6]}", username="v11-admin", role="admin", tenant_id=tid)
    hdr = {"Authorization": f"Bearer {tok}"}

    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=60.0) as client:
                # Configure CrowdStrike & ExtraHop API integrations for Stage-1 parallel crawl
                await client.put(
                    "/api/v1/integrations/cs-lab",
                    headers=hdr,
                    json={
                        "base_id": "crowdstrike-api",
                        "name": "CrowdStrike Lab",
                        "category": "EDR / XDR",
                        "transport": "vendor_slice",
                        "enabled": True,
                        "config": {"base_url": f"http://127.0.0.1:{port}", "client_id": "cid", "client_secret": "csec"},
                    },
                )
                await client.put(
                    "/api/v1/integrations/eh-lab",
                    headers=hdr,
                    json={
                        "base_id": "extrahop",
                        "name": "ExtraHop Lab",
                        "category": "Network / NDR",
                        "transport": "vendor_slice",
                        "enabled": True,
                        "config": {"base_url": f"http://127.0.0.1:{port}", "api_key": "eh-key"},
                    },
                )

                # 1. Smart Gate drops INFO noise syslog line
                src_id = f"src-syslog-{tid}"
                info_line = "<134>1 2026-12-30T02:00:00Z fw-noise app 1 - - benign heartbeat"
                r_noise = await client.post(
                    f"/api/v1/ingest/syslog/{src_id}",
                    headers={**hdr, "Content-Type": "text/plain"},
                    content=info_line.encode("utf-8"),
                )
                assert r_noise.status_code == 201, r_noise.text
                assert r_noise.json()["ingested"] == 0
                assert r_noise.json()["dropped_noise"] == 1

                # 2. Passive High CEF detection ingests cleanly & duplicate is suppressed
                cef = f"<130>CEF:0|ExtraHop|Reveal(x)|9.7|{eh_id}|SMB Lateral Probe|8|externalId={eh_id} src=10.30.0.77 dhost={host} msg=T1021.002"
                r1 = await client.post(
                    f"/api/v1/ingest/syslog/{src_id}",
                    headers={**hdr, "Content-Type": "text/plain"},
                    content=cef.encode("utf-8"),
                )
                assert r1.status_code == 201 and r1.json()["ingested"] == 1
                fid = r1.json()["finding_ids"][0]

                r_dup = await client.post(
                    f"/api/v1/ingest/syslog/{src_id}",
                    headers={**hdr, "Content-Type": "text/plain"},
                    content=cef.encode("utf-8"),
                )
                assert r_dup.status_code == 201
                assert r_dup.json()["ingested"] == 0
                assert r_dup.json()["dedup_suppressed"] == 1

                # 3. Active 3-Stage Evidence Crawl on the finding (deterministic AI=False for speed)
                cr = await client.post(
                    f"/api/v1/findings/{fid}/crawl",
                    headers=hdr,
                    json={"trigger_mode": "manual", "run_ai_synthesis": False},
                )
                assert cr.status_code == 201, cr.text
                cbody = cr.json()
                assert cbody["evidence_count"] >= 2
                assert len(cbody["stages"]) == 3
                assert cbody["case_id"] is not None

                # 4. Verify crawl trail persisted & Epistemic Brief updated with verified claim + ref
                trail = (await client.get(f"/api/v1/evidence-crawls?case_id={cbody['case_id']}", headers=hdr)).json()
                assert len(trail) == 1
                case_data = (await client.get(f"/api/v1/cases/{cbody['case_id']}", headers=hdr)).json()
                refs = [c["evidence_ref"] for c in case_data["epistemic_brief"]["claims"]]
                assert any(r.startswith(f"crawl:{cbody['id']}:") for r in refs), refs

                # 5. Datafeed posture endpoint
                st = (await client.get("/api/v1/datafeed/status", headers=hdr)).json()
                assert st["active_pull_connectors"] == 2
                assert st["total_crawls"] == 1
                assert st["total_findings"] == 1
    finally:
        server.shutdown()
        server.server_close()
        async with app.state.db.session_maker() as s:
            await s.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": tid})
            for tbl in (
                "evidence_crawls",
                "ioc_enrichment_cache",
                "decision_ledger",
                "findings",
                "cases",
                "sources",
                "integrations",
            ):
                await s.execute(text(f"DELETE FROM {tbl} WHERE tenant_id = :tid"), {"tid": tid})
            await s.commit()
        await app.state.db.dispose()
