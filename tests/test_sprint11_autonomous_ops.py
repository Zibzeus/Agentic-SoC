"""Sprint 11 tests: Syslog/CEF/LEEF, Detection Studio, Scheduler, Outbound Alerting, Auto-Case & SLA."""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import uuid
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from httpx import ASGITransport, AsyncClient

from packages.shared.time_utils import utc_now
from services.api.core.auth import create_access_token
from services.api.core.correlation import compute_case_sla
from services.api.core.detections import evaluate_rule_against_findings
from services.api.db.models import CaseModel, FindingModel
from services.api.main import create_app
from services.connectors.syslog_parser import parse_syslog_line


def test_syslog_cef_leef_rfc_parsing() -> None:
    cef = "<134>CEF:0|Fortinet|FortiGate|7.2|1001|SQL Injection Attempt|8|src=198.51.100.77 dhost=WEB-01 duser=svc_web msg=Blocked T1190 CVE-2025-9999"
    f1 = parse_syslog_line(cef)
    assert f1 is not None
    assert f1.severity.value == "high"
    assert f1.entity_ip == "198.51.100.77"
    assert f1.entity_host == "WEB-01"
    assert "T1190" in f1.mitre_techniques
    assert "CVE-2025-9999" in f1.iocs

    leef = "LEEF:1.0|IBM|QRadar|7.5|AuthFail|src=10.10.20.5\thostName=DC-01\tusrName=admin\tsev=9"
    f2 = parse_syslog_line(leef)
    assert f2 is not None
    assert f2.severity.value == "critical"
    assert f2.entity_host == "DC-01"
    assert f2.entity_user == "admin"

    rfc = "<131>1 2026-12-29T08:00:00Z fw-edge sshd 1234 - - Failed password for root from 203.0.113.9 port 22"
    f3 = parse_syslog_line(rfc)
    assert f3 is not None
    assert f3.severity.value == "high"
    assert f3.entity_host == "fw-edge"
    assert f3.entity_ip == "203.0.113.9"


def test_detection_evaluator_and_sla_math() -> None:
    f_hit = FindingModel(
        id="f-1",
        tenant_id="default-soc",
        source_id="src-1",
        title="Encoded PowerShell from WINWORD.EXE",
        description="Mimikatz lsass dump attempt",
        severity="critical",
        entity_host="WIN-FIN-01",
        entity_ip="10.0.0.15",
        mitre_techniques_json=["T1059.001"],
        iocs_json=[],
        raw_payload_json={},
    )
    sigma_yaml = (
        "title: PS\n"
        "detection:\n"
        "  selection:\n"
        "    title|contains:\n"
        "      - powershell\n"
        "  condition: selection\n"
    )
    assert len(evaluate_rule_against_findings(rule_type="sigma", rule_content=sigma_yaml, findings=[f_hit])) == 1
    yara = 'rule M { strings: $a = "mimikatz" nocase $b = "sekurlsa" nocase condition: any of them }'
    assert len(evaluate_rule_against_findings(rule_type="yara", rule_content=yara, findings=[f_hit])) == 1

    old_case = CaseModel(
        id="c-old",
        tenant_id="default-soc",
        title="Critical old",
        status="planned",
        severity="critical",
        created_at=utc_now() - timedelta(minutes=30),
    )
    sla = compute_case_sla(old_case)
    assert sla["breached"] is True
    assert sla["sla_status"] == "breached"


@pytest.mark.asyncio
async def test_live_sprint11_syslog_correlation_detection_scheduler_and_webhook() -> None:
    if os.getenv("RUN_LIVE_INTEGRATION") != "1":
        pytest.skip("Set RUN_LIVE_INTEGRATION=1 for real Sprint 11 integration verification.")

    received: list[dict] = []

    class _HookHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln)
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _HookHandler)
    hook_port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    db_url = os.getenv("DATABASE_URL")
    app = create_app(database_url=db_url, nats_url=os.getenv("NATS_URL"))
    tid = os.getenv("DEFAULT_TENANT_ID", "default-soc")
    tok = create_access_token(user_id=f"u-{uuid.uuid4().hex[:6]}", username="s11-admin", role="admin", tenant_id=tid)
    ro_tok = create_access_token(user_id=f"u-{uuid.uuid4().hex[:6]}", username="s11-ro", role="readonly", tenant_id=tid)
    hdr = {"Authorization": f"Bearer {tok}"}
    ro_hdr = {"Authorization": f"Bearer {ro_tok}"}

    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=200.0) as client:
                # Readonly RBAC checks
                assert (await client.post("/api/v1/alerting/channels", headers=ro_hdr, json={"name": "x", "channel_type": "webhook", "target_url": "http://127.0.0.1:9999"})).status_code == 403
                assert (await client.post("/api/v1/detections/rules", headers=ro_hdr, json={"name": "x", "rule_type": "sigma", "rule_content": "title: x\ndetection:\n  s:\n    title: x\n  condition: s"})).status_code == 403

                # 1. Real HTTP Syslog CEF ingest + auto-correlation
                cef_host = f"s11-host-{uuid.uuid4().hex[:5]}"
                cef_line = f"<130>CEF:0|Fortinet|FortiGate|7.2|9001|PowerShell Mimikatz Probe|9|src=198.51.100.88 dhost={cef_host} duser=admin msg=T1059.001 encoded powershell"
                ing = await client.post(
                    "/api/v1/ingest/syslog/src-syslog-lan",
                    headers={**hdr, "Content-Type": "text/plain"},
                    content=cef_line.encode("utf-8"),
                )
                assert ing.status_code == 201, ing.text
                assert ing.json()["ingested"] == 1

                # 2. Real Detection Studio live scan against PostgreSQL findings
                rules = (await client.get("/api/v1/detections/rules", headers=hdr)).json()
                assert len(rules) >= 2
                ps_rule = next(r for r in rules if "powershell" in r["name"].lower())
                scan = await client.post(f"/api/v1/detections/rules/{ps_rule['id']}/scan", headers=hdr)
                assert scan.status_code == 200, scan.text
                assert scan.json()["match_count"] >= 1

                # 3. Real UDP syslog packet to agent-runtime:5514 (if reachable inside docker network)
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.sendto(f"<131>1 2026-12-29T08:30:00Z udp-fw-{uuid.uuid4().hex[:4]} app 1 - - Real UDP syslog test".encode(), ("agent-runtime", 5514))
                except OSError:
                    pass

                # 4. Real Outbound Webhook delivery to local HTTP receiver
                ch = await client.post(
                    "/api/v1/alerting/channels",
                    headers=hdr,
                    json={
                        "name": "LocalTestReceiver",
                        "channel_type": "webhook",
                        "target_url": f"http://127.0.0.1:{hook_port}/hook",
                        "events": ["critical_finding", "sla_breach"],
                    },
                )
                assert ch.status_code == 201, ch.text
                ch_id = ch.json()["id"]
                try:
                    t_res = await client.post(f"/api/v1/alerting/channels/{ch_id}/test", headers=hdr)
                    assert t_res.status_code == 200
                    assert t_res.json()["status"] == "sent"
                    time.sleep(0.2)
                    assert len(received) == 1
                    assert received[0]["source"] == "agentic-soc"
                finally:
                    await client.delete(f"/api/v1/alerting/channels/{ch_id}", headers=hdr)

                # 5. Real Scheduler jobs listing + SLA Watchdog Run Now + SLA Summary
                jobs = (await client.get("/api/v1/scheduler/jobs", headers=hdr)).json()
                assert len(jobs) >= 5
                sla_job = next(j for j in jobs if j["job_kind"] == "sla_watchdog")
                ran = await client.post(f"/api/v1/scheduler/jobs/{sla_job['id']}/run", headers=hdr)
                assert ran.status_code == 200
                assert ran.json()["last_status"] == "ok"

                sla = (await client.get("/api/v1/sla/summary", headers=ro_hdr)).json()
                assert "open_cases" in sla and "breached_cases" in sla

                # Auto-cleanup synthetic CEF test finding & auto-created case
                from sqlalchemy import text as sa_text
                async with app.state.db.session_maker() as cleanup_s:
                    await cleanup_s.execute(sa_text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": tid})
                    await cleanup_s.execute(sa_text("DELETE FROM findings WHERE entity_host = :h"), {"h": cef_host})
                    await cleanup_s.execute(sa_text("DELETE FROM cases WHERE title LIKE :pat"), {"pat": f"%{cef_host}%"})
                    await cleanup_s.commit()
    finally:
        server.shutdown()
        server.server_close()
