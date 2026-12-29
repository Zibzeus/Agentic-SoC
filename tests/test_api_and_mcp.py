"""End-to-end FastAPI Control Plane, SIEM-agnostic normalizer, Auth/RBAC, and frozen /mcp tests."""

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from services.api.core.auth import get_bootstrap_code
from services.api.main import create_app
from services.connectors.siem_generic import normalize_siem_record

SNAPSHOT_PATH = Path(__file__).resolve().parents[1] / "tools" / "mcp" / "frozen_tools.snapshot.json"


def test_generic_siem_normalizer() -> None:
    finding, fmt = normalize_siem_record(
        {
            "id": "INC-42",
            "title": "ExtraHop DNS C2 Beacon",
            "sev": "critical",
            "hostname": "dc-01",
            "src_ip": "10.100.31.111",
            "mitre": "T1071,T1041",
        },
        source_id="src-siem",
    )
    assert fmt == "generic"
    assert finding.external_id == "INC-42"
    assert finding.severity.value == "critical"
    assert finding.entity_host == "dc-01"
    assert finding.mitre_techniques == ["T1071", "T1041"]


@pytest.mark.asyncio
async def test_api_end_to_end_and_frozen_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Unauthenticated access rejected when DEV_MODE=false
            r_unauth = await client.get("/api/v1/sources")
            assert r_unauth.status_code == 401

            # Bootstrap admin
            r_boot = await client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "setup_code": get_bootstrap_code(),
                    "username": "admin1",
                    "password": "StrongPassword!123",
                },
            )
            assert r_boot.status_code == 201
            admin_headers = {"Authorization": f"Bearer {r_boot.json()['access_token']}"}

            # Create Generic SIEM source & ingest via webhook
            r_src = await client.post(
                "/api/v1/sources",
                json={"id": "src-siem", "name": "Generic SIEM HQ", "kind": "generic_siem"},
                headers=admin_headers,
            )
            assert r_src.status_code == 201

            r_wh = await client.post(
                "/api/v1/webhooks/src-siem",
                json={
                    "id": "ADV-100",
                    "title": "Suspicious PowerShell download",
                    "severity": "high",
                    "hostname": "srv-app-01",
                    "src_ip": "10.0.0.5",
                    "mitre": ["T1059"],
                },
                headers=admin_headers,
            )
            assert r_wh.status_code == 201

            # Check Install Readiness is now true
            r_ready = await client.get("/api/v1/install-readiness", headers=admin_headers)
            assert r_ready.status_code == 200
            assert r_ready.json()["ready"] is True

            # Verify frozen /mcp tool list matches snapshot
            r_tools = await client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers=admin_headers,
            )
            assert r_tools.status_code == 200
            snapshot = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
            assert r_tools.json()["result"]["tools"] == snapshot["tools"]

            # Call verify_ledger via /mcp
            r_led = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "verify_ledger", "arguments": {}},
                },
                headers=admin_headers,
            )
            assert r_led.status_code == 200
            assert r_led.json()["result"]["structuredContent"]["valid"] is True
