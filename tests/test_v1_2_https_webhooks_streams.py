"""Tests for v1.2.0: ExtraHop/CS normalizers, multi-mode HTTPS webhooks, delivery inspector, and CS Event Streams."""

from __future__ import annotations

import base64
import json
import uuid

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from services.agent_runtime.event_streams import consume_crowdstrike_stream_once, is_detection_stream_event
from services.api.core.auth import get_bootstrap_code
from services.api.db.models import (
    EventStreamStateModel,
    FindingModel,
    IntegrationModel,
    SourceModel,
    WebhookDeliveryModel,
)
from services.api.deps import set_tenant_rls
from services.api.main import create_app
from services.connectors.siem_generic import detect_payload_format, normalize_siem_record


def test_extrahop_notification_webhook_normalizer() -> None:
    payload = {
        "detection_id": 99421,
        "title": "Suspicious Kerberoasting Activity",
        "description": "High-rate TGS requests observed.",
        "risk_score": 82,
        "categories": ["sec.attack", "sec.lateral"],
        "link": "https://extrahop.lan/extrahop/#/detections/detail/99421",
        "offender": {"ipaddr": "10.10.2.44", "hostname": "WKSTN-44"},
        "victim": {"ipaddr": "10.10.0.10", "hostname": "DC-01"},
    }
    assert detect_payload_format(payload) == "extrahop"
    finding, fmt = normalize_siem_record(payload, source_id="src-eh", tenant_id="default-soc")
    assert fmt == "extrahop"
    assert finding.external_id == "99421"
    assert finding.severity.value == "critical"
    assert finding.entity_host == "WKSTN-44"
    assert finding.entity_ip == "10.10.2.44"
    assert "10.10.2.44" in finding.iocs
    assert "extrahop.lan" in finding.description


def test_crowdstrike_event_stream_normalizer_and_filter() -> None:
    detect_evt = {
        "metadata": {
            "eventType": "DetectionSummaryEvent",
            "offset": 123456,
        },
        "event": {
            "DetectId": "ldt:abc:123",
            "Name": "Credential Dumping Attempt",
            "Description": "LSASS memory read detected.",
            "Severity": 90,
            "ComputerName": "FIN-LT-09",
            "LocalIP": "10.10.5.9",
            "UserName": "svc_backup",
            "TechniqueId": "T1003.001",
            "SHA256String": "a" * 64,
        },
    }
    noise_evt = {
        "metadata": {"eventType": "AuthActivityAuditEvent", "offset": 123457},
        "event": {"UserId": "alice"},
    }
    assert is_detection_stream_event(detect_evt) is True
    assert is_detection_stream_event(noise_evt) is False
    assert detect_payload_format(detect_evt) == "crowdstrike"
    finding, fmt = normalize_siem_record(detect_evt, source_id="src-cs", tenant_id="default-soc")
    assert fmt == "crowdstrike"
    assert finding.external_id == "ldt:abc:123"
    assert finding.severity.value == "critical"
    assert finding.entity_host == "FIN-LT-09"
    assert finding.entity_ip == "10.10.5.9"
    assert finding.entity_user == "svc_backup"
    assert "T1003.001" in finding.mitre_techniques
    assert ("a" * 64) in finding.iocs


@pytest.mark.asyncio
async def test_multi_mode_webhook_auth_and_delivery_inspector(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("DEFAULT_TENANT_ID", "default-soc")
    monkeypatch.setenv("AGENT_INTERNAL_TOKEN", "test-internal-token-v12")
    monkeypatch.setenv("PASSIVE_MIN_INGEST_SEVERITY", "low")
    monkeypatch.setenv("PASSIVE_DEDUP_WINDOW_MINUTES", "0")

    db_url = f"sqlite+aiosqlite:///{tmp_path}/v12_wh.db"
    app = create_app(database_url=db_url, nats_url="")
    src_id = f"src-eh-{uuid.uuid4().hex[:8]}"

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            setup = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin_v12", "password": "StrongPassword!99"},
            )
            assert setup.status_code == 201
            admin_h = {"Authorization": f"Bearer {setup.json()['access_token']}"}

            rot = await client.post(f"/api/v1/sources/{src_id}/ingest-token", headers=admin_h)
            assert rot.status_code == 200
            tok = rot.json()["ingest_token"]
            hook_path = rot.json()["hook_path"]
            assert tok.startswith("asoc_wh_")

            eh_payload = {
                "detection_id": 1001,
                "title": "ExtraHop C2 Beacon",
                "risk_score": 78,
                "categories": ["sec.c2"],
                "offender": {"ipaddr": "10.9.9.10", "hostname": "APP-01"},
            }

            # 1) Secret URI path (no custom headers)
            r1 = await client.post(hook_path, json=eh_payload)
            assert r1.status_code == 201
            assert r1.json()["detected_format"] == "extrahop"

            # 2) X-API-Key header
            eh_payload_2 = {**eh_payload, "detection_id": 1002, "title": "ExtraHop Exfil"}
            r2 = await client.post(
                f"/api/v1/ingest/webhook/{src_id}",
                headers={"X-API-Key": tok},
                json=eh_payload_2,
            )
            assert r2.status_code == 201

            # 3) Basic Auth header
            basic_b64 = base64.b64encode(f"webhook:{tok}".encode()).decode()
            eh_payload_3 = {**eh_payload, "detection_id": 1003, "title": "ExtraHop Scan"}
            r3 = await client.post(
                f"/api/v1/ingest/webhook/{src_id}",
                headers={"Authorization": f"Basic {basic_b64}"},
                json=eh_payload_3,
            )
            assert r3.status_code == 201

            # 4) Wrong token returns 401 AND records rejected entry in Delivery Inspector
            r_bad = await client.post(
                f"/api/v1/ingest/hook/{src_id}/wrong_token",
                json={"detection_id": 9999, "title": "Bad"},
            )
            assert r_bad.status_code == 401

            # 5) Inspector lists all 4 deliveries
            dlv = await client.get("/api/v1/webhooks/deliveries?limit=20", headers=admin_h)
            assert dlv.status_code == 200
            rows = dlv.json()
            assert len(rows) >= 4
            assert any(r["http_status"] == 401 and r["outcome"] == "rejected" for r in rows)
            assert any(r["http_status"] == 201 and r["auth_mode"] == "uri_path" for r in rows)
            assert any(r["http_status"] == 201 and r["auth_mode"] == "api_key" for r in rows)
            assert any(r["http_status"] == 201 and r["auth_mode"] == "basic" for r in rows)

            # 6) CrowdStrike stream runtime routes enforce internal agent token
            assert (await client.get("/api/v1/streams/runtime-targets", headers=admin_h)).status_code == 403
            assert (
                await client.post(
                    "/api/v1/streams/cs-prod/checkpoint",
                    headers=admin_h,
                    json={"status": "connected"},
                )
            ).status_code == 403

            # 7) Create CS integration, toggle stream, verify internal target & checkpoint
            save_int = await client.put(
                "/api/v1/integrations/cs-prod",
                headers=admin_h,
                json={
                    "base_id": "crowdstrike-api",
                    "name": "CrowdStrike Prod",
                    "category": "EDR / XDR",
                    "transport": "http",
                    "enabled": True,
                    "config": {
                        "base_url": "https://api.crowdstrike.com",
                        "client_id": "cid-demo",
                        "client_secret": "csec-demo",
                    },
                },
            )
            assert save_int.status_code in {200, 201}
            tog = await client.post(
                "/api/v1/streams/cs-prod/toggle",
                headers=admin_h,
                json={"enabled": True},
            )
            assert tog.status_code == 200
            assert tog.json()["enabled"] is True

            internal_h = {"X-Agent-Internal-Token": "test-internal-token-v12", "X-Tenant-Id": "default-soc"}
            targets = await client.get("/api/v1/streams/runtime-targets", headers=internal_h)
            assert targets.status_code == 200
            assert len(targets.json()) == 1
            assert targets.json()[0]["client_id"] == "cid-demo"

            cp = await client.post(
                "/api/v1/streams/cs-prod/checkpoint",
                headers=internal_h,
                json={"status": "connected", "last_offset": 42, "events_received_delta": 5, "detections_ingested_delta": 2},
            )
            assert cp.status_code == 200
            assert cp.json()["last_offset"] == 42

            statuses = await client.get("/api/v1/streams/status", headers=admin_h)
            assert statuses.status_code == 200
            assert statuses.json()[0]["detections_ingested"] == 2

            # Clean up explicitly
            async with app.state.db.session_maker() as s:
                await set_tenant_rls(s, "default-soc")
                await s.execute(delete(WebhookDeliveryModel).where(WebhookDeliveryModel.source_id == src_id))
                await s.execute(delete(FindingModel).where(FindingModel.source_id == src_id))
                await s.execute(delete(SourceModel).where(SourceModel.id == src_id))
                await s.execute(delete(EventStreamStateModel).where(EventStreamStateModel.integration_id == "cs-prod"))
                await s.execute(delete(IntegrationModel).where(IntegrationModel.id == "cs-prod"))
                await s.commit()


@pytest.mark.asyncio
async def test_crowdstrike_stream_consumer_filters_and_checkpoints() -> None:
    calls: list[tuple[str, str]] = []
    ingested_bodies: list[dict] = []
    checkpoints: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        path = request.url.path
        if path == "/oauth2/token":
            return httpx.Response(200, json={"access_token": "tok-123"})
        if path == "/sensors/entities/datafeed/v2":
            return httpx.Response(
                200,
                json={
                    "resources": [
                        {
                            "dataFeedURL": "https://firehose.test/stream/1",
                            "sessionToken": {"token": "sess-xyz"},
                        }
                    ]
                },
            )
        if request.url.host == "firehose.test":
            ndjson = "\n".join(
                [
                    json.dumps(
                        {
                            "metadata": {"eventType": "AuthActivityAuditEvent", "offset": 10},
                            "event": {"UserId": "bob"},
                        }
                    ),
                    json.dumps(
                        {
                            "metadata": {"eventType": "DetectionSummaryEvent", "offset": 11},
                            "event": {
                                "DetectId": "ldt:11",
                                "Name": "Malicious Execution",
                                "Severity": 85,
                                "ComputerName": "SRV-01",
                            },
                        }
                    ),
                ]
            )
            return httpx.Response(200, text=ndjson)
        if path == "/api/v1/sources":
            return httpx.Response(201, json={"ok": True})
        if path.startswith("/api/v1/ingest/webhook/"):
            ingested_bodies.append(json.loads(request.content.decode()))
            return httpx.Response(201, json={"finding": {"id": "f-1"}})
        if path.endswith("/checkpoint"):
            checkpoints.append(json.loads(request.content.decode()))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await consume_crowdstrike_stream_once(
            {
                "tenant_id": "default-soc",
                "integration_id": "cs-main",
                "source_id": "src-stream-cs-main",
                "base_url": "https://api.crowdstrike.com",
                "client_id": "cid",
                "client_secret": "csec",
                "last_offset": 5,
            },
            api_url="http://api:7101",
            internal_token="int-tok",
            client=client,
        )

    assert res["status"] == "connected"
    assert res["events_seen"] == 2
    assert res["detections_ingested"] == 1
    assert res["last_offset"] == 11
    assert len(ingested_bodies) == 1
    assert ingested_bodies[0]["metadata"]["eventType"] == "DetectionSummaryEvent"
    assert any(cp.get("last_offset") == 11 for cp in checkpoints)
