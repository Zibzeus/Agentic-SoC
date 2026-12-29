"""Sprint 9 tests: STIX 2.1, TAXII 2.1, CISA KEV, AI provider auto-discover, and OpenAPI docs."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from services.api.core.auth import get_bootstrap_code
from services.api.core.stix_taxii import parse_cisa_kev_catalog, parse_stix_bundle, validate_ti_url
from services.api.main import create_app


def _sample_stix_bundle() -> dict:
    return {
        "type": "bundle",
        "id": "bundle--test-001",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--1",
                "name": "C2 IP",
                "pattern": "[ipv4-addr:value = '198.51.100.42']",
                "labels": ["high", "c2"],
            },
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--2",
                "name": "Phish Domain",
                "pattern": "[domain-name:value = 'evil-phish.example']",
                "labels": ["medium"],
            },
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--3",
                "name": "Dropper URL",
                "pattern": "[url:value = 'https://bad.example/payload.bin']",
            },
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--4",
                "name": "Malware Hash",
                "pattern": "[file:hashes.'SHA-256' = 'a" + ("b" * 63) + "']",
            },
            {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": "vulnerability--1",
                "name": "CVE-2025-12345",
                "description": "Critical RCE",
                "external_references": [{"source_name": "cve", "external_id": "CVE-2025-12345"}],
            },
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--dup",
                "pattern": "[ipv4-addr:value = '198.51.100.42']",
            },
        ],
    }


def test_parse_stix_bundle_and_cisa_kev() -> None:
    iocs = parse_stix_bundle(_sample_stix_bundle())
    types = {(i["ioc_type"], i["value"]) for i in iocs}
    assert ("ip", "198.51.100.42") in types
    assert ("domain", "evil-phish.example") in types
    assert ("url", "https://bad.example/payload.bin") in types
    assert ("hash", "a" + ("b" * 63)) in types
    assert ("cve", "CVE-2025-12345") in types
    assert len(iocs) == 5

    kev_items = parse_cisa_kev_catalog(
        {
            "catalogVersion": "2026.01.01",
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-0001",
                    "vendorProject": "VendorA",
                    "product": "ProdA",
                    "vulnerabilityName": "Old Bug",
                    "dateAdded": "2024-01-01",
                    "knownRansomwareCampaignUse": "Unknown",
                },
                {
                    "cveID": "CVE-2026-9999",
                    "vendorProject": "VendorB",
                    "product": "ProdB",
                    "vulnerabilityName": "New Bug",
                    "dateAdded": "2026-06-01",
                    "knownRansomwareCampaignUse": "Known",
                },
            ],
        },
        limit=1,
    )
    assert len(kev_items) == 1
    assert kev_items[0]["value"] == "CVE-2026-9999"
    assert "[Ransomware: Known]" in kev_items[0]["description"]


def test_validate_ti_url_blocks_ssrf() -> None:
    with pytest.raises(PermissionError):
        validate_ti_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(PermissionError):
        validate_ti_url("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(PermissionError):
        validate_ti_url("http://10.0.0.5/taxii2/")
    with pytest.raises(PermissionError):
        validate_ti_url("https://10.0.0.5/taxii2/")
    with pytest.raises(PermissionError):
        validate_ti_url("http://external.example.org/taxii2/")
    with pytest.raises(PermissionError):
        validate_ti_url("https://user:pass@external.example.org/taxii2/")


@pytest.mark.asyncio
async def test_stix_taxii_kev_rbac_and_export_roundtrip(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost,host.docker.internal,taxii.local.test")
    db_url = f"sqlite+aiosqlite:///{tmp_path}/sprint9_ti.db"
    app = create_app(database_url=db_url, nats_url="")

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Bootstrap admin and create readonly user
            setup = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin9", "password": "StrongPassword!99"},
            )
            assert setup.status_code == 201
            admin_token = setup.json()["access_token"]
            admin_h = {"Authorization": f"Bearer {admin_token}"}

            ro_create = await client.post(
                "/api/v1/auth/users",
                headers=admin_h,
                json={"username": "viewer9", "password": "ViewerPassword!99", "role": "readonly"},
            )
            assert ro_create.status_code == 201
            ro_login = await client.post("/api/v1/auth/login", json={"username": "viewer9", "password": "ViewerPassword!99"})
            ro_h = {"Authorization": f"Bearer {ro_login.json()['access_token']}"}

            # Readonly blocked on mutations & discover
            assert (await client.post("/api/v1/threat-intel/stix/bundle", headers=ro_h, json=_sample_stix_bundle())).status_code == 403
            assert (
                await client.post(
                    "/api/v1/threat-intel/taxii/feeds",
                    headers=ro_h,
                    json={"name": "f", "discovery_url": "http://taxii.local.test/taxii2/"},
                )
            ).status_code == 403
            assert (await client.post("/api/v1/threat-intel/feeds/cisa-kev/sync", headers=ro_h)).status_code == 403
            assert (await client.post("/api/v1/ai/providers/openai_compatible/discover", headers=ro_h)).status_code == 403

            # Seed finding matching STIX IP so auto re-sweep records a hit
            src = await client.post(
                "/api/v1/sources",
                headers=admin_h,
                json={"id": "src-ti-9", "name": "Generic SIEM", "kind": "generic_siem"},
            )
            assert src.status_code in (200, 201)
            ing = await client.post(
                "/api/v1/ingest/webhook/src-ti-9",
                headers=admin_h,
                json={"event_id": "e-stix-1", "title": "Beacon to 198.51.100.42", "src_ip": "198.51.100.42", "severity": "high"},
            )
            assert ing.status_code in (200, 201)

            # Passive STIX 2.1 push + dedup
            push1 = await client.post("/api/v1/threat-intel/stix/bundle", headers=admin_h, json=_sample_stix_bundle())
            assert push1.status_code == 201
            body1 = push1.json()
            assert body1["ingested"] == 5
            assert body1["resweep_matches"] >= 1

            push2 = await client.post("/api/v1/threat-intel/stix/bundle", headers=admin_h, json=_sample_stix_bundle())
            assert push2.status_code == 201
            assert push2.json()["ingested"] == 0
            assert push2.json()["skipped"] == 5

            # Export STIX 2.1 bundle allowed for readonly
            exp = await client.get("/api/v1/threat-intel/stix/export", headers=ro_h)
            assert exp.status_code == 200
            assert exp.json()["type"] == "bundle"
            assert len(exp.json()["objects"]) == 5

            # TAXII CRUD + secret redaction + SSRF rejection + mocked active sync
            bad_feed = await client.post(
                "/api/v1/threat-intel/taxii/feeds",
                headers=admin_h,
                json={"name": "Bad", "discovery_url": "http://169.254.169.254/latest/meta-data/"},
            )
            assert bad_feed.status_code == 403

            good_feed = await client.post(
                "/api/v1/threat-intel/taxii/feeds",
                headers=admin_h,
                json={
                    "name": "Lab TAXII",
                    "discovery_url": "http://taxii.local.test/taxii2/objects/",
                    "auth_type": "bearer",
                    "api_key": "super-secret-taxii-token",
                },
            )
            assert good_feed.status_code == 201
            feed_data = good_feed.json()
            assert feed_data["api_key_set"] is True
            assert "super-secret-taxii-token" not in str(feed_data)

            # Mock TAXII GET response
            mock_taxii_resp = MagicMock()
            mock_taxii_resp.content = b'{"objects":[]}'
            mock_taxii_resp.raise_for_status = MagicMock()
            mock_taxii_resp.json = MagicMock(
                return_value={
                    "type": "bundle",
                    "objects": [
                        {
                            "type": "indicator",
                            "spec_version": "2.1",
                            "id": "indicator--taxii-1",
                            "pattern": "[domain-name:value = 'taxii-pulled.example']",
                        }
                    ],
                }
            )
            with patch("services.api.core.stix_taxii.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_taxii_resp)):
                synced = await client.post(f"/api/v1/threat-intel/taxii/feeds/{feed_data['id']}/sync", headers=admin_h)
            assert synced.status_code == 200
            assert synced.json()["ingested"] == 1

            # Readonly can list feeds
            listed = await client.get("/api/v1/threat-intel/taxii/feeds", headers=ro_h)
            assert listed.status_code == 200
            assert len(listed.json()) == 1

            # Mock CISA KEV sync
            mock_kev_resp = MagicMock()
            mock_kev_resp.content = b'{"vulnerabilities":[]}'
            mock_kev_resp.raise_for_status = MagicMock()
            mock_kev_resp.json = MagicMock(
                return_value={
                    "catalogVersion": "2026.07.01",
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-5555",
                            "vendorProject": "Acme",
                            "product": "EdgeGW",
                            "vulnerabilityName": "Auth Bypass",
                            "dateAdded": "2026-07-01",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ],
                }
            )
            with patch("services.api.core.stix_taxii.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_kev_resp)):
                kev = await client.post("/api/v1/threat-intel/feeds/cisa-kev/sync?limit=5", headers=admin_h)
            assert kev.status_code == 200
            assert kev.json()["ingested"] == 1
            assert kev.json()["catalog_version"] == "2026.07.01"

            # Delete feed
            assert (await client.delete(f"/api/v1/threat-intel/taxii/feeds/{feed_data['id']}", headers=admin_h)).status_code == 204


@pytest.mark.asyncio
async def test_ai_provider_discover_and_openapi_docs(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost,host.docker.internal")
    db_url = f"sqlite+aiosqlite:///{tmp_path}/sprint9_ai.db"
    app = create_app(database_url=db_url, nats_url="")

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # OpenAPI docs endpoints return 200
            assert (await client.get("/docs")).status_code == 200
            assert (await client.get("/redoc")).status_code == 200
            spec = await client.get("/openapi.json")
            assert spec.status_code == 200
            assert spec.json()["info"]["version"] == "0.7.0"

            setup = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin_ai", "password": "StrongPassword!99"},
            )
            assert setup.status_code == 201
            admin_h = {"Authorization": f"Bearer {setup.json()['access_token']}"}

            # Default providers include vendor-agnostic openai_compatible
            provs = await client.get("/api/v1/ai/providers", headers=admin_h)
            assert provs.status_code == 200
            assert "openai_compatible" in provs.json()["providers"]

            # Discover blocks metadata IP (SSRF)
            ssrf = await client.post(
                "/api/v1/ai/providers/openai_compatible/discover",
                headers=admin_h,
                json={"base_url": "http://169.254.169.254/latest/meta-data"},
            )
            assert ssrf.status_code == 403

            # Discover parses multi-model OpenAI-compatible router response
            mock_models_resp = MagicMock()
            mock_models_resp.status_code = 200
            mock_models_resp.raise_for_status = MagicMock()
            mock_models_resp.json = MagicMock(
                return_value={
                    "data": [
                        {"id": "claude-sonnet-4"},
                        {"id": "gemini-2.5-pro"},
                        {"id": "gpt-4.1-mini"},
                    ]
                }
            )
            with patch("services.api.core.integrations.httpx.AsyncClient.get", new=AsyncMock(return_value=mock_models_resp)):
                disc = await client.post(
                    "/api/v1/ai/providers/openai_compatible/discover",
                    headers=admin_h,
                    json={"base_url": "http://host.docker.internal:20128/v1"},
                )
            assert disc.status_code == 200
            body = disc.json()
            assert body["reachable"] is True
            assert body["count"] == 3
            assert "gemini-2.5-pro" in body["models"]
