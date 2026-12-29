"""Tests for Vigil-style Integrations Hub, secret redaction, mcpServers JSON import, SSRF guard, and AI configs."""

import json

import pytest

from packages.shared.schemas import AIProviderSaveRequest, IntegrationSaveRequest
from services.api.core.integrations import (
    get_ai_provider_config,
    get_mcp_surface_info,
    import_mcp_json,
    save_ai_provider_config,
    save_integration,
)
from services.api.core.integrations import test_integration as probe_integration
from services.api.db.session import DatabaseManager


@pytest.mark.asyncio
async def test_integration_secret_redaction_and_ssrf_probe() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        saved = await save_integration(
            session,
            tenant_id="tenant-a",
            integration_id="generic-siem",
            payload=IntegrationSaveRequest(
                base_id="generic-siem",
                name="Generic SIEM HQ",
                category="SIEM / Data Lake",
                transport="vendor_slice",
                enabled=True,
                config={"base_url": "http://169.254.169.254/latest/meta-data/", "api_token": "super-secret-xyz"},
            ),
            actor="admin",
        )
        assert "api_token" not in saved.config
        assert saved.secrets_set == {"api_token": True}

        # Blank secret update must preserve existing stored secret
        updated = await save_integration(
            session,
            tenant_id="tenant-a",
            integration_id="generic-siem",
            payload=IntegrationSaveRequest(
                base_id="generic-siem",
                name="Generic SIEM HQ Renamed",
                category="SIEM / Data Lake",
                transport="vendor_slice",
                enabled=True,
                config={"base_url": "http://169.254.169.254/latest/meta-data/", "api_token": ""},
            ),
            actor="admin",
        )
        assert updated.secrets_set == {"api_token": True}

        # SSRF probe must block AWS metadata IP
        probe = await probe_integration(session, tenant_id="tenant-a", integration_id="generic-siem")
        assert probe.success is False
        assert "anti-SSRF" in probe.message

        # Tenant B must not see Tenant A's integration
        from services.api.core.integrations import list_integrations

        assert await list_integrations(session, tenant_id="tenant-b") == []
    await db.dispose()


@pytest.mark.asyncio
async def test_import_mcp_json_and_ai_provider_redaction() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        raw = json.dumps(
            {
                "mcpServers": {
                    "remote-splunk": {
                        "url": "https://splunk.example.com/mcp",
                        "headers": {"Authorization": "Bearer secret-tok-123"},
                    },
                    "local-github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                        "env": {"GITHUB_TOKEN": "ghp_secret"},
                    },
                }
            }
        )
        res = await import_mcp_json(session, tenant_id="default-soc", raw_json=raw, actor="admin")
        assert res["imported_count"] == 2
        assert set(res["imported_ids"]) == {"remote-splunk", "local-github"}

        surface = get_mcp_surface_info()
        assert len(surface["tools"]) == 9
        assert surface["readonly_blocked"] is True

        await save_ai_provider_config(
            session,
            tenant_id="default-soc",
            payload=AIProviderSaveRequest(
                default_model="ollama/qwen2.5:7b",
                tier_models={"L1": "ollama/qwen2.5:7b", "L2": "gpt-4o-mini"},
                providers={"openai": {"enabled": True, "base_url": "https://api.openai.com/v1", "api_key": "sk-test-secret"}},
            ),
            actor="admin",
        )
        cfg = await get_ai_provider_config(session, tenant_id="default-soc")
        assert cfg.providers["openai"]["api_key_set"] is True
        assert "api_key" not in cfg.providers["openai"]
    await db.dispose()
