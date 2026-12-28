"""Security hardening tests: prod fail-closed guards, cross-tenant block, /mcp RBAC, and anti-SSRF."""

import httpx
import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

from packages.shared.config import validate_runtime_env
from packages.shared.llm_gateway import BifrostClient
from packages.shared.schemas import Role, SourceConfigCreate, SourceKind
from services.api.core.auth import create_access_token
from services.api.core.federation import create_or_update_source
from services.api.db.session import DatabaseManager
from services.api.main import create_app
from services.mcp_runner import main as mcp_runner_main


def test_production_env_rejects_placeholders_and_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("DEV_MODE", "true")
    with pytest.raises(RuntimeError, match="DEV_MODE"):
        validate_runtime_env("api")

    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("JWT_SECRET_KEY", "change-me-short")
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        validate_runtime_env("api")

    monkeypatch.setenv("JWT_SECRET_KEY", "a" * 40)
    monkeypatch.setenv("AGENT_INTERNAL_TOKEN", "b" * 40)
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    with pytest.raises(RuntimeError, match="postgresql"):
        validate_runtime_env("api")

    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://agentic_app:pw@postgres:5432/agentic_soc")
    monkeypatch.setenv("NATS_URL", "")
    with pytest.raises(RuntimeError, match="NATS_URL"):
        validate_runtime_env("api")


@pytest.mark.asyncio
async def test_bifrost_fails_closed_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    client = BifrostClient(base_url="http://127.0.0.1:1", timeout_seconds=0.5)
    assert client.offline_fallback is False
    with pytest.raises(httpx.HTTPError):
        await client.chat_completion([{"role": "user", "content": "ping"}])


@pytest.mark.asyncio
async def test_cross_tenant_source_overwrite_blocked() -> None:
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.init_schema()
    async with db.session_maker() as session:
        await create_or_update_source(
            session,
            tenant_id="tenant-a",
            payload=SourceConfigCreate(id="src-shared", name="A Source", kind=SourceKind.WEBHOOK),
        )
        with pytest.raises(PermissionError, match="Cross-tenant"):
            await create_or_update_source(
                session,
                tenant_id="tenant-b",
                payload=SourceConfigCreate(id="src-shared", name="Hijacked", kind=SourceKind.WEBHOOK),
            )
    await db.dispose()


@pytest.mark.asyncio
async def test_mcp_rbac_blocks_readonly_mutations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        token = create_access_token(
            user_id="u-ro",
            username="exec-viewer",
            role=Role.READONLY.value,
            tenant_id="default-soc",
        )
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "propose_response_action", "arguments": {"action_type": "isolate_host", "reason": "test"}},
                },
                headers={"Authorization": f"Bearer {token}"},
            )
            assert r.status_code == 200
            assert r.json()["error"]["code"] == -32003


def test_mcp_runner_ssrf_and_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "127.0.0.1,169.254.169.254")
    monkeypatch.setenv("AGENT_INTERNAL_TOKEN", "x" * 36)

    # Disallowed schemes & userinfo
    for bad_url in (
        "file:///etc/passwd",
        "http://user:pass@127.0.0.1:8080/x",
        "http://169.254.169.254/latest/meta-data/",
        "http://evil.example.com/api",
        "http://0.0.0.0:7101/healthz",
    ):
        with pytest.raises(HTTPException) as exc:
            mcp_runner_main._assert_egress_allowed(bad_url)
        assert exc.value.status_code == 403

    # Wildcard rejected in production
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "*")
    with pytest.raises(HTTPException) as exc:
        mcp_runner_main._assert_egress_allowed("http://127.0.0.1:7101")
    assert exc.value.status_code == 403

    # Missing internal token rejected
    with pytest.raises(HTTPException) as exc:
        mcp_runner_main.require_internal_auth(None)
    assert exc.value.status_code == 401
    mcp_runner_main.require_internal_auth("x" * 36)
