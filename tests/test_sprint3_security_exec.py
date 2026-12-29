"""Tests for Phase 2 Sprint 3: AES-256-GCM secrets, rotation, MCP HTTP/stdio sandbox, and 4-Eyes dispatch."""

import base64
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from packages.shared.config import validate_runtime_env
from packages.shared.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    is_encrypted,
)
from packages.shared.schemas import Role
from services.api.core.auth import create_access_token
from services.api.db.models import DecisionLedgerModel, IntegrationModel
from services.api.main import create_app
from services.mcp_runner import main as mcp_runner_main


def _key_b64() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _hdr(uid: str, uname: str, role: str, tid: str = "tenant-a") -> dict[str, str]:
    tok = create_access_token(user_id=uid, username=uname, role=role, tenant_id=tid)
    return {"Authorization": f"Bearer {tok}"}


def test_aes_gcm_aad_rotation_and_prod_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    k1 = _key_b64()
    k2 = _key_b64()
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("JWT_SECRET_KEY", "j" * 40)
    monkeypatch.setenv("AGENT_INTERNAL_TOKEN", "i" * 40)
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://agentic_app:pw@postgres:5432/agentic_soc")
    monkeypatch.setenv("NATS_URL", "nats://nats:4222")
    monkeypatch.setenv("SECRETS_MASTER_KEY", "change-me-short")
    with pytest.raises(RuntimeError, match="SECRETS_MASTER_KEY"):
        validate_runtime_env("api")

    monkeypatch.setenv("SECRETS_KEY_ID", "k1")
    monkeypatch.setenv("SECRETS_MASTER_KEY", k1)
    monkeypatch.setenv("SECRETS_PREVIOUS_KEYS", "")
    validate_runtime_env("api")

    enc = encrypt_secret("top-secret-token", tenant_id="tenant-a", record_id="splunk", field_name="api_token")
    assert is_encrypted(enc) and "top-secret-token" not in enc
    assert decrypt_secret(enc, tenant_id="tenant-a", record_id="splunk", field_name="api_token") == "top-secret-token"

    # Cross-tenant AAD mismatch MUST fail
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(enc, tenant_id="tenant-b", record_id="splunk", field_name="api_token")

    # Key rotation: k2 becomes active, k1 stays in SECRETS_PREVIOUS_KEYS
    monkeypatch.setenv("SECRETS_KEY_ID", "k2")
    monkeypatch.setenv("SECRETS_MASTER_KEY", k2)
    monkeypatch.setenv("SECRETS_PREVIOUS_KEYS", f"k1:{k1}")
    assert decrypt_secret(enc, tenant_id="tenant-a", record_id="splunk", field_name="api_token") == "top-secret-token"

    # Legacy plaintext remains readable
    assert decrypt_secret("legacy-plain", tenant_id="tenant-a", record_id="old", field_name="api_key") == "legacy-plain"


@pytest.mark.asyncio
async def test_integration_encryption_rotation_and_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    k1, k2 = _key_b64(), _key_b64()
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("SECRETS_KEY_ID", "k1")
    monkeypatch.setenv("SECRETS_MASTER_KEY", k1)
    monkeypatch.setenv("SECRETS_PREVIOUS_KEYS", "")
    monkeypatch.setenv("MCP_RUNNER_URL", "")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        h_admin = _hdr("u-1", "admin1", Role.ADMIN.value, "tenant-a")
        h_ro = _hdr("u-ro", "viewer", Role.READONLY.value, "tenant-a")
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_save = await client.put(
                "/api/v1/integrations/custom-sec",
                json={
                    "name": "Custom Secure MCP",
                    "category": "Custom MCP",
                    "transport": "http",
                    "enabled": True,
                    "config": {"url": "http://127.0.0.1:9999/mcp", "api_token": "plain-never-stored"},
                },
                headers=h_admin,
            )
            assert r_save.status_code == 200
            assert "api_token" not in r_save.json()["config"]

            async with app.state.db.session_maker() as session:
                row = await session.get(IntegrationModel, ("tenant-a", "custom-sec"))
                assert row is not None
                stored = row.secrets_json["api_token"]
                assert is_encrypted(stored) and "plain-never-stored" not in stored

            # Rotate from k1 -> k2
            monkeypatch.setenv("SECRETS_KEY_ID", "k2")
            monkeypatch.setenv("SECRETS_MASTER_KEY", k2)
            monkeypatch.setenv("SECRETS_PREVIOUS_KEYS", f"k1:{k1}")

            # readonly blocked on rotate, discover, call
            assert (await client.post("/api/v1/admin/secrets/rotate", headers=h_ro)).status_code == 403
            assert (await client.post("/api/v1/integrations/custom-sec/discover", headers=h_ro)).status_code == 403
            assert (
                await client.post(
                    "/api/v1/integrations/custom-sec/call",
                    json={"tool": "echo", "arguments": {}},
                    headers=h_ro,
                )
            ).status_code == 403

            r_rot = await client.post("/api/v1/admin/secrets/rotate", headers=h_admin)
            assert r_rot.status_code == 200
            assert r_rot.json()["active_key_id"] == "k2"
            assert r_rot.json()["rotated_integration_fields"] == 1

            async with app.state.db.session_maker() as session:
                row = await session.get(IntegrationModel, ("tenant-a", "custom-sec"))
                assert row is not None
                assert row.secrets_json["api_token"].startswith(("enc:v2-pq:k2:", "enc:v1:k2:"))


@pytest.mark.asyncio
async def test_mcp_http_discover_call_and_circuit_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    mcp_runner_main.breaker.reset()
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length))
            assert self.headers.get("Authorization") == "Bearer test-tok"
            if body["method"] == "tools/list":
                res = {"tools": [{"name": "ping_host", "description": "Check host"}]}
            else:
                res = {"output": f"pong:{body['params']['arguments'].get('host', '')}"}
            out = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = mcp_runner_main.RemoteMcpRequest(
            server_id="local-http",
            url=f"http://127.0.0.1:{port}/mcp",
            bearer_token="test-tok",
        )
        disc = await mcp_runner_main.execute_remote_mcp(req, method="tools/list")
        assert disc["tools"][0]["name"] == "ping_host"

        call_req = req.model_copy(update={"tool": "ping_host", "arguments": {"host": "fin-01"}})
        called = await mcp_runner_main.execute_remote_mcp(call_req, method="tools/call")
        assert called["result"]["output"] == "pong:fin-01"
        assert "<agentic_soc:tool_result" in called["wrapped"]

        # Circuit breaker opens after 3 failures
        dead_req = mcp_runner_main.RemoteMcpRequest(
            server_id="dead-http",
            url="http://127.0.0.1:1/mcp",
            timeout_seconds=1.0,
        )
        for _ in range(3):
            with pytest.raises(HTTPException) as exc:
                await mcp_runner_main.execute_remote_mcp(dead_req, method="tools/list")
            assert exc.value.status_code == 502
        with pytest.raises(HTTPException) as exc_open:
            await mcp_runner_main.execute_remote_mcp(dead_req, method="tools/list")
        assert exc_open.value.status_code == 503
    finally:
        server.shutdown()
        server.server_close()
        mcp_runner_main.breaker.reset()


@pytest.mark.asyncio
async def test_mcp_stdio_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    mcp_runner_main.breaker.reset()
    monkeypatch.setenv("SECRETS_MASTER_KEY", "super-secret-must-not-leak")
    monkeypatch.setenv("JWT_SECRET_KEY", "jwt-secret-must-not-leak")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")

    # Disabled by default
    monkeypatch.setenv("MCP_STDIO_ENABLED", "false")
    with pytest.raises(HTTPException) as exc_off:
        await mcp_runner_main.execute_stdio_mcp(
            mcp_runner_main.StdioMcpRequest(server_id="s1", command="python3", args=["-c", "pass"]),
            method="tools/list",
        )
    assert exc_off.value.status_code == 403

    # Shell blocked even when enabled
    monkeypatch.setenv("MCP_STDIO_ENABLED", "true")
    monkeypatch.setenv("MCP_STDIO_ALLOWED_COMMANDS", "python3,bash")
    with pytest.raises(HTTPException) as exc_sh:
        await mcp_runner_main.execute_stdio_mcp(
            mcp_runner_main.StdioMcpRequest(server_id="s2", command="bash", args=["-c", "echo hi"]),
            method="tools/list",
        )
    assert exc_sh.value.status_code == 403

    # Safe python3 stdio JSON-RPC server verifies secrets are scrubbed from child env
    script = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    if m['method'] == 'initialize':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'capabilities':{}}}), flush=True)\n"
        "    elif m['method'] == 'tools/list':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'tools':[{'name':'env_check'}]}}), flush=True)\n"
        "    elif m['method'] == 'tools/call':\n"
        "        leaked = [k for k in ('SECRETS_MASTER_KEY','JWT_SECRET_KEY','DATABASE_URL') if k in os.environ]\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'leaked':leaked,'ok':len(leaked)==0}}), flush=True)\n"
    )
    res = await mcp_runner_main.execute_stdio_mcp(
        mcp_runner_main.StdioMcpRequest(
            server_id="safe-py",
            command="python3",
            args=["-c", script],
            env={"SECRETS_MASTER_KEY": "sneaky", "SAFE_FLAG": "yes"},
            tool="env_check",
        ),
        method="tools/call",
    )
    assert res["result"]["ok"] is True
    assert res["result"]["leaked"] == []
    assert "<agentic_soc:tool_result" in res["wrapped"]


@pytest.mark.asyncio
async def test_containment_dispatch_idempotent_and_ssrf_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("CONTAINMENT_DRY_RUN", "true")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        h_proposer = _hdr("u-p", "analyst1", Role.TIER1_ANALYST.value, "tenant-a")
        h_apr1 = _hdr("u-a1", "approver1", Role.CONTAINMENT_APPROVER.value, "tenant-a")
        h_apr2 = _hdr("u-a2", "admin2", Role.ADMIN.value, "tenant-a")
        h_ro = _hdr("u-ro", "viewer", Role.READONLY.value, "tenant-a")

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_req = await client.post(
                "/api/v1/approvals",
                json={"action_type": "isolate_host", "parameters": {"agent_id": "win-01"}, "reason": "C2 beacon"},
                headers=h_proposer,
            )
            aid = r_req.json()["id"]

            # Pending cannot dispatch; readonly cannot dispatch
            assert (await client.post(f"/api/v1/approvals/{aid}/dispatch", headers=h_apr2)).status_code == 403
            assert (await client.post(f"/api/v1/approvals/{aid}/dispatch", headers=h_ro)).status_code == 403

            # Complete 4-Eyes quorum
            await client.post(f"/api/v1/approvals/{aid}/decide", json={"decision": "approve"}, headers=h_apr1)
            r_fin = await client.post(f"/api/v1/approvals/{aid}/decide", json={"decision": "approve"}, headers=h_apr2)
            assert r_fin.json()["status"] == "approved"

            # Safe dry-run dispatch -> executed, idempotent on second call
            r_d1 = await client.post(f"/api/v1/approvals/{aid}/dispatch", headers=h_apr2)
            assert r_d1.status_code == 200
            assert r_d1.json()["status"] == "executed"
            assert r_d1.json()["execution_result"]["mode"] == "dry_run"

            r_d2 = await client.post(f"/api/v1/approvals/{aid}/dispatch", headers=h_apr2)
            assert r_d2.status_code == 200 and r_d2.json()["status"] == "executed"

            # Verify exactly one approval.dispatched ledger entry (idempotent)
            async with app.state.db.session_maker() as session:
                entries = (
                    await session.execute(
                        select(DecisionLedgerModel).where(DecisionLedgerModel.event_type == "approval.dispatched")
                    )
                ).scalars().all()
                assert len(entries) == 1

            # Live mode with blocked SSRF URL transitions cleanly to failed
            monkeypatch.setenv("CONTAINMENT_DRY_RUN", "false")
            monkeypatch.setenv("RASTROSOC_BASE_URL", "http://169.254.169.254/latest/meta-data/")
            monkeypatch.setenv("MCP_ALLOWED_HOSTS", "127.0.0.1")
            r_req2 = await client.post(
                "/api/v1/approvals",
                json={"action_type": "create_ticket", "parameters": {"title": "t"}, "reason": "SSRF test"},
                headers=h_proposer,
            )
            aid2 = r_req2.json()["id"]
            await client.post(f"/api/v1/approvals/{aid2}/decide", json={"decision": "approve"}, headers=h_apr2)
            r_fail = await client.post(f"/api/v1/approvals/{aid2}/dispatch", headers=h_apr2)
            assert r_fail.status_code == 200
            assert r_fail.json()["status"] == "failed"
            assert "error" in r_fail.json()["execution_result"]
