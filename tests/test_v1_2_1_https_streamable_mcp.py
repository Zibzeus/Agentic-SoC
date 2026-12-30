"""Tests for v1.2.1: Streamable HTTP/HTTPS MCP (initialize, Mcp-Session-Id, SSE+JSON, X-API-Key, zero-STDIO)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from services.api.core.auth import get_bootstrap_code
from services.api.core.integrations import (
    _build_mcp_request_payload,
    discover_integration_tools,
    import_mcp_json,
    invoke_integration_tool,
)
from services.api.db.models import IntegrationModel
from services.api.deps import set_tenant_rls
from services.api.main import create_app
from services.mcp_runner import main as mcp_runner_main


def _start_streamable_server(*, require_api_key: str | None = None, use_sse: bool = True, fail_init: int | None = None):
    seen_methods: list[str] = []
    seen_sessions: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if require_api_key and self.headers.get("X-API-Key") != require_api_key:
                self.send_response(401)
                self.end_headers()
                return
            assert "text/event-stream" in (self.headers.get("Accept") or "")
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length))
            method = body.get("method", "")
            seen_methods.append(method)
            seen_sessions.append(self.headers.get("Mcp-Session-Id"))

            if method == "initialize" and fail_init is not None:
                self.send_response(fail_init)
                self.end_headers()
                return

            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return

            if method == "initialize":
                payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-03-26"}}
                sess = "sess-v121-test"
            elif method == "tools/list":
                payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": [{"name": "falcon_search_hosts"}]}}
                sess = None
            else:
                host = ((body.get("params") or {}).get("arguments") or {}).get("host", "")
                payload = {"jsonrpc": "2.0", "id": body["id"], "result": {"host": host, "status": "ok"}}
                sess = None

            if use_sse:
                raw = f"event: message\ndata: {json.dumps(payload)}\n\n".encode()
                ct = "text/event-stream"
            else:
                raw = json.dumps(payload).encode("utf-8")
                ct = "application/json"

            self.send_response(200)
            self.send_header("Content-Type", ct)
            if sess:
                self.send_header("Mcp-Session-Id", sess)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, seen_methods, seen_sessions


@pytest.mark.asyncio
async def test_streamable_http_handshake_sse_and_api_key() -> None:
    mcp_runner_main.breaker.reset()
    server, seen_methods, seen_sessions = _start_streamable_server(require_api_key="ak-secret", use_sse=True)
    port = server.server_address[1]
    try:
        req = mcp_runner_main.RemoteMcpRequest(
            server_id="falcon-streamable",
            url=f"http://127.0.0.1:{port}/mcp",
            bearer_token="ak-secret",
            auth_header="X-API-Key",
            verify_tls=False,
        )
        disc = await mcp_runner_main.execute_remote_mcp(req, method="tools/list")
        assert disc["tools"][0]["name"] == "falcon_search_hosts"
        assert seen_methods == ["initialize", "notifications/initialized", "tools/list"]
        assert seen_sessions[1] == "sess-v121-test"
        assert seen_sessions[2] == "sess-v121-test"

        called = await mcp_runner_main.execute_remote_mcp(
            req.model_copy(update={"tool": "falcon_search_hosts", "arguments": {"host": "WKSTN-7"}}),
            method="tools/call",
        )
        assert called["result"] == {"host": "WKSTN-7", "status": "ok"}
        assert "<agentic_soc:tool_result" in called["wrapped"]

        # Auth failure on initialize propagates immediately as 502 (not swallowed)
        bad_req = req.model_copy(update={"server_id": "falcon-bad-auth", "bearer_token": "wrong-key"})
        with pytest.raises(HTTPException) as exc:
            await mcp_runner_main.execute_remote_mcp(bad_req, method="tools/list")
        assert exc.value.status_code == 502
    finally:
        server.shutdown()
        server.server_close()
        mcp_runner_main.breaker.reset()


@pytest.mark.asyncio
async def test_stateless_fallback_when_initialize_returns_404() -> None:
    mcp_runner_main.breaker.reset()
    server, seen_methods, _ = _start_streamable_server(use_sse=False, fail_init=404)
    port = server.server_address[1]
    try:
        req = mcp_runner_main.RemoteMcpRequest(
            server_id="stateless-fallback",
            url=f"http://127.0.0.1:{port}/mcp",
        )
        disc = await mcp_runner_main.execute_remote_mcp(req, method="tools/list")
        assert disc["tools"][0]["name"] == "falcon_search_hosts"
        assert seen_methods == ["initialize", "tools/list"]
    finally:
        server.shutdown()
        server.server_close()
        mcp_runner_main.breaker.reset()


@pytest.mark.asyncio
async def test_integrations_plumbing_mcp_surface_and_stdio_disabled(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("MCP_STDIO_ENABLED", "false")
    monkeypatch.setenv("MCP_RUNNER_URL", "")
    monkeypatch.setenv("TLS_SAN_IP", "10.100.31.12")
    monkeypatch.setenv("WEB_TLS_PORT", "7443")

    server, seen_methods, _ = _start_streamable_server(require_api_key="key-via-db", use_sse=True)
    port = server.server_address[1]
    db_url = f"sqlite+aiosqlite:///{tmp_path}/v121_mcp.db"
    app = create_app(database_url=db_url, nats_url="")

    try:
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                setup = await client.post(
                    "/api/v1/auth/bootstrap",
                    json={"setup_code": get_bootstrap_code(), "username": "admin_v121", "password": "StrongPassword!99"},
                )
                assert setup.status_code == 201
                admin_h = {"Authorization": f"Bearer {setup.json()['access_token']}"}

                # Surface exposes HTTPS :7443/mcp
                surf = await client.get("/api/v1/mcp/surface", headers=admin_h)
                assert surf.status_code == 200
                assert surf.json()["https_endpoint"] == "https://10.100.31.12:7443/mcp"

                # Import JSON with X-API-Key maps auth_header properly
                async with app.state.db.session_maker() as s:
                    await set_tenant_rls(s, "default-soc")
                    raw = json.dumps(
                        {
                            "mcpServers": {
                                "remote-apikey": {
                                    "url": f"http://127.0.0.1:{port}/mcp",
                                    "headers": {"X-API-Key": "key-via-db"},
                                }
                            }
                        }
                    )
                    imp = await import_mcp_json(s, tenant_id="default-soc", raw_json=raw, actor="admin_v121")
                    assert "remote-apikey" in imp["imported_ids"]
                    row = await s.get(IntegrationModel, ("default-soc", "remote-apikey"))
                    assert row is not None
                    row.enabled = True
                    cfg = dict(row.config_json or {})
                    cfg["verify_tls"] = False
                    row.config_json = cfg
                    await s.commit()

                    transport, built = _build_mcp_request_payload(row)
                    assert transport == "http"
                    assert built["auth_header"] == "X-API-Key"
                    assert built["verify_tls"] is False

                    disc = await discover_integration_tools(s, tenant_id="default-soc", integration_id="remote-apikey")
                    assert disc["tools"][0]["name"] == "falcon_search_hosts"

                    called = await invoke_integration_tool(
                        s,
                        tenant_id="default-soc",
                        integration_id="remote-apikey",
                        tool_name="falcon_search_hosts",
                        arguments={"host": "APP-9"},
                        actor="admin_v121",
                    )
                    assert called["result"]["host"] == "APP-9"
                    assert "initialize" in seen_methods

                    await s.execute(delete(IntegrationModel).where(IntegrationModel.id == "remote-apikey"))
                    await s.commit()

        # STDIO remains rejected (403) when MCP_STDIO_ENABLED=false
        with pytest.raises(HTTPException) as exc_stdio:
            await mcp_runner_main.execute_stdio_mcp(
                mcp_runner_main.StdioMcpRequest(server_id="blocked-stdio", command="python3", args=["-c", "pass"]),
                method="tools/list",
            )
        assert exc_stdio.value.status_code == 403
    finally:
        server.shutdown()
        server.server_close()
        mcp_runner_main.breaker.reset()
