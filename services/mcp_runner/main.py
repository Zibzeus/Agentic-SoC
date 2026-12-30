"""Supervised outbound MCP Runner with internal auth, anti-SSRF, circuit breaker, and stdio sandbox."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import socket
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from packages.shared.config import is_production, validate_runtime_env
from packages.shared.definitions import wrap_untrusted_tool_result
from packages.shared.runtime_config import (
    get_bool_setting,
    get_list_setting,
    set_runtime_overrides,
)
from services.connectors.siem_generic import GenericSiemConnector

REPO_ROOT = Path(__file__).resolve().parents[2]
MCP_CONFIG_PATH = REPO_ROOT / "mcp-config.json"

_ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("224.0.0.0/4"),
)
_FORBIDDEN_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "fish", "csh", "cmd", "cmd.exe", "powershell", "pwsh"})
_FORBIDDEN_ENV_EXACT = frozenset(
    {
        "DATABASE_URL",
        "JWT_SECRET_KEY",
        "AGENT_INTERNAL_TOKEN",
        "SECRETS_MASTER_KEY",
        "SECRETS_PREVIOUS_KEYS",
        "BOOTSTRAP_SETUP_CODE",
    }
)
_MAX_STDIO_OUTPUT_BYTES = 262144
_STDIO_TIMEOUT_SECONDS = 15.0


class CircuitBreaker:
    """Simple per-target failure breaker to avoid hammering unreachable MCP servers."""

    def __init__(self, threshold: int = 3, cooldown_seconds: float = 30.0) -> None:
        self.threshold = threshold
        self.cooldown_seconds = cooldown_seconds
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def assert_closed(self, key: str) -> None:
        until = self._open_until.get(key, 0.0)
        if time.monotonic() < until:
            raise HTTPException(
                status_code=503,
                detail=f"Circuit breaker open for MCP target '{key}'. Retry after cooldown.",
            )

    def record_success(self, key: str) -> None:
        self._failures.pop(key, None)
        self._open_until.pop(key, None)

    def record_failure(self, key: str) -> None:
        count = self._failures.get(key, 0) + 1
        self._failures[key] = count
        if count >= self.threshold:
            self._open_until[key] = time.monotonic() + self.cooldown_seconds

    def reset(self) -> None:
        self._failures.clear()
        self._open_until.clear()


breaker = CircuitBreaker()


def _allowed_hosts() -> set[str]:
    hosts = get_list_setting(
        "mcp_allowed_hosts",
        "MCP_ALLOWED_HOSTS",
        ["127.0.0.1", "localhost", "host.docker.internal", "api", "mcp-runner", "ollama"],
    )
    return {h.strip().lower() for h in hosts if h.strip()}


def _is_always_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip_obj in net for net in _ALWAYS_BLOCKED_NETWORKS) or ip_obj.is_multicast


def _assert_egress_allowed(url: str) -> None:
    if not url:
        return
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise HTTPException(
            status_code=403,
            detail=f"MCP egress blocked: disallowed URL scheme '{parsed.scheme}'. Only http/https allowed.",
        )
    if parsed.username or parsed.password:
        raise HTTPException(status_code=403, detail="MCP egress blocked: URL credentials (userinfo) forbidden.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise HTTPException(status_code=403, detail="MCP egress blocked: missing hostname.")

    allowed = _allowed_hosts()
    if "*" in allowed and is_production():
        raise HTTPException(
            status_code=403,
            detail="Wildcard '*' in MCP_ALLOWED_HOSTS is forbidden in production.",
        )
    if "*" not in allowed and host not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"MCP egress blocked for host '{host}'. Add to MCP_ALLOWED_HOSTS to permit.",
        )

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_always_blocked_ip(ip_obj):
            raise HTTPException(status_code=403, detail=f"MCP egress blocked: forbidden target IP '{host}'.")
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except socket.gaierror as exc:
            raise HTTPException(status_code=502, detail=f"DNS resolution failed for '{host}': {exc}") from exc
        for info in infos:
            addr = info[4][0]
            try:
                ip_obj = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_always_blocked_ip(ip_obj):
                raise HTTPException(
                    status_code=403,
                    detail=f"MCP egress blocked: '{host}' resolves to forbidden address '{addr}'.",
                ) from None


def _assert_stdio_allowed(command: str) -> str:
    enabled = get_bool_setting("mcp_stdio_enabled", "MCP_STDIO_ENABLED", False)
    if not enabled:
        raise HTTPException(
            status_code=403,
            detail="Stdio MCP execution is disabled (set MCP_STDIO_ENABLED=true or enable via Platform Config).",
        )
    cmd = command.strip()
    if not cmd or "/" in cmd or "\\" in cmd:
        raise HTTPException(status_code=403, detail="Stdio command must be a bare allowlisted executable name.")
    low = cmd.lower()
    if low in _FORBIDDEN_SHELLS:
        raise HTTPException(status_code=403, detail=f"Shell executable '{cmd}' is forbidden in stdio sandbox.")
    allowed = {
        item.strip().lower()
        for item in get_list_setting("mcp_stdio_allowed_commands", "MCP_STDIO_ALLOWED_COMMANDS", ["python3", "uvx"])
        if item.strip()
    }
    if low not in allowed:
        raise HTTPException(
            status_code=403,
            detail=f"Stdio command '{cmd}' is not in MCP_STDIO_ALLOWED_COMMANDS.",
        )
    return cmd


def _scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
    }
    for key, val in (extra or {}).items():
        up = key.upper()
        if up in _FORBIDDEN_ENV_EXACT or up.startswith("POSTGRES_"):
            continue
        env[key] = str(val)
    return env


def require_internal_auth(
    x_internal_token: str | None = Header(default=None, alias="X-Agent-Internal-Token"),
) -> None:
    expected = os.getenv("AGENT_INTERNAL_TOKEN", "")
    if not expected:
        if is_production():
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Internal token unset.")
        return
    if not x_internal_token or not hmac.compare_digest(x_internal_token, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid X-Agent-Internal-Token required.")


def load_catalog() -> dict[str, Any]:
    if not MCP_CONFIG_PATH.exists():
        return {"mcpServers": {}}
    return json.loads(MCP_CONFIG_PATH.read_text(encoding="utf-8"))


class ToolCallRequest(BaseModel):
    server: str
    tool: str
    arguments: dict[str, Any] = {}


class RemoteMcpRequest(BaseModel):
    server_id: str
    url: str
    bearer_token: str | None = None
    auth_header: str = "Authorization"
    custom_headers: dict[str, str] = Field(default_factory=dict)
    verify_tls: bool = True
    tool: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=15.0)


class StdioMcpRequest(BaseModel):
    server_id: str
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    tool: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=_STDIO_TIMEOUT_SECONDS, ge=1.0, le=_STDIO_TIMEOUT_SECONDS)


def _build_remote_headers(req: RemoteMcpRequest) -> dict[str, str]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    for k, v in (req.custom_headers or {}).items():
        key = str(k).strip()
        if key:
            headers[key] = str(v)
    if req.bearer_token:
        hdr = (req.auth_header or "Authorization").strip()
        tok = req.bearer_token.strip()
        if hdr.lower() == "authorization":
            low = tok.lower()
            headers[hdr] = tok if low.startswith(("bearer ", "basic ", "token ")) else f"Bearer {tok}"
        else:
            headers[hdr] = tok
    return headers


def _parse_mcp_http_response(resp: httpx.Response) -> dict[str, Any]:
    ct = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ct:
        last_obj: dict[str, Any] | None = None
        last_rpc: dict[str, Any] | None = None
        for line in resp.text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("data:"):
                continue
            raw_data = stripped[5:].strip()
            if not raw_data or raw_data == "[DONE]":
                continue
            try:
                obj = json.loads(raw_data)
            except ValueError:
                continue
            if isinstance(obj, dict):
                last_obj = obj
                if "result" in obj or "error" in obj:
                    last_rpc = obj
        chosen = last_rpc or last_obj
        if chosen is None:
            raise ValueError("SSE response contained no valid JSON-RPC payload.")
        return chosen
    return resp.json()


async def execute_remote_mcp(req: RemoteMcpRequest, *, method: str) -> dict[str, Any]:
    _assert_egress_allowed(req.url)
    target_key = f"http:{req.server_id}"
    breaker.assert_closed(target_key)

    headers = _build_remote_headers(req)

    params: dict[str, Any] = {}
    if method == "tools/call":
        if not req.tool:
            raise HTTPException(status_code=400, detail="tool is required for tools/call.")
        params = {"name": req.tool, "arguments": req.arguments}

    init_body = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "agentic-soc", "version": "1.2.1"},
        },
    }
    rpc_body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        async with httpx.AsyncClient(
            timeout=req.timeout_seconds,
            verify=req.verify_tls,
            follow_redirects=False,
        ) as client:
            try:
                init_resp = await client.post(req.url, json=init_body, headers=headers)
            except (httpx.RemoteProtocolError, httpx.ReadError):
                # Some stateless JSON-RPC MCP servers crash/close on unknown 'initialize' method.
                init_resp = None
            if init_resp is not None:
                if init_resp.status_code in {401, 403}:
                    init_resp.raise_for_status()
                if 200 <= init_resp.status_code < 300:
                    sess_id = init_resp.headers.get("mcp-session-id") or init_resp.headers.get("Mcp-Session-Id")
                    if sess_id:
                        headers["Mcp-Session-Id"] = sess_id
                        notif_body = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
                        try:
                            await client.post(req.url, json=notif_body, headers=headers)
                        except httpx.HTTPError:
                            pass

            resp = await client.post(req.url, json=rpc_body, headers=headers)
            resp.raise_for_status()
            data = _parse_mcp_http_response(resp)
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError) as exc:
        breaker.record_failure(target_key)
        raise HTTPException(status_code=502, detail=f"Remote MCP error: {exc}") from exc

    breaker.record_success(target_key)
    if data.get("error"):
        raise HTTPException(status_code=502, detail=f"Remote MCP JSON-RPC error: {data['error']}")
    result = data.get("result") or {}
    if method == "tools/list":
        return {"server": req.server_id, "transport": "http", "tools": result.get("tools") or []}
    raw_text = json.dumps(result, default=str)
    return {
        "server": req.server_id,
        "transport": "http",
        "tool": req.tool,
        "result": result,
        "wrapped": wrap_untrusted_tool_result(req.server_id, req.tool or "unknown", raw_text),
    }


async def _read_json_line(stream: asyncio.StreamReader, timeout: float) -> dict[str, Any]:
    raw = await asyncio.wait_for(stream.readline(), timeout=timeout)
    if not raw:
        raise HTTPException(status_code=502, detail="Stdio MCP process closed stdout before responding.")
    if len(raw) > _MAX_STDIO_OUTPUT_BYTES:
        raise HTTPException(status_code=502, detail="Stdio MCP response exceeded maximum allowed size.")
    return json.loads(raw.decode("utf-8"))


async def execute_stdio_mcp(req: StdioMcpRequest, *, method: str) -> dict[str, Any]:
    cmd = _assert_stdio_allowed(req.command)
    if method == "tools/call" and not req.tool:
        raise HTTPException(status_code=400, detail="tool is required for tools/call.")

    target_key = f"stdio:{req.server_id}"
    breaker.assert_closed(target_key)
    proc: asyncio.subprocess.Process | None = None
    try:
        proc = await asyncio.create_subprocess_exec(
            cmd,
            *req.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=_scrubbed_env(req.env),
        )
        assert proc.stdin is not None and proc.stdout is not None

        init_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "agentic-soc", "version": "0.2.0"}},
        }
        proc.stdin.write((json.dumps(init_msg) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        await _read_json_line(proc.stdout, req.timeout_seconds)

        params = {"name": req.tool, "arguments": req.arguments} if method == "tools/call" else {}
        rpc_msg = {"jsonrpc": "2.0", "id": 2, "method": method, "params": params}
        proc.stdin.write((json.dumps(rpc_msg) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        response = await _read_json_line(proc.stdout, req.timeout_seconds)
    except HTTPException:
        breaker.record_failure(target_key)
        raise
    except (TimeoutError, OSError, ValueError) as exc:
        breaker.record_failure(target_key)
        raise HTTPException(status_code=504 if isinstance(exc, TimeoutError) else 502, detail=f"Stdio MCP error: {exc}") from exc
    finally:
        if proc is not None and proc.returncode is None:
            proc.kill()
            await proc.wait()

    breaker.record_success(target_key)
    if response.get("error"):
        raise HTTPException(status_code=502, detail=f"Stdio MCP JSON-RPC error: {response['error']}")
    result = response.get("result") or {}
    if method == "tools/list":
        return {"server": req.server_id, "transport": "stdio", "tools": result.get("tools") or []}
    raw_text = json.dumps(result, default=str)
    return {
        "server": req.server_id,
        "transport": "stdio",
        "tool": req.tool,
        "result": result,
        "wrapped": wrap_untrusted_tool_result(req.server_id, req.tool or "unknown", raw_text),
    }


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    validate_runtime_env("mcp-runner")
    yield


app = FastAPI(title="Agentic-Soc Supervised MCP Runner", version="0.2.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, Any]:
    catalog = load_catalog().get("mcpServers", {})
    enabled = [k for k, v in catalog.items() if v.get("enabled")]
    return {
        "ok": True,
        "service": "mcp-runner",
        "enabled_servers": enabled,
        "total_servers": len(catalog),
        "stdio_enabled": os.getenv("MCP_STDIO_ENABLED", "false").lower() in {"1", "true", "yes"},
    }


@app.post("/settings/sync", dependencies=[Depends(require_internal_auth)])
async def sync_settings(body: dict[str, Any]) -> dict[str, Any]:
    overrides = body.get("overrides") if isinstance(body, dict) else {}
    if not isinstance(overrides, dict):
        raise HTTPException(status_code=400, detail="overrides must be a JSON object.")
    set_runtime_overrides(overrides)
    return {"ok": True, "override_keys": sorted(overrides.keys())}


@app.get("/tools", dependencies=[Depends(require_internal_auth)])
async def list_tools() -> dict[str, Any]:
    catalog = load_catalog().get("mcpServers", {})
    tools: list[dict[str, Any]] = []
    for server_id, cfg in catalog.items():
        if not cfg.get("enabled"):
            continue
        for t in cfg.get("tools", []):
            tools.append({"server": server_id, "tool": t, "kind": cfg.get("kind", "vendor_slice")})
    return {"servers": catalog, "tools": tools}


@app.post("/remote/discover", dependencies=[Depends(require_internal_auth)])
async def remote_discover(req: RemoteMcpRequest) -> dict[str, Any]:
    return await execute_remote_mcp(req, method="tools/list")


@app.post("/remote/call", dependencies=[Depends(require_internal_auth)])
async def remote_call(req: RemoteMcpRequest) -> dict[str, Any]:
    return await execute_remote_mcp(req, method="tools/call")


@app.post("/stdio/discover", dependencies=[Depends(require_internal_auth)])
async def stdio_discover(req: StdioMcpRequest) -> dict[str, Any]:
    return await execute_stdio_mcp(req, method="tools/list")


@app.post("/stdio/call", dependencies=[Depends(require_internal_auth)])
async def stdio_call(req: StdioMcpRequest) -> dict[str, Any]:
    return await execute_stdio_mcp(req, method="tools/call")


@app.post("/call", dependencies=[Depends(require_internal_auth)])
async def call_tool(req: ToolCallRequest) -> dict[str, Any]:
    catalog = load_catalog().get("mcpServers", {})
    server = catalog.get(req.server)
    if not server:
        raise HTTPException(status_code=404, detail=f"MCP server '{req.server}' not found in catalog.")
    if not server.get("enabled"):
        raise HTTPException(status_code=403, detail=f"MCP server '{req.server}' is disabled.")

    if req.server == "siem-generic":
        base_url = os.getenv(server.get("baseUrlEnv", "SIEM_BASE_URL"), "")
        token = os.getenv(server.get("tokenEnv", "SIEM_API_TOKEN"), "") or None
        if base_url:
            _assert_egress_allowed(base_url)
        conn = GenericSiemConnector(base_url=base_url, api_token=token)
        if req.tool in {"siem_search_alerts", "siem_get_incidents"}:
            if not base_url:
                result: dict[str, Any] = {
                    "status": "not_configured",
                    "items": [],
                    "note": "SIEM_BASE_URL not set.",
                }
            else:
                items = await conn.pull_findings(source_id="siem-generic")
                result = {"items": [i.model_dump(mode="json") for i in items[:50]]}
        elif req.tool == "siem_get_agents":
            result = {"agents": await conn.list_agents()}
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported siem-generic tool '{req.tool}'.")
    elif req.server == "threat-intel-local":
        api_url = os.getenv("AGENTIC_API_URL", "http://127.0.0.1:7101").rstrip("/")
        _assert_egress_allowed(api_url)
        headers = {}
        if os.getenv("AGENT_INTERNAL_TOKEN"):
            headers["X-Agent-Internal-Token"] = os.getenv("AGENT_INTERNAL_TOKEN", "")
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(f"{api_url}/api/v1/threat-intel/iocs", headers=headers)
            resp.raise_for_status()
            items = resp.json()
        needle = str(req.arguments.get("value", "")).lower()
        matches = [i for i in items if not needle or needle in str(i.get("value", "")).lower()]
        result = {"matches": matches}
    else:
        raise HTTPException(status_code=501, detail=f"Server '{req.server}' execution adapter not enabled.")

    raw_text = json.dumps(result, default=str)
    return {
        "server": req.server,
        "tool": req.tool,
        "result": result,
        "wrapped": wrap_untrusted_tool_result(req.server, req.tool, raw_text),
    }
