"""Supervised outbound MCP Runner enforcing internal auth, anti-SSRF egress allowlist, and native slices."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from packages.shared.config import is_production, validate_runtime_env
from packages.shared.definitions import wrap_untrusted_tool_result
from services.connectors.rastrosoc import RastroSocConnector

REPO_ROOT = Path(__file__).resolve().parents[2]
MCP_CONFIG_PATH = REPO_ROOT / "mcp-config.json"

# Always blocked regardless of allowlist (cloud metadata, unspecified, link-local)
_ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("224.0.0.0/4"),
)


def _allowed_hosts() -> set[str]:
    raw = os.getenv("MCP_ALLOWED_HOSTS", "127.0.0.1,localhost,host.docker.internal,api,mcp-runner")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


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

    # Check literal IPs and DNS-resolved addresses against metadata/dangerous ranges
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


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    validate_runtime_env("mcp-runner")
    yield


app = FastAPI(title="Agentic-Soc Supervised MCP Runner", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, Any]:
    catalog = load_catalog().get("mcpServers", {})
    enabled = [k for k, v in catalog.items() if v.get("enabled")]
    return {"ok": True, "service": "mcp-runner", "enabled_servers": enabled, "total_servers": len(catalog)}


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


@app.post("/call", dependencies=[Depends(require_internal_auth)])
async def call_tool(req: ToolCallRequest) -> dict[str, Any]:
    catalog = load_catalog().get("mcpServers", {})
    server = catalog.get(req.server)
    if not server:
        raise HTTPException(status_code=404, detail=f"MCP server '{req.server}' not found in catalog.")
    if not server.get("enabled"):
        raise HTTPException(status_code=403, detail=f"MCP server '{req.server}' is disabled.")

    if req.server == "rastrosoc":
        base_url = os.getenv(server.get("baseUrlEnv", "RASTROSOC_BASE_URL"), "")
        token = os.getenv(server.get("tokenEnv", "RASTROSOC_API_TOKEN"), "") or None
        if base_url:
            _assert_egress_allowed(base_url)
        conn = RastroSocConnector(base_url=base_url, api_token=token)
        if req.tool in {"rastrosoc_search_alerts", "rastrosoc_get_advisories"}:
            if not base_url:
                result: dict[str, Any] = {
                    "status": "not_configured",
                    "items": [],
                    "note": "RASTROSOC_BASE_URL not set.",
                }
            else:
                items = await conn.pull_findings(source_id="rastrosoc")
                result = {"items": [i.model_dump(mode="json") for i in items[:50]]}
        elif req.tool == "rastrosoc_get_edr_agents":
            result = {"agents": await conn.list_edr_agents()}
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported rastrosoc tool '{req.tool}'.")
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
