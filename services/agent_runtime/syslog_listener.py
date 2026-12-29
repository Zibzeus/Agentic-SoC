"""Asyncio UDP/TCP Syslog listener (port 5514) with CIDR allowlist forwarding into Control Plane."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os

import httpx

logger = logging.getLogger("syslog-listener")


def _parse_cidrs() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.getenv("SYSLOG_ALLOWED_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32")
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            nets.append(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid CIDR in SYSLOG_ALLOWED_CIDRS: %s", tok)
    return nets


def _ip_allowed(ip_str: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in nets)


async def _forward_line(api_url: str, token: str, line: str) -> None:
    if not line.strip() or not token:
        return
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(
                f"{api_url}/api/v1/ingest/syslog/src-syslog-lan",
                content=line.encode("utf-8"),
                headers={"Content-Type": "text/plain", "X-Agent-Internal-Token": token},
            )
    except Exception as exc:
        logger.warning("Failed to forward syslog line: %s", exc)


class _SyslogUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, api_url: str, token: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> None:
        self.api_url = api_url
        self.token = token
        self.nets = nets

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        sender = addr[0]
        if not _ip_allowed(sender, self.nets):
            logger.debug("Dropped UDP syslog from disallowed IP %s", sender)
            return
        text = data.decode("utf-8", errors="replace").strip()
        if text:
            asyncio.create_task(_forward_line(self.api_url, self.token, text))


async def start_syslog_listeners(api_url: str, internal_token: str) -> tuple[asyncio.DatagramTransport | None, asyncio.Server | None]:
    enabled = os.getenv("SYSLOG_LISTENER_ENABLED", "true").lower() in {"1", "true", "yes"}
    if not enabled:
        logger.info("Syslog UDP/TCP listener disabled via SYSLOG_LISTENER_ENABLED.")
        return None, None
    port = int(os.getenv("SYSLOG_PORT", "5514"))
    nets = _parse_cidrs()
    loop = asyncio.get_running_loop()

    transport, _ = await loop.create_datagram_endpoint(
        lambda: _SyslogUdpProtocol(api_url, internal_token, nets),
        local_addr=("0.0.0.0", port),
    )

    async def _handle_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        sender = peer[0] if peer else ""
        if not _ip_allowed(sender, nets):
            writer.close()
            await writer.wait_closed()
            return
        try:
            while True:
                raw = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    await _forward_line(api_url, internal_token, line)
        except TimeoutError:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    tcp_server = await asyncio.start_server(_handle_tcp, "0.0.0.0", port)
    logger.info("Syslog UDP/TCP listener bound on 0.0.0.0:%d", port)
    return transport, tcp_server
