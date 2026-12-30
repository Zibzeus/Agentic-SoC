"""Outbound Real-Time CrowdStrike Falcon Event Streams v2 consumer (zero inbound ports, detection-only)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any

import httpx

logger = logging.getLogger("agent-runtime.event-streams")

_DETECTION_EVENT_HINTS = ("detect", "incident", "alert", "idp", "eppdetection")


def is_detection_stream_event(event: dict[str, Any]) -> bool:
    """Keep only detection/incident/alert stream events; drop high-volume telemetry noise."""
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    event_type = str(meta.get("eventType") or "").lower().strip()
    if not event_type:
        return bool(event.get("detection_id") or event.get("composite_id"))
    return any(hint in event_type for hint in _DETECTION_EVENT_HINTS)


def _safe_app_id(integration_id: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9-]", "-", integration_id).strip("-")[:24] or "soc"
    return f"agentic-soc-{clean}"


async def _ensure_stream_source(
    client: httpx.AsyncClient,
    *,
    api_url: str,
    headers: dict[str, str],
    source_id: str,
    integration_id: str,
) -> None:
    try:
        await client.post(
            f"{api_url}/api/v1/sources",
            headers=headers,
            json={
                "id": source_id,
                "name": f"CrowdStrike Stream ({integration_id})",
                "kind": "webhook",
                "enabled": True,
                "autonomy_tier": "enrich_triage",
            },
        )
    except Exception:
        pass


async def _report_checkpoint(
    client: httpx.AsyncClient,
    *,
    api_url: str,
    headers: dict[str, str],
    integration_id: str,
    status: str,
    last_offset: int | None = None,
    events_received_delta: int = 0,
    detections_ingested_delta: int = 0,
    last_error: str = "",
) -> None:
    body: dict[str, Any] = {
        "status": status,
        "events_received_delta": events_received_delta,
        "detections_ingested_delta": detections_ingested_delta,
        "last_error": last_error[:500],
    }
    if last_offset is not None:
        body["last_offset"] = last_offset
    await client.post(
        f"{api_url}/api/v1/streams/{integration_id}/checkpoint",
        headers=headers,
        json=body,
    )


async def consume_crowdstrike_stream_once(
    target: dict[str, Any],
    *,
    api_url: str,
    internal_token: str,
    max_events: int = 50,
    stream_timeout: float = 15.0,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Authenticate to Falcon OAuth2, discover datafeed v2 URL, consume detection events, and checkpoint offset."""
    tenant_id = str(target.get("tenant_id") or os.getenv("DEFAULT_TENANT_ID", "default-soc"))
    integration_id = str(target["integration_id"])
    source_id = str(target.get("source_id") or f"src-stream-{integration_id}")[:64]
    base_url = str(target.get("base_url") or "https://api.crowdstrike.com").rstrip("/")
    client_id = str(target.get("client_id") or "").strip()
    client_secret = str(target.get("client_secret") or "").strip()
    last_offset = int(target.get("last_offset") or 0)
    verify_tls = bool(target.get("verify_tls", True))

    api_headers = {
        "Content-Type": "application/json",
        "X-Agent-Internal-Token": internal_token,
        "X-Tenant-Id": tenant_id,
    }
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=httpx.Timeout(stream_timeout, connect=10.0), verify=verify_tls)
    events_seen = 0
    detections_ingested = 0
    max_offset = last_offset

    try:
        tok_resp = await http.post(
            f"{base_url}/oauth2/token",
            data={"client_id": client_id, "client_secret": client_secret},
            headers={"Accept": "application/json"},
        )
        tok_resp.raise_for_status()
        bearer = str((tok_resp.json() or {}).get("access_token") or "").strip()
        if not bearer:
            raise ValueError("CrowdStrike OAuth2 token response missing access_token.")

        feed_resp = await http.get(
            f"{base_url}/sensors/entities/datafeed/v2",
            params={"appId": _safe_app_id(integration_id)},
            headers={"Authorization": f"Bearer {bearer}", "Accept": "application/json"},
        )
        feed_resp.raise_for_status()
        resources = (feed_resp.json() or {}).get("resources") or []
        if not resources:
            await _report_checkpoint(
                http,
                api_url=api_url,
                headers=api_headers,
                integration_id=integration_id,
                status="error",
                last_error="No Falcon Event Stream resources returned. Verify 'Event streams: Read' API scope.",
            )
            return {"status": "error", "events_seen": 0, "detections_ingested": 0, "last_offset": max_offset}

        res0 = resources[0]
        feed_url = str(res0.get("dataFeedURL") or "").strip()
        session_token = str(((res0.get("sessionToken") or {}).get("token")) or "").strip()
        if not feed_url or not session_token:
            raise ValueError("CrowdStrike datafeed v2 response missing dataFeedURL or sessionToken.")

        if max_offset > 0 and "offset=" not in feed_url:
            sep = "&" if "?" in feed_url else "?"
            feed_url = f"{feed_url}{sep}offset={max_offset}"

        await _ensure_stream_source(
            http, api_url=api_url, headers=api_headers, source_id=source_id, integration_id=integration_id
        )
        await _report_checkpoint(
            http,
            api_url=api_url,
            headers=api_headers,
            integration_id=integration_id,
            status="connected",
            last_error="",
        )

        async with http.stream(
            "GET",
            feed_url,
            headers={"Authorization": f"Token {session_token}", "Accept": "application/json"},
            timeout=httpx.Timeout(stream_timeout, connect=10.0),
        ) as stream_resp:
            stream_resp.raise_for_status()
            async for line in stream_resp.aiter_lines():
                raw = line.strip()
                if not raw:
                    continue
                try:
                    evt = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(evt, dict):
                    continue
                events_seen += 1
                meta = evt.get("metadata") if isinstance(evt.get("metadata"), dict) else {}
                off = meta.get("offset")
                if isinstance(off, int) and off > max_offset:
                    max_offset = off
                if is_detection_stream_event(evt):
                    ing_resp = await http.post(
                        f"{api_url}/api/v1/ingest/webhook/{source_id}",
                        params={"format": "crowdstrike"},
                        headers=api_headers,
                        json=evt,
                    )
                    if ing_resp.status_code < 300 and not (ing_resp.json() or {}).get("suppressed"):
                        detections_ingested += 1
                if events_seen >= max_events:
                    break

        await _report_checkpoint(
            http,
            api_url=api_url,
            headers=api_headers,
            integration_id=integration_id,
            status="connected",
            last_offset=max_offset,
            events_received_delta=events_seen,
            detections_ingested_delta=detections_ingested,
            last_error="",
        )
        return {
            "status": "connected",
            "events_seen": events_seen,
            "detections_ingested": detections_ingested,
            "last_offset": max_offset,
        }
    except Exception as exc:
        err_msg = str(exc)[:400]
        logger.warning("CrowdStrike Event Stream %s error: %s", integration_id, err_msg)
        try:
            await _report_checkpoint(
                http,
                api_url=api_url,
                headers=api_headers,
                integration_id=integration_id,
                status="error",
                last_offset=max_offset if max_offset > last_offset else None,
                events_received_delta=events_seen,
                detections_ingested_delta=detections_ingested,
                last_error=err_msg,
            )
        except Exception:
            pass
        return {
            "status": "error",
            "error": err_msg,
            "events_seen": events_seen,
            "detections_ingested": detections_ingested,
            "last_offset": max_offset,
        }
    finally:
        if owns_client:
            await http.aclose()


async def run_event_streams_loop(api_url: str, internal_token: str) -> None:
    """Background loop managing enabled outbound CrowdStrike Event Streams."""
    if not internal_token:
        logger.info("Event Streams loop disabled (no AGENT_INTERNAL_TOKEN).")
        return
    default_tenant = os.getenv("DEFAULT_TENANT_ID", "default-soc")
    headers = {"X-Agent-Internal-Token": internal_token, "X-Tenant-Id": default_tenant}
    backoff = 10.0
    while True:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(f"{api_url}/api/v1/streams/runtime-targets", headers=headers)
                targets = resp.json() if resp.status_code == 200 else []
            if not targets:
                await asyncio.sleep(20.0)
                continue
            had_error = False
            for target in targets:
                res = await consume_crowdstrike_stream_once(
                    target,
                    api_url=api_url,
                    internal_token=internal_token,
                    max_events=50,
                    stream_timeout=20.0,
                )
                if res.get("status") == "error":
                    had_error = True
            backoff = min(60.0, backoff * 1.5) if had_error else 5.0
            await asyncio.sleep(backoff)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("Event Streams loop tick skipped: %s", exc)
            await asyncio.sleep(20.0)
