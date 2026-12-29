"""Tenant-scoped Server-Sent Events (SSE) endpoint backed by NATS with in-memory fallback."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from services.api.core.metrics import metrics_registry
from services.api.deps import AuthContext, get_current_actor

router = APIRouter(prefix="/api/v1/stream", tags=["stream"])

HEARTBEAT_SECONDS = 20.0


def _format_sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


@router.get("/events")
async def api_stream_events(
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
) -> StreamingResponse:
    """Stream lightweight tenant-scoped invalidation events over SSE (Bearer JWT required)."""

    async def event_generator() -> AsyncIterator[str]:
        metrics_registry.inc_sse()
        try:
            yield _format_sse("connected", {"tenant_id": actor.tenant_id})
            async with request.app.state.nats.subscribe_ui_events(actor.tenant_id) as queue:
                while not await request.is_disconnected():
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=HEARTBEAT_SECONDS)
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if event.get("tenant_id") != actor.tenant_id:
                        continue
                    yield _format_sse(event["event_type"], event)
        finally:
            metrics_registry.dec_sse()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
