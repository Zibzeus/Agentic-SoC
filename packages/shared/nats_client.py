"""NATS JetStream event bus wrapper with stream provisioning, UI fan-out, and in-memory fallback."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from packages.shared.time_utils import utc_now

logger = logging.getLogger(__name__)

STREAM_SPECS: dict[str, list[str]] = {
    "SOC_FINDINGS": ["soc.findings.ingested"],
    "SOC_WORKFLOWS": ["soc.workflows.run"],
    "SOC_TI_RESWEEP": ["soc.ti.resweep"],
    "SOC_DLQ": ["soc.dlq.*"],
}

SUBJECT_FINDING_INGESTED = "soc.findings.ingested"
SUBJECT_WORKFLOW_RUN = "soc.workflows.run"
SUBJECT_TI_RESWEEP = "soc.ti.resweep"
SUBJECT_DLQ_PREFIX = "soc.dlq."
UI_EVENT_PREFIX = "soc.events.ui"


class NatsBus:
    """Async NATS JetStream client with graceful in-memory fallback for dev/tests."""

    def __init__(self, url: str | None = None) -> None:
        self.url = (url or "").strip()
        self._nc: Any = None
        self._js: Any = None
        self._connected = False
        self.published_log: list[tuple[str, dict[str, Any]]] = []
        self._local_ui_subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = {}

    @property
    def connected(self) -> bool:
        return self._connected

    async def connect(self) -> bool:
        if not self.url:
            logger.info("NATS_URL unset; running in in-memory event bus mode.")
            return False
        try:
            import nats

            self._nc = await nats.connect(self.url, connect_timeout=3)
            self._js = self._nc.jetstream()
            await self._ensure_streams()
            self._connected = True
            logger.info("Connected to NATS JetStream at %s", self.url)
            return True
        except Exception as exc:
            logger.warning("NATS unavailable (%s); continuing with in-memory fallback.", exc)
            self._connected = False
            return False

    async def _ensure_streams(self) -> None:
        if self._js is None:
            return
        from nats.js.api import RetentionPolicy, StreamConfig

        for stream_name, subjects in STREAM_SPECS.items():
            retention = RetentionPolicy.LIMITS if stream_name == "SOC_DLQ" else RetentionPolicy.WORK_QUEUE
            try:
                await self._js.stream_info(stream_name)
            except Exception:
                await self._js.add_stream(
                    StreamConfig(name=stream_name, subjects=subjects, retention=retention)
                )

    async def publish(self, subject: str, payload: dict[str, Any]) -> bool:
        data = json.dumps(payload, default=str).encode("utf-8")
        self.published_log.append((subject, payload))
        if not self._connected or self._js is None:
            return False
        await self._js.publish(subject, data)
        return True

    async def publish_ui_event(self, tenant_id: str, event_type: str, entity_id: str) -> None:
        """Broadcast lightweight metadata-only invalidation events scoped strictly by tenant_id."""
        payload = {
            "event_type": event_type,
            "tenant_id": tenant_id,
            "entity_id": entity_id,
            "updated_at": utc_now().isoformat().replace("+00:00", "Z"),
        }
        subject = f"{UI_EVENT_PREFIX}.{tenant_id}"
        self.published_log.append((subject, payload))
        if self._connected and self._nc is not None:
            await self._nc.publish(subject, json.dumps(payload).encode("utf-8"))
            return
        for queue in list(self._local_ui_subscribers.get(tenant_id, ())):
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                logger.debug("Dropped UI event for slow subscriber in tenant=%s", tenant_id)

    @asynccontextmanager
    async def subscribe_ui_events(self, tenant_id: str) -> AsyncIterator[asyncio.Queue[dict[str, Any]]]:
        """Subscribe to UI invalidation events exclusively for the caller's tenant_id."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        if self._connected and self._nc is not None:
            subject = f"{UI_EVENT_PREFIX}.{tenant_id}"

            async def _on_msg(msg: Any) -> None:
                try:
                    data = json.loads(msg.data.decode("utf-8"))
                    if data.get("tenant_id") == tenant_id:
                        queue.put_nowait(data)
                except (ValueError, UnicodeDecodeError, asyncio.QueueFull):
                    logger.debug("Ignored malformed or overflowing UI event on %s", subject, exc_info=True)

            sub = await self._nc.subscribe(subject, cb=_on_msg)
            try:
                yield queue
            finally:
                await sub.unsubscribe()
        else:
            subs = self._local_ui_subscribers.setdefault(tenant_id, set())
            subs.add(queue)
            try:
                yield queue
            finally:
                subs.discard(queue)
                if not subs:
                    self._local_ui_subscribers.pop(tenant_id, None)

    async def subscribe_json(
        self,
        stream: str,
        subject: str,
        durable: str,
        handler: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> Any:
        if not self._connected or self._js is None:
            raise RuntimeError("NATS JetStream is not connected")
        psub = await self._js.pull_subscribe(subject, durable=durable, stream=stream)
        return psub, handler

    async def close(self) -> None:
        if self._nc is not None:
            try:
                await self._nc.drain()
            except Exception:
                logger.debug("NATS drain failed during close", exc_info=True)
            self._nc = None
            self._js = None
            self._connected = False
