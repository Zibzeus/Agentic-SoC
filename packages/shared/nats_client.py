"""NATS JetStream event bus wrapper with stream provisioning and in-memory test fallback."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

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


class NatsBus:
    """Async NATS JetStream client with graceful no-op/in-memory mode when disabled."""

    def __init__(self, url: str | None = None) -> None:
        self.url = (url or "").strip()
        self._nc: Any = None
        self._js: Any = None
        self._connected = False
        self.published_log: list[tuple[str, dict[str, Any]]] = []

    @property
    def connected(self) -> bool:
        return self._connected

    async def connect(self) -> bool:
        if not self.url:
            logger.info("NATS_URL unset; running event bus in local fallback mode")
            return False
        try:
            import nats

            self._nc = await nats.connect(self.url, connect_timeout=3, max_reconnect_attempts=2)
            self._js = self._nc.jetstream()
            await self.ensure_streams()
            self._connected = True
            logger.info("Connected to NATS JetStream at %s", self.url)
            return True
        except Exception as exc:
            logger.warning("NATS connection unavailable (%s); continuing in fallback mode", exc)
            self._connected = False
            return False

    async def ensure_streams(self) -> None:
        if not self._js:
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
