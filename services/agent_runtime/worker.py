"""Decoupled Agent Runtime worker consuming NATS JetStream streams and calling Bifrost + Control Plane."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx

from packages.shared.config import validate_runtime_env
from packages.shared.definitions import load_all_agents, load_all_workflows, wrap_untrusted_tool_result
from packages.shared.llm_gateway import BifrostClient
from packages.shared.logging_utils import configure_logging
from packages.shared.nats_client import (
    SUBJECT_FINDING_INGESTED,
    SUBJECT_TI_RESWEEP,
    SUBJECT_WORKFLOW_RUN,
    NatsBus,
)
from packages.shared.schemas import AUTONOMY_ORDER, AutonomyTier
from packages.shared.time_utils import NOT_RECORDED
from services.agent_runtime.event_streams import run_event_streams_loop
from services.agent_runtime.syslog_listener import start_syslog_listeners

configure_logging("agent-runtime")
logger = logging.getLogger("agent-runtime")

REPO_ROOT = Path(__file__).resolve().parents[2]


class AgentRuntimeWorker:
    """Executes declarative WORKFLOW.md steps with Bifrost, MCP Runner, and Autonomy Demotion."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        internal_token: str | None = None,
        nats_url: str | None = None,
        bifrost_url: str | None = None,
        mcp_runner_url: str | None = None,
    ) -> None:
        self.api_url = (api_url or os.getenv("AGENTIC_API_URL", "http://127.0.0.1:7101")).rstrip("/")
        self.internal_token = internal_token or os.getenv("AGENT_INTERNAL_TOKEN", "")
        self.nats_url = nats_url if nats_url is not None else os.getenv("NATS_URL", "")
        self.mcp_runner_url = (
            mcp_runner_url or os.getenv("MCP_RUNNER_URL", "http://127.0.0.1:7102")
        ).rstrip("/")
        self.bifrost = BifrostClient(
            base_url=bifrost_url or os.getenv("BIFROST_URL", "http://127.0.0.1:7108"),
            default_model=os.getenv("BIFROST_DEFAULT_MODEL", "ollama/foundation-sec-8b-reasoning"),
            offline_fallback=os.getenv("BIFROST_OFFLINE_FALLBACK", "true").lower() in {"1", "true", "yes"},
            timeout_seconds=180.0,
        )
        self.nats = NatsBus(self.nats_url)
        self.agents = load_all_agents(REPO_ROOT / "agents" / "manifests")
        self.workflows = load_all_workflows(REPO_ROOT / "workflows")
        self._consecutive_llm_failures = 0

    def _api_headers(self, tenant_id: str = "default-soc") -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "X-Agent-Internal-Token": self.internal_token,
            "X-Tenant-Id": tenant_id,
        }

    async def handle_finding_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        tenant_id = str(payload.get("tenant_id", "default-soc"))
        tier_str = str(payload.get("autonomy_tier", AutonomyTier.OBSERVE.value))
        try:
            tier = AutonomyTier(tier_str)
        except ValueError:
            tier = AutonomyTier.OBSERVE

        # Respect source autonomy tier: observe performs zero automated LLM reasoning
        if AUTONOMY_ORDER[tier] < AUTONOMY_ORDER[AutonomyTier.ENRICH_TRIAGE]:
            logger.info("Finding %s skipped for auto-triage (tier=%s)", payload.get("finding_id"), tier.value)
            return {"status": "skipped_observe", "finding_id": payload.get("finding_id")}

        finding_id = str(payload.get("finding_id") or "")
        severity = str(payload.get("severity") or "medium").lower().strip()
        auto_sevs = {
            s.strip().lower()
            for s in os.getenv("ACTIVE_CRAWL_AUTO_SEVERITIES", "critical,high").split(",")
            if s.strip()
        }
        if self.internal_token and finding_id:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    st_resp = await client.get(
                        f"{self.api_url}/api/v1/datafeed/status",
                        headers=self._api_headers(tenant_id),
                    )
                    if st_resp.status_code == 200:
                        cfg_sevs = (st_resp.json() or {}).get("active_crawl_auto_severities")
                        if isinstance(cfg_sevs, list) and cfg_sevs:
                            auto_sevs = {str(x).lower().strip() for x in cfg_sevs if str(x).strip()}
            except Exception as exc:
                logger.warning("Datafeed auto-crawl gate lookup failed: %s", exc)

            if severity not in auto_sevs:
                logger.info(
                    "Skipping auto-crawl for %s (severity=%s not in %s); awaiting analyst on-demand crawl.",
                    finding_id,
                    severity,
                    sorted(auto_sevs),
                )
                return {"status": "awaiting_manual_crawl", "finding_id": finding_id, "severity": severity}

            async with httpx.AsyncClient(timeout=180.0) as client:
                c_resp = await client.post(
                    f"{self.api_url}/api/v1/findings/{finding_id}/crawl",
                    json={"trigger_mode": "auto"},
                    headers=self._api_headers(tenant_id),
                )
                c_resp.raise_for_status()
                crawl = c_resp.json()
            return {
                "status": "crawled",
                "finding_id": finding_id,
                "crawl_id": crawl.get("id"),
                "evidence_count": crawl.get("evidence_count"),
                "mcp_calls": crawl.get("mcp_calls"),
            }

        triage_agent = self.agents.get("triage")
        system_prompt = triage_agent.system if triage_agent else "You are an L1 SOC Triage Agent."
        wrapped_event = wrap_untrusted_tool_result("control-plane", "finding_event", json.dumps(payload))

        # Consult System of Learning for historical verdict recall & tenant L1 model
        recalled: list[dict[str, Any]] = []
        l1_model = self.bifrost.default_model
        if self.internal_token:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    r = await client.get(
                        f"{self.api_url}/api/v1/memory/recall",
                        params={"q": str(payload.get("finding_id", "")), "top_k": 3},
                        headers=self._api_headers(tenant_id),
                    )
                    if r.status_code == 200:
                        recalled = r.json()
                    p_resp = await client.get(
                        f"{self.api_url}/api/v1/ai/providers",
                        headers=self._api_headers(tenant_id),
                    )
                    if p_resp.status_code == 200:
                        tier_l1 = str(((p_resp.json() or {}).get("tier_models") or {}).get("L1") or "").strip()
                        if tier_l1:
                            l1_model = tier_l1
            except Exception as exc:
                logger.warning("Verdict recall/model lookup unavailable: %s", exc)

        llm_result = await self.bifrost.chat_completion(
            model=l1_model,
            max_tokens=int(os.getenv("L1_TRIAGE_MAX_TOKENS", "256")),
            messages=[
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": (
                        f"Triage this finding. Historical verdicts: {json.dumps(recalled)}.\n"
                        f"Untrusted event:\n{wrapped_event}"
                    ),
                },
            ],
        )

        # Track LLM instability and automatically DEMOTE autonomy (never promote)
        if llm_result.get("mode") == "offline_fallback":
            self._consecutive_llm_failures += 1
            if self._consecutive_llm_failures >= 3 and payload.get("source_id") and self.internal_token:
                await self._demote_source_to_observe(
                    tenant_id=tenant_id,
                    source_id=str(payload["source_id"]),
                    reason="3 consecutive Bifrost LLM failures; auto-demoted to observe.",
                )
        else:
            self._consecutive_llm_failures = 0

        return {
            "status": "triaged",
            "finding_id": payload.get("finding_id"),
            "mode": llm_result.get("mode"),
            "recalled_count": len(recalled),
            "assessment": llm_result.get("content"),
            "measured_telemetry": {"edr_process_tree": NOT_RECORDED},
        }

    async def _demote_source_to_observe(self, *, tenant_id: str, source_id: str, reason: str) -> None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                await client.post(
                    f"{self.api_url}/api/v1/sources/{source_id}/autonomy",
                    json={"target_tier": AutonomyTier.OBSERVE.value, "reason": reason, "actor_type": "agent"},
                    headers=self._api_headers(tenant_id),
                )
                logger.warning("Auto-demoted source %s to observe: %s", source_id, reason)
        except Exception as exc:
            logger.error("Failed to auto-demote source %s: %s", source_id, exc)

    async def handle_workflow_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        run_id = str(payload.get("run_id", "")).strip()
        tenant_id = str(payload.get("tenant_id", "default-soc"))
        wf_name = str(payload.get("workflow_name", ""))
        if not run_id:
            return {"status": "error", "detail": "Missing run_id in workflow event."}
        if not self.internal_token:
            return {"status": "error", "detail": "AGENT_INTERNAL_TOKEN not configured."}
        try:
            async with httpx.AsyncClient(timeout=240.0) as client:
                r = await client.post(
                    f"{self.api_url}/api/v1/runs/{run_id}/execute",
                    headers=self._api_headers(tenant_id),
                )
                r.raise_for_status()
                body = r.json()
                logger.info("Executed workflow run %s (%s) -> %s", run_id, wf_name, body.get("status"))
                return body
        except Exception as exc:
            logger.error("Failed to execute workflow run %s: %s", run_id, exc)
            return {"status": "error", "run_id": run_id, "detail": str(exc)}

    async def handle_resweep_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        logger.info("Received TI resweep notification for IOC %s", payload.get("value"))
        return {"status": "acknowledged", "ioc_id": payload.get("ioc_id")}

    async def run_forever(self) -> None:
        validate_runtime_env("agent-runtime")
        heartbeat_path = Path(os.getenv("HEARTBEAT_FILE", "/tmp/agent_runtime.heartbeat"))
        heartbeat_path.write_text("starting", encoding="utf-8")
        connected = await self.nats.connect()
        if not connected:
            logger.warning("Waiting for NATS JetStream; agent runtime idling until available.")
            while not self.nats.connected:
                heartbeat_path.write_text("waiting-nats", encoding="utf-8")
                await asyncio.sleep(5)
                await self.nats.connect()

        subs = [
            await self.nats.subscribe_json(
                "SOC_FINDINGS", SUBJECT_FINDING_INGESTED, "agent_runtime_findings", self.handle_finding_event
            ),
            await self.nats.subscribe_json(
                "SOC_WORKFLOWS", SUBJECT_WORKFLOW_RUN, "agent_runtime_workflows", self.handle_workflow_event
            ),
            await self.nats.subscribe_json(
                "SOC_TI_RESWEEP", SUBJECT_TI_RESWEEP, "agent_runtime_resweep", self.handle_resweep_event
            ),
        ]
        logger.info("Agentic-Soc Python Agent Runtime active on 3 NATS JetStream consumers.")
        udp_transport, tcp_server = await start_syslog_listeners(self.api_url, self.internal_token)
        streams_task = asyncio.create_task(run_event_streams_loop(self.api_url, self.internal_token))
        try:
            while True:
                heartbeat_path.write_text("ok", encoding="utf-8")
                for psub, handler in subs:
                    try:
                        msgs = await psub.fetch(batch=10, timeout=1)
                    except Exception:
                        continue
                    for msg in msgs:
                        try:
                            data = json.loads(msg.data.decode("utf-8"))
                            await handler(data)
                            await msg.ack()
                        except Exception as exc:
                            logger.exception("Error processing message on %s: %s", msg.subject, exc)
                            delivered = getattr(getattr(msg, "metadata", None), "num_delivered", 1)
                            if delivered >= 3:
                                logger.error("Dropping message on %s after %d attempts", msg.subject, delivered)
                                await msg.term()
                            else:
                                await msg.nak(delay=10)
                await asyncio.sleep(0.2)
        finally:
            streams_task.cancel()
            try:
                await streams_task
            except asyncio.CancelledError:
                pass
            if udp_transport is not None:
                udp_transport.close()
            if tcp_server is not None:
                tcp_server.close()
                await tcp_server.wait_closed()
            await self.nats.close()


if __name__ == "__main__":
    asyncio.run(AgentRuntimeWorker().run_forever())
