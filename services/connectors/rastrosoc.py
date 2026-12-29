"""First-class RastroSOC (/home/aiadmin/SIEM) connector & payload normalizer."""

from __future__ import annotations

from typing import Any

import httpx

from packages.shared.schemas import FindingCreate, Severity


def _map_severity(raw: Any) -> Severity:
    s = str(raw or "medium").lower().strip()
    if s in {"crit", "critical", "sev1", "p1"}:
        return Severity.CRITICAL
    if s in {"high", "sev2", "p2"}:
        return Severity.HIGH
    if s in {"low", "sev4", "p4"}:
        return Severity.LOW
    if s in {"info", "informational", "sev5"}:
        return Severity.INFO
    return Severity.MEDIUM


def normalize_rastrosoc_record(
    record: dict[str, Any],
    source_id: str,
    tenant_id: str = "default-soc",
) -> FindingCreate:
    """Normalize a RastroSOC advisory, alert, or correlated incident into a canonical FindingCreate."""
    title = str(
        record.get("title")
        or record.get("rule_name")
        or record.get("name")
        or record.get("summary")
        or "RastroSOC Alert"
    )[:500]
    description = str(record.get("description") or record.get("details") or record.get("message") or "")
    mitre = record.get("mitre_techniques") or record.get("mitre") or []
    if isinstance(mitre, str):
        mitre = [m.strip() for m in mitre.split(",") if m.strip()]
    iocs = record.get("iocs") or []
    if isinstance(iocs, str):
        iocs = [i.strip() for i in iocs.split(",") if i.strip()]
    ext_id = record.get("id") or record.get("incident_id") or record.get("alert_id")
    return FindingCreate(
        tenant_id=tenant_id,
        source_id=source_id,
        external_id=str(ext_id) if ext_id is not None else None,
        title=title,
        description=description,
        severity=_map_severity(record.get("severity") or record.get("sev")),
        entity_host=str(record.get("hostname") or record.get("host") or record.get("agent_name") or ""),
        entity_ip=str(
            record.get("src_ip") or record.get("ip") or record.get("entity_ip") or record.get("dst_ip") or ""
        ),
        entity_user=str(record.get("user") or record.get("username") or record.get("actor") or ""),
        mitre_techniques=[str(m) for m in mitre],
        iocs=[str(i) for i in iocs],
        raw_payload=record,
    )


class RastroSocConnector:
    """HTTP adapter targeting RastroSOC's /rastro-api/* endpoints."""

    def __init__(self, base_url: str, api_token: str | None = None, verify_tls: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.verify_tls = verify_tls

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        return headers

    async def pull_findings(
        self,
        source_id: str,
        tenant_id: str = "default-soc",
    ) -> list[FindingCreate]:
        if not self.base_url:
            raise ValueError("RastroSOC base_url is required")
        collected: list[FindingCreate] = []
        async with httpx.AsyncClient(timeout=20.0, verify=self.verify_tls, follow_redirects=False) as client:
            for endpoint in ("/rastro-api/advisories", "/rastro-api/correlations/incidents"):
                resp = await client.get(f"{self.base_url}{endpoint}", headers=self._headers())
                resp.raise_for_status()
                body = resp.json()
                rows = body if isinstance(body, list) else body.get("items") or body.get("incidents") or body.get("advisories") or []
                for row in rows:
                    if isinstance(row, dict):
                        collected.append(normalize_rastrosoc_record(row, source_id=source_id, tenant_id=tenant_id))
        return collected

    async def list_edr_agents(self) -> list[dict[str, Any]]:
        if not self.base_url:
            return []
        async with httpx.AsyncClient(timeout=15.0, verify=self.verify_tls, follow_redirects=False) as client:
            resp = await client.get(f"{self.base_url}/rastro-api/edr/agents", headers=self._headers())
            resp.raise_for_status()
            body = resp.json()
            return body if isinstance(body, list) else body.get("agents") or body.get("items") or []

    async def execute_approved_action(
        self,
        action_type: str,
        parameters: dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Execute an already-approved action against RastroSOC. Never called directly by agents."""
        if not self.base_url:
            return {"status": "dry_run", "note": "RastroSOC base_url not configured"}
        headers = self._headers()
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        async with httpx.AsyncClient(timeout=20.0, verify=self.verify_tls, follow_redirects=False) as client:
            if action_type == "isolate_host":
                agent_id = parameters.get("agent_id") or parameters.get("target")
                if not agent_id:
                    raise ValueError("isolate_host requires parameters.agent_id or parameters.target")
                resp = await client.post(
                    f"{self.base_url}/rastro-api/edr/agents/{agent_id}/isolate",
                    json={"reason": parameters.get("reason", "Approved in Agentic-Soc")},
                    headers=headers,
                )
                resp.raise_for_status()
                return resp.json()
            if action_type == "rtr_exec":
                resp = await client.post(
                    f"{self.base_url}/rastro-api/rtr/exec",
                    json=parameters,
                    headers=headers,
                )
                resp.raise_for_status()
                return resp.json()
            if action_type in {"block_ip", "disable_user", "create_ticket"}:
                resp = await client.post(
                    f"{self.base_url}/rastro-api/actions/{action_type}",
                    json=parameters,
                    headers=headers,
                )
                resp.raise_for_status()
                return resp.json()
            return {"status": "queued_external", "action_type": action_type, "parameters": parameters}
