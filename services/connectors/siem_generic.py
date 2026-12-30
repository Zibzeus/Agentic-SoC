"""SIEM-agnostic connector, multi-format normalizer (OCSF/ECS/Wazuh/Splunk/Generic), and webhook HMAC."""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

import httpx

from packages.shared.schemas import FindingCreate, Severity

SUPPORTED_FORMATS = frozenset({"auto", "ocsf", "ecs", "wazuh", "splunk", "crowdstrike", "extrahop", "generic"})


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _nested_get(data: dict[str, Any], *path: str) -> Any:
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _map_severity(raw: Any, *, fmt: str = "generic") -> Severity:
    if raw is None:
        return Severity.MEDIUM
    if isinstance(raw, (int, float)) or (isinstance(raw, str) and raw.strip().isdigit()):
        num = int(float(raw))
        if fmt == "ocsf":
            if num >= 5:
                return Severity.CRITICAL
            if num == 4:
                return Severity.HIGH
            if num == 3:
                return Severity.MEDIUM
            if num == 2:
                return Severity.LOW
            return Severity.INFO
        if fmt == "wazuh":
            if num >= 12:
                return Severity.CRITICAL
            if num >= 8:
                return Severity.HIGH
            if num >= 5:
                return Severity.MEDIUM
            if num >= 3:
                return Severity.LOW
            return Severity.INFO
        if fmt == "crowdstrike":
            if num >= 80:
                return Severity.CRITICAL
            if num >= 60:
                return Severity.HIGH
            if num >= 40:
                return Severity.MEDIUM
            if num >= 20:
                return Severity.LOW
            return Severity.INFO
        if fmt == "extrahop":
            if num >= 80:
                return Severity.CRITICAL
            if num >= 60:
                return Severity.HIGH
            if num >= 35:
                return Severity.MEDIUM
            if num >= 15:
                return Severity.LOW
            return Severity.INFO
        if fmt == "ecs":
            if num >= 90:
                return Severity.CRITICAL
            if num >= 70:
                return Severity.HIGH
            if num >= 40:
                return Severity.MEDIUM
            if num >= 20:
                return Severity.LOW
            return Severity.INFO
    s = str(raw).lower().strip()
    if s in {"crit", "critical", "fatal", "sev1", "p1", "emergency"}:
        return Severity.CRITICAL
    if s in {"high", "error", "sev2", "p2", "major"}:
        return Severity.HIGH
    if s in {"low", "minor", "sev4", "p4", "notice"}:
        return Severity.LOW
    if s in {"info", "informational", "sev5", "unknown", "debug"}:
        return Severity.INFO
    return Severity.MEDIUM


def detect_payload_format(record: dict[str, Any]) -> str:
    """Auto-detect incoming SIEM telemetry schema."""
    if (
        isinstance(record.get("metadata"), dict)
        and isinstance(record.get("event"), dict)
        and record["metadata"].get("eventType")
    ):
        return "crowdstrike"
    if "detection_id" in record and (
        "offender" in record
        or "victim" in record
        or "offenders" in record
        or "victims" in record
        or "risk_score" in record
        or isinstance(record.get("categories"), list)
        or "link" in record
    ):
        return "extrahop"
    if "class_uid" in record or ("category_uid" in record and "severity_id" in record):
        return "ocsf"
    if (
        isinstance(record.get("rule"), dict)
        and "level" in record["rule"]
        and ("agent" in record or "manager" in record)
    ):
        return "wazuh"
    if isinstance(record.get("ecs"), dict) or (
        isinstance(record.get("event"), dict)
        and (
            isinstance(record.get("host"), dict)
            or isinstance(record.get("source"), dict)
            or isinstance(record.get("rule"), dict)
        )
    ):
        return "ecs"
    if "composite_id" in record or "detection_id" in record or (
        isinstance(record.get("behaviors"), list) and isinstance(record.get("device"), dict)
    ):
        return "crowdstrike"
    if "risk_score" in record and (
        isinstance(record.get("participants"), list)
        or isinstance(record.get("categories"), list)
        or "mitre_tactics" in record
        or "mitre_techniques" in record
    ):
        return "extrahop"
    if any(k in record for k in ("search_name", "sourcetype", "sid")) or (
        "urgency" in record and ("dest" in record or "src" in record)
    ):
        return "splunk"
    return "generic"


def normalize_siem_record(
    record: dict[str, Any],
    *,
    source_id: str,
    tenant_id: str = "default-soc",
    payload_format: str = "auto",
) -> tuple[FindingCreate, str]:
    """Normalize OCSF, Elastic ECS, Wazuh, Splunk HEC, or Generic JSON into a FindingCreate."""
    fmt = payload_format.lower().strip()
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported payload format '{payload_format}'. Expected one of {sorted(SUPPORTED_FORMATS)}.")
    detected = detect_payload_format(record) if fmt == "auto" else fmt

    if detected == "ocsf":
        attacks = record.get("attacks") or []
        mitre = [
            str(_nested_get(a, "technique", "uid"))
            for a in attacks
            if isinstance(a, dict) and _nested_get(a, "technique", "uid")
        ]
        observables = record.get("observables") or []
        iocs = [
            str(o.get("value"))
            for o in observables
            if isinstance(o, dict) and o.get("value")
        ]
        ext_id = record.get("uid") or _nested_get(record, "finding_info", "uid") or record.get("id")
        title = str(
            _nested_get(record, "finding_info", "title")
            or record.get("activity_name")
            or record.get("class_name")
            or "OCSF Security Finding"
        )[:500]
        description = str(
            _nested_get(record, "finding_info", "desc")
            or record.get("message")
            or record.get("status_detail")
            or ""
        )
        severity = _map_severity(record.get("severity_id") or record.get("severity"), fmt="ocsf")
        host = str(_nested_get(record, "device", "hostname") or _nested_get(record, "device", "name") or "")
        ip = str(
            _nested_get(record, "src_endpoint", "ip")
            or _nested_get(record, "device", "ip")
            or _nested_get(record, "dst_endpoint", "ip")
            or ""
        )
        user = str(_nested_get(record, "actor", "user", "name") or "")

    elif detected == "wazuh":
        ext_id = record.get("id") or _nested_get(record, "rule", "id")
        title = str(_nested_get(record, "rule", "description") or "Wazuh Security Alert")[:500]
        description = str(record.get("full_log") or _nested_get(record, "rule", "description") or "")
        severity = _map_severity(_nested_get(record, "rule", "level"), fmt="wazuh")
        host = str(_nested_get(record, "agent", "name") or _nested_get(record, "manager", "name") or "")
        ip = str(
            _nested_get(record, "data", "srcip")
            or _nested_get(record, "data", "src_ip")
            or _nested_get(record, "agent", "ip")
            or ""
        )
        user = str(
            _nested_get(record, "data", "srcuser")
            or _nested_get(record, "data", "dstuser")
            or _nested_get(record, "data", "win", "eventdata", "targetUserName")
            or ""
        )
        mitre = _as_list(_nested_get(record, "rule", "mitre", "id"))
        iocs = _as_list(_nested_get(record, "data", "dstip") or _nested_get(record, "data", "url"))

    elif detected == "ecs":
        ext_id = _nested_get(record, "event", "id") or record.get("id") or record.get("_id")
        title = str(
            _nested_get(record, "rule", "name")
            or _nested_get(record, "event", "action")
            or record.get("message")
            or "Elastic ECS Alert"
        )[:500]
        description = str(
            record.get("message")
            or _nested_get(record, "rule", "description")
            or _nested_get(record, "event", "reason")
            or ""
        )
        severity = _map_severity(
            _nested_get(record, "event", "severity") or _nested_get(record, "rule", "severity"),
            fmt="ecs",
        )
        host = str(_nested_get(record, "host", "name") or _nested_get(record, "host", "hostname") or "")
        ip = str(
            _nested_get(record, "source", "ip")
            or _nested_get(record, "destination", "ip")
            or _nested_get(record, "client", "ip")
            or ""
        )
        user = str(_nested_get(record, "user", "name") or _nested_get(record, "source", "user", "name") or "")
        mitre = _as_list(
            _nested_get(record, "threat", "technique", "id")
            or _nested_get(record, "rule", "threat", "technique", "id")
        )
        iocs = _as_list(
            _nested_get(record, "threat", "indicator", "ip")
            or _nested_get(record, "threat", "indicator", "url", "full")
            or _nested_get(record, "file", "hash", "sha256")
        )

    elif detected == "splunk":
        evt = record.get("event") if isinstance(record.get("event"), dict) else record
        ext_id = record.get("sid") or evt.get("event_id") or evt.get("id") or record.get("id")
        title = str(
            record.get("search_name")
            or evt.get("signature")
            or evt.get("title")
            or evt.get("rule_name")
            or "Splunk Notable Event"
        )[:500]
        description = str(evt.get("description") or evt.get("message") or evt.get("_raw") or record.get("message") or "")
        severity = _map_severity(
            record.get("urgency") or record.get("severity") or evt.get("severity") or evt.get("urgency"),
            fmt="splunk",
        )
        host = str(evt.get("dest") or evt.get("host") or record.get("host") or "")
        ip = str(evt.get("src") or evt.get("src_ip") or evt.get("dest_ip") or "")
        user = str(evt.get("user") or evt.get("src_user") or evt.get("actor") or "")
        mitre = _as_list(evt.get("mitre_techniques") or evt.get("annotations", {}).get("mitre_attack") or record.get("mitre_techniques"))
        iocs = _as_list(evt.get("iocs") or evt.get("ioc") or record.get("iocs"))

    elif detected == "crowdstrike":
        meta = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
        evt = (
            record.get("event")
            if meta.get("eventType") and isinstance(record.get("event"), dict)
            else record
        )
        behaviors = evt.get("behaviors") if isinstance(evt.get("behaviors"), list) else []
        b0 = behaviors[0] if behaviors and isinstance(behaviors[0], dict) else {}
        device = evt.get("device") if isinstance(evt.get("device"), dict) else {}
        ext_id = (
            evt.get("composite_id")
            or evt.get("detection_id")
            or evt.get("DetectId")
            or evt.get("id")
            or meta.get("offset")
        )
        title = str(
            evt.get("name")
            or evt.get("display_name")
            or evt.get("DetectName")
            or evt.get("DisplayName")
            or b0.get("display_name")
            or b0.get("scenario")
            or b0.get("tactic")
            or meta.get("eventType")
            or "CrowdStrike Falcon Detection"
        )[:500]
        description = str(
            evt.get("description")
            or evt.get("DetectDescription")
            or evt.get("Description")
            or b0.get("description")
            or evt.get("cmdline")
            or evt.get("CommandLine")
            or b0.get("cmdline")
            or ""
        )
        severity = _map_severity(
            evt.get("severity")
            or evt.get("max_severity")
            or evt.get("Severity")
            or evt.get("SeverityName")
            or b0.get("severity")
            or evt.get("severity_name"),
            fmt="crowdstrike",
        )
        host = str(
            device.get("hostname")
            or evt.get("hostname")
            or evt.get("host_name")
            or evt.get("ComputerName")
            or ""
        )
        ip = str(
            device.get("local_ip")
            or device.get("external_ip")
            or evt.get("local_ip")
            or evt.get("external_ip")
            or evt.get("LocalIP")
            or evt.get("ExternalIP")
            or ""
        )
        user = str(
            evt.get("user_name")
            or evt.get("UserName")
            or b0.get("user_name")
            or device.get("last_logged_in_user")
            or ""
        )
        mitre_items: list[str] = []
        for raw_m in (evt.get("technique_id"), evt.get("TechniqueId"), b0.get("technique_id")):
            mitre_items.extend(_as_list(raw_m))
        for beh in behaviors:
            if isinstance(beh, dict) and beh.get("technique_id"):
                mitre_items.extend(_as_list(beh.get("technique_id")))
        mitre = list(dict.fromkeys(mitre_items))
        ioc_items: list[str] = []
        for raw_i in (
            evt.get("ioc_value"),
            evt.get("IOCValue"),
            evt.get("sha256"),
            evt.get("SHA256String"),
            b0.get("ioc_value"),
            b0.get("sha256"),
        ):
            ioc_items.extend(_as_list(raw_i))
        for beh in behaviors:
            if isinstance(beh, dict):
                ioc_items.extend(_as_list(beh.get("ioc_value")))
                ioc_items.extend(_as_list(beh.get("sha256")))
        iocs = list(dict.fromkeys(ioc_items))

    elif detected == "extrahop":
        participants = record.get("participants") if isinstance(record.get("participants"), list) else []
        ext_id = record.get("id") or record.get("detection_id")
        categories = _as_list(record.get("categories"))
        title = str(
            record.get("title")
            or record.get("type")
            or (f"ExtraHop: {', '.join(categories[:2])}" if categories else "ExtraHop Reveal(x) Detection")
        )[:500]
        desc_parts = [str(record.get("description") or "").strip()]
        if record.get("link"):
            desc_parts.append(f"Link: {record['link']}")
        description = "\n".join(p for p in desc_parts if p)
        severity = _map_severity(record.get("risk_score") or record.get("severity"), fmt="extrahop")
        host = ""
        ip = ""
        ioc_items = []
        for role_pref in ("offender", "victim", ""):
            for p in participants:
                if not isinstance(p, dict):
                    continue
                if role_pref and p.get("role") != role_pref:
                    continue
                val = str(p.get("object_value") or p.get("ipaddr") or "").strip()
                hostname = str(p.get("hostname") or p.get("name") or "").strip()
                if not host and hostname:
                    host = hostname
                if not ip and val:
                    ip = val
                if p.get("role") == "offender" and val:
                    ioc_items.append(val)
        # ExtraHop Notification Webhook format: offender / victim / offenders / victims fields.
        for field_name in ("offender", "offenders", "victim", "victims"):
            raw_ent = record.get(field_name)
            entries = raw_ent if isinstance(raw_ent, list) else ([raw_ent] if raw_ent is not None else [])
            for ent in entries:
                if isinstance(ent, dict):
                    val = str(ent.get("object_value") or ent.get("ipaddr") or ent.get("ip") or "").strip()
                    hostname = str(ent.get("hostname") or ent.get("name") or "").strip()
                else:
                    raw_s = str(ent).strip()
                    val = raw_s
                    hostname = ""
                if not host and hostname:
                    host = hostname
                if not ip and val:
                    ip = val
                if field_name.startswith("offender") and val:
                    ioc_items.append(val)
        user = str(record.get("user") or "")
        mitre_raw: list[str] = []
        for key in ("mitre_techniques", "mitre_tactics"):
            for entry in record.get(key) or []:
                if isinstance(entry, dict) and entry.get("id"):
                    mitre_raw.append(str(entry["id"]).strip())
                elif isinstance(entry, str) and entry.strip():
                    mitre_raw.append(entry.strip())
        mitre = list(dict.fromkeys(mitre_raw))
        iocs = list(dict.fromkeys(ioc_items))

    else:
        ext_id = record.get("external_id") or record.get("id") or record.get("incident_id") or record.get("alert_id")
        title = str(
            record.get("title")
            or record.get("rule_name")
            or record.get("alert")
            or record.get("name")
            or record.get("summary")
            or "SIEM Alert"
        )[:500]
        description = str(record.get("description") or record.get("details") or record.get("message") or "")
        severity = _map_severity(record.get("severity") or record.get("sev"), fmt="generic")
        host = str(record.get("entity_host") or record.get("hostname") or record.get("host") or record.get("agent_name") or "")
        ip = str(
            record.get("entity_ip")
            or record.get("src_ip")
            or record.get("ip")
            or record.get("dst_ip")
            or ""
        )
        user = str(record.get("entity_user") or record.get("user") or record.get("username") or record.get("actor") or "")
        mitre = _as_list(record.get("mitre_techniques") or record.get("mitre"))
        iocs = _as_list(record.get("iocs"))

    finding = FindingCreate(
        tenant_id=tenant_id,
        source_id=source_id,
        external_id=str(ext_id) if ext_id is not None else None,
        title=title,
        description=description,
        severity=severity,
        entity_host=host,
        entity_ip=ip,
        entity_user=user,
        mitre_techniques=mitre,
        iocs=iocs,
        raw_payload=record,
    )
    return finding, detected


def verify_webhook_hmac(
    raw_body: bytes,
    secret: str,
    signature_header: str,
    timestamp_header: str | None,
    *,
    max_skew_seconds: int = 300,
) -> None:
    """Verify X-Webhook-Signature (sha256=<hex>) and X-Webhook-Timestamp anti-replay window."""
    if not secret:
        raise ValueError("Webhook HMAC secret is not configured.")
    if not signature_header or not signature_header.lower().startswith("sha256="):
        raise ValueError("Missing or malformed X-Webhook-Signature header (expected 'sha256=<hex>').")
    if not timestamp_header:
        raise ValueError("Webhook timestamp missing, invalid, or outside replay window.")
    try:
        ts = int(timestamp_header.strip())
    except ValueError as exc:
        raise ValueError("Webhook timestamp missing, invalid, or outside replay window.") from exc
    if abs(int(time.time()) - ts) > max_skew_seconds:
        raise ValueError("Webhook timestamp missing, invalid, or outside replay window.")

    provided = signature_header.split("=", 1)[1].strip().lower()
    signing_input = f"{ts}.".encode() + raw_body
    expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided, expected):
        raise ValueError("Invalid webhook HMAC-SHA256 signature.")


class GenericSiemConnector:
    """Configurable REST/JSON connector for any SIEM, SOAR, or EDR platform."""

    def __init__(
        self,
        base_url: str,
        api_token: str | None = None,
        verify_tls: bool = True,
        pull_paths: tuple[str, ...] = ("/api/v1/alerts", "/api/v1/incidents"),
        agents_path: str = "/api/v1/agents",
        action_endpoints: dict[str, str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.verify_tls = verify_tls
        self.pull_paths = pull_paths
        self.agents_path = agents_path
        self.action_endpoints = action_endpoints or {}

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
            raise ValueError("SIEM base_url is required")
        collected: list[FindingCreate] = []
        async with httpx.AsyncClient(timeout=20.0, verify=self.verify_tls, follow_redirects=False) as client:
            for endpoint in self.pull_paths:
                path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
                resp = await client.get(f"{self.base_url}{path}", headers=self._headers())
                resp.raise_for_status()
                body = resp.json()
                rows = (
                    body
                    if isinstance(body, list)
                    else body.get("items") or body.get("alerts") or body.get("incidents") or body.get("results") or []
                )
                for row in rows:
                    if isinstance(row, dict):
                        finding, _ = normalize_siem_record(row, source_id=source_id, tenant_id=tenant_id)
                        collected.append(finding)
        return collected

    async def list_agents(self) -> list[dict[str, Any]]:
        if not self.base_url:
            return []
        path = self.agents_path if self.agents_path.startswith("/") else f"/{self.agents_path}"
        async with httpx.AsyncClient(timeout=15.0, verify=self.verify_tls, follow_redirects=False) as client:
            resp = await client.get(f"{self.base_url}{path}", headers=self._headers())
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
        """Execute a quorum-approved containment action. Never called directly by agents."""
        if not self.base_url:
            return {"status": "dry_run", "note": "SIEM base_url not configured"}
        headers = self._headers()
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        endpoint = self.action_endpoints.get(action_type, f"/api/v1/actions/{action_type}")
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        async with httpx.AsyncClient(timeout=20.0, verify=self.verify_tls, follow_redirects=False) as client:
            resp = await client.post(
                f"{self.base_url}{path}",
                json=parameters,
                headers=headers,
            )
            resp.raise_for_status()
            return resp.json()
