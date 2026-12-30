"""Native pull & containment adapters for CrowdStrike Falcon, ExtraHop Reveal(x), Wazuh, Elastic, OpenSearch, Splunk, Graylog, Sentinel, and Generic REST."""

from __future__ import annotations

import json
from typing import Any

import httpx

from packages.shared.schemas import FindingCreate
from services.api.core.stix_taxii import validate_ti_url
from services.connectors.siem_generic import GenericSiemConnector, normalize_siem_record

PULL_ADAPTER_IDS = frozenset(
    {
        "crowdstrike-api",
        "extrahop",
        "wazuh",
        "elastic-siem",
        "opensearch",
        "splunk-selfhosted",
        "graylog",
        "azure-sentinel",
        "generic-siem",
    }
)

CONTAINMENT_ADAPTER_IDS = frozenset(
    {
        "crowdstrike-api",
        "wazuh",
        "firewall-webhook",
        "generic-siem",
    }
)


def _base(config: dict[str, Any], *keys: str, default: str = "") -> str:
    for k in keys:
        val = str(config.get(k) or "").strip()
        if val:
            return val.rstrip("/")
    return default.rstrip("/")


def _verify_tls(config: dict[str, Any]) -> bool:
    raw = config.get("verify_tls", True)
    if isinstance(raw, bool):
        return raw
    return str(raw).lower() not in {"0", "false", "no"}


async def _crowdstrike_token(
    client: httpx.AsyncClient, base_url: str, config: dict[str, Any], secrets: dict[str, str]
) -> str:
    cid = str(secrets.get("client_id") or config.get("client_id") or "").strip()
    csec = (secrets.get("client_secret") or "").strip()
    if not cid or not csec:
        raise ValueError("CrowdStrike requires client_id and client_secret.")
    resp = await client.post(
        f"{base_url}/oauth2/token",
        data={"client_id": cid, "client_secret": csec},
        headers={"Accept": "application/json"},
    )
    resp.raise_for_status()
    tok = str((resp.json() or {}).get("access_token") or "")
    if not tok:
        raise ValueError("CrowdStrike OAuth2 response did not contain access_token.")
    return tok


async def _extrahop_headers(
    client: httpx.AsyncClient, base_url: str, config: dict[str, Any], secrets: dict[str, str]
) -> dict[str, str]:
    api_key = (secrets.get("api_key") or "").strip()
    if api_key:
        return {"Authorization": f"ExtraHop apikey={api_key}", "Accept": "application/json"}
    cid = str(secrets.get("client_id") or config.get("client_id") or "").strip()
    csec = (secrets.get("client_secret") or "").strip()
    if cid and csec:
        resp = await client.post(
            f"{base_url}/oauth2/token",
            data={"grant_type": "client_credentials"},
            auth=(cid, csec),
            headers={"Accept": "application/json"},
        )
        resp.raise_for_status()
        tok = str((resp.json() or {}).get("access_token") or "")
        if not tok:
            raise ValueError("ExtraHop OAuth2 response missing access_token.")
        return {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
    raise ValueError("ExtraHop requires either api_key or client_id + client_secret.")


async def _wazuh_jwt(
    client: httpx.AsyncClient, base_url: str, config: dict[str, Any], secrets: dict[str, str]
) -> str:
    user = str(config.get("username") or "").strip()
    pw = str(secrets.get("password") or "").strip()
    if not user or not pw:
        raise ValueError("Wazuh Manager requires username and password.")
    resp = await client.post(f"{base_url}/security/user/authenticate", auth=(user, pw))
    resp.raise_for_status()
    data = resp.json() or {}
    tok = str(((data.get("data") or {}).get("token")) or "")
    if not tok:
        raise ValueError("Wazuh authentication did not return a JWT token.")
    return tok


async def _entra_token(
    client: httpx.AsyncClient, config: dict[str, Any], secrets: dict[str, str]
) -> str:
    tok = (secrets.get("api_token") or "").strip()
    if tok:
        return tok
    tid = str(config.get("tenant_id") or "").strip()
    cid = str(config.get("client_id") or "").strip()
    csec = (secrets.get("client_secret") or "").strip()
    if not (tid and cid and csec):
        raise ValueError("Microsoft Sentinel requires api_token or tenant_id + client_id + client_secret.")
    url = validate_ti_url(f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token")
    resp = await client.post(
        url,
        data={
            "grant_type": "client_credentials",
            "client_id": cid,
            "client_secret": csec,
            "scope": "https://management.azure.com/.default",
        },
    )
    resp.raise_for_status()
    return str((resp.json() or {}).get("access_token") or "")


async def test_connector_connection(
    adapter_id: str,
    config: dict[str, Any],
    secrets: dict[str, str],
) -> tuple[bool, str]:
    """Perform a real, SSRF-safe authentication/connectivity check for a pull or containment adapter."""
    aid = adapter_id.lower().strip()
    verify = _verify_tls(config)
    base_url = _base(config, "base_url", "url")
    if aid == "crowdstrike-api" and not base_url:
        base_url = "https://api.crowdstrike.com"
    if not base_url:
        return False, "Missing base_url / url in integration configuration."
    validate_ti_url(base_url)

    try:
        async with httpx.AsyncClient(timeout=15.0, verify=verify, follow_redirects=False) as client:
            if aid == "crowdstrike-api":
                tok = await _crowdstrike_token(client, base_url, config, secrets)
                r = await client.get(
                    f"{base_url}/alerts/queries/alerts/v2",
                    params={"limit": 1},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                return (True, "CrowdStrike Falcon OAuth2 & Alerts API connected.") if r.status_code < 400 else (
                    False,
                    f"CrowdStrike returned HTTP {r.status_code}",
                )
            if aid == "extrahop":
                hdrs = await _extrahop_headers(client, base_url, config, secrets)
                r = await client.get(f"{base_url}/api/v1/extrahop", headers=hdrs)
                if r.status_code >= 400:
                    r = await client.post(
                        f"{base_url}/api/v1/detections/search", json={"limit": 1}, headers=hdrs
                    )
                return (True, "ExtraHop Reveal(x) API connected.") if r.status_code < 400 else (
                    False,
                    f"ExtraHop returned HTTP {r.status_code}",
                )
            if aid == "wazuh":
                indexer_url = _base(config, "indexer_url")
                if indexer_url:
                    validate_ti_url(indexer_url)
                    auth = (str(config.get("username") or ""), str(secrets.get("password") or ""))
                    r = await client.get(indexer_url, auth=auth if auth[0] else None)
                    return (r.status_code < 400, f"Wazuh Indexer HTTP {r.status_code}")
                tok = await _wazuh_jwt(client, base_url, config, secrets)
                r = await client.get(f"{base_url}/manager/info", headers={"Authorization": f"Bearer {tok}"})
                return (r.status_code < 400, f"Wazuh Manager API HTTP {r.status_code}")
            if aid in {"elastic-siem", "opensearch"}:
                hdrs = {"Accept": "application/json"}
                api_key = (secrets.get("api_key") or "").strip()
                auth = None
                if api_key:
                    hdrs["Authorization"] = f"ApiKey {api_key}"
                elif config.get("username") and secrets.get("password"):
                    auth = (str(config["username"]), str(secrets["password"]))
                r = await client.get(base_url, headers=hdrs, auth=auth)
                return (r.status_code < 400, f"{aid} HTTP {r.status_code}")
            if aid == "splunk-selfhosted":
                tok = (secrets.get("api_token") or "").strip()
                hdrs = {"Authorization": f"Bearer {tok}"} if tok else {}
                auth = None if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
                r = await client.get(
                    f"{base_url}/services/server/info",
                    params={"output_mode": "json"},
                    headers=hdrs,
                    auth=auth,
                )
                return (r.status_code < 400, f"Splunk REST HTTP {r.status_code}")
            if aid == "graylog":
                tok = (secrets.get("api_token") or "").strip()
                auth = (tok, "token") if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
                r = await client.get(f"{base_url}/api/system", auth=auth, headers={"Accept": "application/json"})
                return (r.status_code < 400, f"Graylog HTTP {r.status_code}")
            if aid == "azure-sentinel":
                tok = await _entra_token(client, config, secrets)
                r = await client.get(base_url, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"})
                return (r.status_code < 400, f"Microsoft Sentinel HTTP {r.status_code}")
            if aid == "firewall-webhook":
                hdrs = {"Accept": "application/json"}
                tok = (secrets.get("api_token") or "").strip()
                if tok:
                    hdrs["Authorization"] = f"Bearer {tok}"
                r = await client.get(base_url, headers=hdrs)
                return (r.status_code < 500, f"Containment webhook reachable (HTTP {r.status_code})")
            # generic-siem
            hdrs = {"Accept": "application/json"}
            tok = (secrets.get("api_token") or "").strip()
            if tok:
                hdrs["Authorization"] = f"Bearer {tok}"
            r = await client.get(base_url, headers=hdrs)
            return (r.status_code < 400, f"Generic SIEM HTTP {r.status_code}")
    except Exception as exc:
        return False, str(exc)[:220]


async def pull_connector_findings(
    adapter_id: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    *,
    source_id: str,
    tenant_id: str = "default-soc",
    limit: int = 50,
) -> list[FindingCreate]:
    """Pull real alerts/detections from an external SIEM, EDR, or NDR platform."""
    aid = adapter_id.lower().strip()
    cap = max(1, min(int(limit), 200))
    verify = _verify_tls(config)
    base_url = _base(config, "base_url", "url")
    if aid == "crowdstrike-api" and not base_url:
        base_url = "https://api.crowdstrike.com"
    if not base_url:
        raise ValueError(f"Adapter '{adapter_id}' requires base_url/url.")
    validate_ti_url(base_url)

    findings: list[FindingCreate] = []
    async with httpx.AsyncClient(timeout=25.0, verify=verify, follow_redirects=False) as client:
        if aid == "crowdstrike-api":
            tok = await _crowdstrike_token(client, base_url, config, secrets)
            hdrs = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
            q_resp = await client.get(
                f"{base_url}/alerts/queries/alerts/v2",
                params={"limit": cap, "sort": "timestamp|desc"},
                headers=hdrs,
            )
            if q_resp.status_code == 404:
                d_resp = await client.get(
                    f"{base_url}/detects/queries/detects/v1",
                    params={"limit": cap, "sort": "last_behavior|desc"},
                    headers=hdrs,
                )
                d_resp.raise_for_status()
                ids = list((d_resp.json() or {}).get("resources") or [])
                if not ids:
                    return []
                e_resp = await client.post(
                    f"{base_url}/detects/entities/summaries/GET/v1",
                    json={"ids": ids},
                    headers=hdrs,
                )
                e_resp.raise_for_status()
                records = list((e_resp.json() or {}).get("resources") or [])
            else:
                q_resp.raise_for_status()
                ids = list((q_resp.json() or {}).get("resources") or [])
                if not ids:
                    return []
                e_resp = await client.post(
                    f"{base_url}/alerts/entities/alerts/v2",
                    json={"composite_ids": ids},
                    headers=hdrs,
                )
                e_resp.raise_for_status()
                records = list((e_resp.json() or {}).get("resources") or [])
            for rec in records:
                if isinstance(rec, dict):
                    f, _ = normalize_siem_record(
                        rec, source_id=source_id, tenant_id=tenant_id, payload_format="crowdstrike"
                    )
                    findings.append(f)
            return findings

        if aid == "extrahop":
            hdrs = await _extrahop_headers(client, base_url, config, secrets)
            resp = await client.post(
                f"{base_url}/api/v1/detections/search",
                json={"limit": cap, "sort": [{"direction": "desc", "field": "update_time"}]},
                headers=hdrs,
            )
            resp.raise_for_status()
            body = resp.json()
            rows = body if isinstance(body, list) else (body.get("detections") or body.get("items") or [])
            for rec in rows:
                if isinstance(rec, dict):
                    f, _ = normalize_siem_record(
                        rec, source_id=source_id, tenant_id=tenant_id, payload_format="extrahop"
                    )
                    findings.append(f)
            return findings

        if aid == "wazuh":
            indexer_url = _base(config, "indexer_url")
            if indexer_url:
                validate_ti_url(indexer_url)
                index_name = str(config.get("index_pattern") or "wazuh-alerts-*").strip("/")
                auth = (str(config.get("username") or ""), str(secrets.get("password") or ""))
                resp = await client.post(
                    f"{indexer_url}/{index_name}/_search",
                    json={"size": cap, "sort": [{"@timestamp": {"order": "desc"}}]},
                    auth=auth if auth[0] else None,
                )
                resp.raise_for_status()
                hits = ((resp.json() or {}).get("hits") or {}).get("hits") or []
                for h in hits:
                    src = h.get("_source") if isinstance(h, dict) else None
                    if isinstance(src, dict):
                        src.setdefault("id", h.get("_id"))
                        f, _ = normalize_siem_record(
                            src, source_id=source_id, tenant_id=tenant_id, payload_format="wazuh"
                        )
                        findings.append(f)
                return findings
            tok = await _wazuh_jwt(client, base_url, config, secrets)
            resp = await client.get(
                f"{base_url}/alerts",
                params={"limit": cap},
                headers={"Authorization": f"Bearer {tok}"},
            )
            resp.raise_for_status()
            items = ((resp.json() or {}).get("data") or {}).get("affected_items") or []
            for rec in items:
                if isinstance(rec, dict):
                    f, _ = normalize_siem_record(
                        rec, source_id=source_id, tenant_id=tenant_id, payload_format="wazuh"
                    )
                    findings.append(f)
            return findings

        if aid in {"elastic-siem", "opensearch"}:
            default_idx = ".alerts-security.alerts-*" if aid == "elastic-siem" else "security-auditlog-*"
            index_name = str(config.get("index_pattern") or default_idx).strip("/")
            hdrs = {"Accept": "application/json"}
            api_key = (secrets.get("api_key") or "").strip()
            auth = None
            if api_key:
                hdrs["Authorization"] = f"ApiKey {api_key}"
            elif config.get("username") and secrets.get("password"):
                auth = (str(config["username"]), str(secrets["password"]))
            resp = await client.post(
                f"{base_url}/{index_name}/_search",
                json={"size": cap, "sort": [{"@timestamp": {"order": "desc"}}]},
                headers=hdrs,
                auth=auth,
            )
            resp.raise_for_status()
            hits = ((resp.json() or {}).get("hits") or {}).get("hits") or []
            for h in hits:
                src = h.get("_source") if isinstance(h, dict) else None
                if isinstance(src, dict):
                    src.setdefault("_id", h.get("_id"))
                    f, _ = normalize_siem_record(
                        src, source_id=source_id, tenant_id=tenant_id, payload_format="ecs"
                    )
                    findings.append(f)
            return findings

        if aid == "splunk-selfhosted":
            tok = (secrets.get("api_token") or "").strip()
            hdrs = {"Authorization": f"Bearer {tok}"} if tok else {}
            auth = None if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
            spl = str(config.get("spl_query") or f"search earliest=-24h | head {cap}").strip()
            resp = await client.post(
                f"{base_url}/services/search/jobs/export",
                data={"search": spl, "output_mode": "json"},
                headers=hdrs,
                auth=auth,
            )
            resp.raise_for_status()
            for line in resp.text.splitlines()[:cap]:
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed = json.loads(line)
                    rec = parsed.get("result") if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict) else parsed
                    if isinstance(rec, dict):
                        f, _ = normalize_siem_record(
                            rec, source_id=source_id, tenant_id=tenant_id, payload_format="splunk"
                        )
                        findings.append(f)
                except json.JSONDecodeError:
                    continue
            return findings

        if aid == "graylog":
            tok = (secrets.get("api_token") or "").strip()
            auth = (tok, "token") if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
            query = str(config.get("query") or "*").strip()
            resp = await client.get(
                f"{base_url}/api/search/universal/relative",
                params={"query": query, "range": int(config.get("range_seconds") or 86400), "limit": cap},
                auth=auth,
                headers={"Accept": "application/json"},
            )
            resp.raise_for_status()
            msgs = (resp.json() or {}).get("messages") or []
            for entry in msgs:
                m = entry.get("message") if isinstance(entry, dict) else None
                if isinstance(m, dict):
                    f, _ = normalize_siem_record(m, source_id=source_id, tenant_id=tenant_id, payload_format="auto")
                    findings.append(f)
            return findings

        if aid == "azure-sentinel":
            tok = await _entra_token(client, config, secrets)
            resp = await client.get(
                base_url,
                headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
            )
            resp.raise_for_status()
            body = resp.json() or {}
            rows = body.get("value") or body.get("incidents") or body.get("items") or (body if isinstance(body, list) else [])
            for rec in rows[:cap]:
                if isinstance(rec, dict):
                    props = rec.get("properties") if isinstance(rec.get("properties"), dict) else rec
                    props.setdefault("id", rec.get("name") or rec.get("id"))
                    f, _ = normalize_siem_record(props, source_id=source_id, tenant_id=tenant_id, payload_format="auto")
                    findings.append(f)
            return findings

    conn = GenericSiemConnector(
        base_url=base_url,
        api_token=secrets.get("api_token") or None,
        verify_tls=verify,
    )
    return await conn.pull_findings(source_id=source_id, tenant_id=tenant_id)


async def fetch_entity_evidence(
    adapter_id: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    *,
    entity_host: str = "",
    entity_ip: str = "",
    entity_user: str = "",
    external_id: str | None = None,
    iocs: list[str] | None = None,
) -> dict[str, Any]:
    """Read-only, entity-scoped evidence lookup for Stage 1 of the Active Evidence Crawler."""
    aid = adapter_id.lower().strip()
    verify = _verify_tls(config)
    base_url = _base(config, "base_url", "url")
    if aid == "crowdstrike-api" and not base_url:
        base_url = "https://api.crowdstrike.com"
    if not base_url:
        return {"adapter": aid, "ok": False, "items": [], "summary": "Missing base_url/url."}
    validate_ti_url(base_url)

    query_term = (entity_host or entity_ip or entity_user or "").strip()
    if not query_term and not external_id:
        return {"adapter": aid, "ok": True, "items": [], "summary": "No host, IP, user, or external_id to query."}

    items: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=12.0, verify=verify, follow_redirects=False) as client:
            if aid == "crowdstrike-api":
                tok = await _crowdstrike_token(client, base_url, config, secrets)
                hdrs = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
                if external_id:
                    ar = await client.post(
                        f"{base_url}/alerts/entities/alerts/v2",
                        json={"composite_ids": [external_id]},
                        headers=hdrs,
                    )
                    if ar.status_code < 400:
                        for res in (ar.json() or {}).get("resources") or []:
                            if isinstance(res, dict):
                                items.append({"kind": "alert_detail", "id": res.get("composite_id") or external_id, "name": res.get("name"), "severity": res.get("severity")})
                flt = f"hostname:'{entity_host}'" if entity_host else f"local_ip:'{entity_ip}'" if entity_ip else ""
                if flt:
                    qr = await client.get(f"{base_url}/devices/queries/devices/v1", params={"filter": flt, "limit": 5}, headers=hdrs)
                    if qr.status_code < 400:
                        dev_ids = list((qr.json() or {}).get("resources") or [])
                        if dev_ids:
                            dr = await client.post(f"{base_url}/devices/entities/devices/v2", json={"ids": dev_ids[:5]}, headers=hdrs)
                            if dr.status_code < 400:
                                for d in (dr.json() or {}).get("resources") or []:
                                    if isinstance(d, dict):
                                        items.append({"kind": "host", "device_id": d.get("device_id"), "hostname": d.get("hostname"), "os_version": d.get("os_version"), "status": d.get("status")})
                return {"adapter": aid, "ok": True, "items": items, "summary": f"CrowdStrike returned {len(items)} context item(s) for '{query_term or external_id}'."}

            if aid == "extrahop":
                hdrs = await _extrahop_headers(client, base_url, config, secrets)
                if external_id and str(external_id).isdigit():
                    dr = await client.get(f"{base_url}/api/v1/detections/{external_id}", headers=hdrs)
                    if dr.status_code < 400 and isinstance(dr.json(), dict):
                        d = dr.json()
                        items.append({"kind": "detection_detail", "id": d.get("id"), "title": d.get("title"), "risk_score": d.get("risk_score")})
                if entity_ip or entity_host:
                    field = "ipaddr" if entity_ip else "name"
                    val = entity_ip or entity_host
                    sr = await client.post(
                        f"{base_url}/api/v1/devices/search",
                        json={"limit": 5, "filter": {"field": field, "operator": "=", "operand": val}},
                        headers=hdrs,
                    )
                    if sr.status_code < 400 and isinstance(sr.json(), list):
                        for dev in sr.json()[:5]:
                            if isinstance(dev, dict):
                                items.append({"kind": "ndr_device", "id": dev.get("id"), "display_name": dev.get("display_name"), "ipaddr4": dev.get("ipaddr4")})
                return {"adapter": aid, "ok": True, "items": items, "summary": f"ExtraHop returned {len(items)} NDR item(s) for '{query_term or external_id}'."}

            if aid == "wazuh":
                indexer_url = _base(config, "indexer_url")
                if indexer_url:
                    validate_ti_url(indexer_url)
                    index_name = str(config.get("index_pattern") or "wazuh-alerts-*").strip("/")
                    auth = (str(config.get("username") or ""), str(secrets.get("password") or ""))
                    r = await client.post(
                        f"{indexer_url}/{index_name}/_search",
                        json={"size": 5, "query": {"query_string": {"query": f'"{query_term}"'}}},
                        auth=auth if auth[0] else None,
                    )
                    if r.status_code < 400:
                        for h in (((r.json() or {}).get("hits") or {}).get("hits") or [])[:5]:
                            if isinstance(h, dict):
                                items.append({"kind": "wazuh_alert", "id": h.get("_id"), "source": h.get("_source")})
                else:
                    tok = await _wazuh_jwt(client, base_url, config, secrets)
                    r = await client.get(f"{base_url}/agents", params={"search": query_term, "limit": 5}, headers={"Authorization": f"Bearer {tok}"})
                    if r.status_code < 400:
                        for a in (((r.json() or {}).get("data") or {}).get("affected_items") or [])[:5]:
                            if isinstance(a, dict):
                                items.append({"kind": "wazuh_agent", "id": a.get("id"), "name": a.get("name"), "status": a.get("status")})
                return {"adapter": aid, "ok": True, "items": items, "summary": f"Wazuh returned {len(items)} item(s) for '{query_term}'."}

            if aid in {"elastic-siem", "opensearch"}:
                default_idx = ".alerts-security.alerts-*" if aid == "elastic-siem" else "security-auditlog-*"
                index_name = str(config.get("index_pattern") or default_idx).strip("/")
                hdrs = {"Accept": "application/json"}
                api_key = (secrets.get("api_key") or "").strip()
                auth = None
                if api_key:
                    hdrs["Authorization"] = f"ApiKey {api_key}"
                elif config.get("username") and secrets.get("password"):
                    auth = (str(config["username"]), str(secrets["password"]))
                r = await client.post(
                    f"{base_url}/{index_name}/_search",
                    json={"size": 5, "query": {"query_string": {"query": f'"{query_term}"'}}},
                    headers=hdrs,
                    auth=auth,
                )
                if r.status_code < 400:
                    for h in (((r.json() or {}).get("hits") or {}).get("hits") or [])[:5]:
                        if isinstance(h, dict):
                            items.append({"kind": "siem_event", "id": h.get("_id")})
                return {"adapter": aid, "ok": r.status_code < 400, "items": items, "summary": f"{aid} matched {len(items)} event(s) for '{query_term}'."}

            if aid == "splunk-selfhosted":
                tok = (secrets.get("api_token") or "").strip()
                hdrs = {"Authorization": f"Bearer {tok}"} if tok else {}
                auth = None if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
                r = await client.post(
                    f"{base_url}/services/search/jobs/export",
                    data={"search": f'search "{query_term}" earliest=-24h | head 5', "output_mode": "json"},
                    headers=hdrs,
                    auth=auth,
                )
                if r.status_code < 400:
                    for line in r.text.splitlines()[:5]:
                        if line.strip():
                            items.append({"kind": "splunk_event", "raw": line.strip()[:220]})
                return {"adapter": aid, "ok": r.status_code < 400, "items": items, "summary": f"Splunk matched {len(items)} event(s) for '{query_term}'."}

            if aid == "graylog":
                tok = (secrets.get("api_token") or "").strip()
                auth = (tok, "token") if tok else (str(config.get("username") or ""), str(secrets.get("password") or ""))
                r = await client.get(
                    f"{base_url}/api/search/universal/relative",
                    params={"query": query_term, "range": 86400, "limit": 5},
                    auth=auth,
                    headers={"Accept": "application/json"},
                )
                if r.status_code < 400:
                    for entry in ((r.json() or {}).get("messages") or [])[:5]:
                        if isinstance(entry, dict):
                            items.append({"kind": "graylog_event", "message": entry.get("message")})
                return {"adapter": aid, "ok": r.status_code < 400, "items": items, "summary": f"Graylog matched {len(items)} event(s) for '{query_term}'."}

            hdrs = {"Accept": "application/json"}
            tok = (secrets.get("api_token") or "").strip()
            if tok:
                hdrs["Authorization"] = f"Bearer {tok}"
            r = await client.get(f"{base_url}/api/v1/alerts", params={"q": query_term}, headers=hdrs)
            if r.status_code < 400:
                body = r.json()
                rows = body if isinstance(body, list) else (body.get("items") or body.get("alerts") or [])
                for row in rows[:5]:
                    if isinstance(row, dict):
                        items.append({"kind": "siem_alert", "title": row.get("title") or row.get("name") or row.get("id")})
            return {"adapter": aid, "ok": r.status_code < 400, "items": items, "summary": f"{aid} returned {len(items)} context alert(s) for '{query_term}'."}
    except Exception as exc:
        return {"adapter": aid, "ok": False, "items": [], "summary": f"{aid} lookup error: {str(exc)[:180]}"}


async def execute_connector_containment(
    adapter_id: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    *,
    action_type: str,
    parameters: dict[str, Any],
    idempotency_key: str,
) -> dict[str, Any]:
    """Dispatch a 4-Eyes quorum-approved containment action via a configured Web UI integration."""
    aid = adapter_id.lower().strip()
    verify = _verify_tls(config)
    base_url = _base(config, "base_url", "url")
    if aid == "crowdstrike-api" and not base_url:
        base_url = "https://api.crowdstrike.com"
    if not base_url:
        raise ValueError(f"Containment adapter '{adapter_id}' requires base_url/url.")
    validate_ti_url(base_url)

    async with httpx.AsyncClient(timeout=20.0, verify=verify, follow_redirects=False) as client:
        if aid == "crowdstrike-api":
            tok = await _crowdstrike_token(client, base_url, config, secrets)
            action_name = "lift_containment" if action_type in {"unisolate_host", "lift_containment"} else "contain"
            dev_id = str(parameters.get("device_id") or parameters.get("agent_id") or parameters.get("host_id") or "").strip()
            ids = list(parameters.get("ids") or ([dev_id] if dev_id else []))
            if not ids:
                raise ValueError("CrowdStrike containment requires 'device_id' (or 'ids') parameter.")
            resp = await client.post(
                f"{base_url}/devices/entities/devices-actions/v2",
                params={"action_name": action_name},
                json={"ids": ids},
                headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": idempotency_key},
            )
            resp.raise_for_status()
            return resp.json() if resp.content else {"status": "ok", "action": action_name, "ids": ids}

        if aid == "wazuh":
            tok = await _wazuh_jwt(client, base_url, config, secrets)
            agent_id = str(parameters.get("agent_id") or parameters.get("device_id") or "000").strip()
            command = str(parameters.get("command") or action_type)
            args = list(parameters.get("arguments") or [])
            resp = await client.put(
                f"{base_url}/active-response",
                params={"agents_list": agent_id},
                json={"command": command, "arguments": args},
                headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": idempotency_key},
            )
            resp.raise_for_status()
            return resp.json() if resp.content else {"status": "ok", "agent_id": agent_id, "command": command}

        # firewall-webhook / generic-siem / SOAR REST webhook
        action_path = str(config.get("action_path") or f"/api/v1/actions/{action_type}").strip()
        if not action_path.startswith("/"):
            action_path = f"/{action_path}"
        hdrs = {"Content-Type": "application/json", "Idempotency-Key": idempotency_key}
        tok = (secrets.get("api_token") or secrets.get("api_key") or "").strip()
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        resp = await client.post(
            f"{base_url}{action_path}",
            json={"action_type": action_type, "parameters": parameters, "idempotency_key": idempotency_key},
            headers=hdrs,
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {"status": "ok"}
