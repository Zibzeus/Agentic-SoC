"""Hybrid Active + Passive STIX 2.1, TAXII 2.1, and official CISA KEV Threat Intel hub."""

from __future__ import annotations

import ipaddress
import re
import socket
import uuid
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import decrypt_secret, encrypt_secret
from packages.shared.runtime_config import get_list_setting
from packages.shared.schemas import Severity
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.threat_intel import run_retrospective_resweep
from services.api.db.models import IOCModel, TaxiiFeedModel
from services.api.deps import set_tenant_rls

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_STIX_OBJECTS = 500
MAX_FEED_BYTES = 10 * 1024 * 1024
TAXII_ACCEPT = "application/taxii+json;version=2.1"

_STIX_PATTERN_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ip", re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("ip", re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("domain", re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("url", re.compile(r"url:value\s*=\s*'([^']+)'", re.IGNORECASE)),
    ("hash", re.compile(r"file:hashes\.'?(?:SHA-256|SHA-1|MD5)'?\s*=\s*'([^']+)'", re.IGNORECASE)),
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ALLOWED_AUTH_TYPES = frozenset({"none", "bearer", "api_key", "basic"})
_BLOCKED_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.azure.com"})


def _allowed_hosts() -> set[str]:
    hosts = get_list_setting(
        "mcp_allowed_hosts",
        "MCP_ALLOWED_HOSTS",
        ["127.0.0.1", "localhost", "host.docker.internal", "api", "mcp-runner", "ollama"],
    )
    return {h.strip().lower() for h in hosts if h.strip() and h.strip() != "*"}


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_ti_url(url: str) -> str:
    """Validate TAXII/TI URL against SSRF: HTTPS-only and public IPs unless host is allowlisted."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Feed URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise PermissionError("Feed URL credentials (userinfo) are forbidden.")
    if host in _BLOCKED_HOSTNAMES:
        raise PermissionError(f"Blocked metadata hostname '{host}'.")

    allowlisted = host in _allowed_hosts()
    if parsed.scheme == "http" and not allowlisted:
        raise PermissionError("External TAXII feeds must use https:// (http:// only for allowlisted hosts).")
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'.")

    if allowlisted:
        return cleaned

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_non_public_ip(ip_obj):
            raise PermissionError(f"SSRF blocked: non-public target IP '{host}'.")
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443)
        except socket.gaierror as exc:
            raise ValueError(f"DNS resolution failed for '{host}': {exc}") from exc
        for info in infos:
            try:
                resolved = ipaddress.ip_address(info[4][0])
            except ValueError:
                continue
            if _is_non_public_ip(resolved):
                raise PermissionError(
                    f"SSRF blocked: '{host}' resolves to non-public address '{resolved}'."
                ) from None
    return cleaned


def _severity_from_labels(labels: list[str]) -> str:
    joined = " ".join(str(x).lower() for x in labels)
    if "critical" in joined or "ransomware" in joined or "cisa-kev" in joined:
        return Severity.CRITICAL.value
    if "low" in joined:
        return Severity.LOW.value
    if "medium" in joined:
        return Severity.MEDIUM.value
    return Severity.HIGH.value


def parse_stix_bundle(bundle: dict[str, Any], *, default_source: str = "stix2.1") -> list[dict[str, Any]]:
    """Extract normalized IoCs from a STIX 2.1 bundle (indicators, SCOs, vulnerabilities)."""
    if not isinstance(bundle, dict):
        raise ValueError("STIX payload must be a JSON object.")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("STIX 2.1 bundle must contain an 'objects' array.")
    if len(objects) > MAX_STIX_OBJECTS:
        raise ValueError(f"STIX bundle exceeds limit of {MAX_STIX_OBJECTS} objects.")

    extracted: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, value: str, *, severity: str, desc: str, cve_id: str | None = None, source: str = default_source) -> None:
        norm = value.strip()
        if not norm or len(norm) > 500:
            return
        key = (ioc_type, norm.lower())
        if key in seen:
            return
        seen.add(key)
        extracted.append(
            {
                "ioc_type": ioc_type,
                "value": norm,
                "severity": severity,
                "cve_id": cve_id,
                "description": desc[:500],
                "source": source[:100],
            }
        )

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = str(obj.get("type") or "").lower()
        name = str(obj.get("name") or "")
        desc = str(obj.get("description") or name)
        labels = obj.get("labels") if isinstance(obj.get("labels"), list) else []
        sev = _severity_from_labels([str(x) for x in labels])

        if otype == "indicator":
            pattern = str(obj.get("pattern") or "")
            for ioc_type, regex in _STIX_PATTERN_RES:
                for match in regex.findall(pattern):
                    _add(ioc_type, match, severity=sev, desc=desc or f"STIX indicator {name}")
        elif otype in {"ipv4-addr", "ipv6-addr"}:
            _add("ip", str(obj.get("value") or ""), severity=sev, desc=desc or f"STIX {otype}")
        elif otype == "domain-name":
            _add("domain", str(obj.get("value") or ""), severity=sev, desc=desc or "STIX domain-name")
        elif otype == "url":
            _add("url", str(obj.get("value") or ""), severity=sev, desc=desc or "STIX url")
        elif otype == "file":
            hashes = obj.get("hashes")
            if isinstance(hashes, dict):
                for algo in ("SHA-256", "SHA-1", "MD5"):
                    if hashes.get(algo):
                        _add("hash", str(hashes[algo]), severity=sev, desc=desc or f"STIX file {algo}")
        elif otype == "vulnerability":
            cve = None
            ext_refs = obj.get("external_references")
            if isinstance(ext_refs, list):
                for ref in ext_refs:
                    if isinstance(ref, dict) and str(ref.get("source_name") or "").lower() == "cve":
                        ext_id = str(ref.get("external_id") or "").upper()
                        if _CVE_RE.fullmatch(ext_id):
                            cve = ext_id
                            break
            if not cve:
                found = _CVE_RE.search(name)
                cve = found.group(0).upper() if found else None
            if cve:
                _add("cve", cve, severity=sev, desc=desc or name, cve_id=cve)

    return extracted


async def _upsert_extracted_iocs(
    session: AsyncSession,
    *,
    tenant_id: str,
    items: list[dict[str, Any]],
    actor: str,
    event_type: str,
    extra_ledger: dict[str, Any] | None = None,
) -> dict[str, Any]:
    existing_rows = (
        await session.execute(select(IOCModel.ioc_type, IOCModel.value).where(IOCModel.tenant_id == tenant_id))
    ).all()
    existing = {(str(t).lower(), str(v).lower()) for t, v in existing_rows}

    new_ids: list[str] = []
    ingested_items: list[dict[str, Any]] = []
    skipped = 0
    for item in items:
        key = (item["ioc_type"].lower(), item["value"].lower())
        if key in existing:
            skipped += 1
            continue
        existing.add(key)
        ioc_id = f"ioc-{uuid.uuid4().hex[:12]}"
        row = IOCModel(
            id=ioc_id,
            tenant_id=tenant_id,
            ioc_type=item["ioc_type"],
            value=item["value"],
            source=item["source"],
            severity=item["severity"],
            cve_id=item.get("cve_id"),
            description=item.get("description", ""),
            created_at=utc_now(),
        )
        session.add(row)
        new_ids.append(ioc_id)
        if len(ingested_items) < 50:
            ingested_items.append(
                {
                    "id": ioc_id,
                    "ioc_type": item["ioc_type"],
                    "value": item["value"],
                    "severity": item["severity"],
                    "source": item["source"],
                    "description": item.get("description", ""),
                }
            )

    ledger_payload = {"ingested": len(new_ids), "skipped": skipped, **(extra_ledger or {})}
    await append_ledger_entry(session, tenant_id=tenant_id, event_type=event_type, actor=actor, payload=ledger_payload)
    await session.commit()

    resweep_matches = 0
    swept_findings = 0
    if new_ids:
        await set_tenant_rls(session, tenant_id)
        sweep = await run_retrospective_resweep(session, tenant_id=tenant_id, ioc_ids=new_ids, actor=actor)
        resweep_matches = sweep.new_matches
        swept_findings = sweep.swept_findings

    return {
        "parsed": len(items),
        "ingested": len(new_ids),
        "skipped": skipped,
        "swept_findings": swept_findings,
        "resweep_matches": resweep_matches,
        "new_ioc_ids": new_ids,
        "ingested_items": ingested_items,
    }


async def ingest_stix_bundle(
    session: AsyncSession,
    *,
    tenant_id: str,
    bundle: dict[str, Any],
    actor: str,
    source_label: str = "stix2.1",
) -> dict[str, Any]:
    items = parse_stix_bundle(bundle, default_source=source_label)
    return await _upsert_extracted_iocs(
        session,
        tenant_id=tenant_id,
        items=items,
        actor=actor,
        event_type="ti.stix_ingested",
        extra_ledger={"source": source_label, "object_count": len(bundle.get("objects") or [])},
    )


def _stix_pattern_for_ioc(ioc: IOCModel) -> str | None:
    safe_val = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
    if ioc.ioc_type == "ip":
        addr_type = "ipv6-addr" if ":" in ioc.value else "ipv4-addr"
        return f"[{addr_type}:value = '{safe_val}']"
    if ioc.ioc_type == "domain":
        return f"[domain-name:value = '{safe_val}']"
    if ioc.ioc_type == "url":
        return f"[url:value = '{safe_val}']"
    if ioc.ioc_type == "hash":
        h_len = len(ioc.value.strip())
        algo = "SHA-256" if h_len == 64 else "SHA-1" if h_len == 40 else "MD5"
        return f"[file:hashes.'{algo}' = '{safe_val}']"
    return None


async def export_stix_bundle(session: AsyncSession, *, tenant_id: str) -> dict[str, Any]:
    rows = (
        await session.execute(select(IOCModel).where(IOCModel.tenant_id == tenant_id).order_by(IOCModel.created_at.desc()))
    ).scalars().all()
    objects: list[dict[str, Any]] = []
    for row in rows:
        ts = row.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        if row.ioc_type == "cve":
            objects.append(
                {
                    "type": "vulnerability",
                    "spec_version": "2.1",
                    "id": f"vulnerability--{uuid.uuid5(uuid.NAMESPACE_URL, f'{tenant_id}:{row.id}')}",
                    "created": ts,
                    "modified": ts,
                    "name": row.cve_id or row.value,
                    "description": row.description or row.value,
                    "external_references": [{"source_name": "cve", "external_id": row.cve_id or row.value}],
                }
            )
            continue
        pattern = _stix_pattern_for_ioc(row)
        if not pattern:
            continue
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'{tenant_id}:{row.id}')}",
                "created": ts,
                "modified": ts,
                "name": f"{row.ioc_type.upper()}: {row.value}",
                "description": row.description or f"Source: {row.source}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": ts,
                "labels": [row.severity, row.source],
            }
        )
    bundle_id = uuid.uuid5(uuid.NAMESPACE_URL, f"agentic-soc:stix:{tenant_id}:{len(objects)}")
    return {"type": "bundle", "id": f"bundle--{bundle_id}", "objects": objects}


def parse_cisa_kev_catalog(catalog: dict[str, Any], *, limit: int = 25) -> list[dict[str, Any]]:
    """Parse official CISA KEV JSON catalog sorted newest-first."""
    vulns = catalog.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("CISA KEV payload missing 'vulnerabilities' list.")
    capped = 5000 if int(limit) <= 0 else max(1, min(5000, int(limit)))
    ordered = sorted(
        (v for v in vulns if isinstance(v, dict) and v.get("cveID")),
        key=lambda v: str(v.get("dateAdded") or ""),
        reverse=True,
    )[:capped]

    items: list[dict[str, Any]] = []
    for entry in ordered:
        cve_id = str(entry["cveID"]).strip().upper()
        vendor = str(entry.get("vendorProject") or "").strip()
        product = str(entry.get("product") or "").strip()
        vuln_name = str(entry.get("vulnerabilityName") or "").strip()
        date_added = str(entry.get("dateAdded") or "").strip()
        ransom = str(entry.get("knownRansomwareCampaignUse") or "").strip()
        desc = f"{vendor} {product}: {vuln_name}".strip(": ")
        if date_added:
            desc = f"{desc} (added {date_added})"
        if ransom.lower() == "known":
            desc = f"{desc} [Ransomware: Known]"
        items.append(
            {
                "ioc_type": "cve",
                "value": cve_id,
                "severity": Severity.CRITICAL.value,
                "cve_id": cve_id,
                "description": desc[:500],
                "source": "cisa-kev",
            }
        )
    return items


async def sync_cisa_kev_feed(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor: str,
    limit: int = 25,
) -> dict[str, Any]:
    """Fetch official CISA KEV catalog over HTTPS (pinned host, no redirects) and ingest."""
    async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
        resp = await client.get(CISA_KEV_URL, headers={"Accept": "application/json"})
        resp.raise_for_status()
        if len(resp.content) > MAX_FEED_BYTES:
            raise ValueError("CISA KEV response exceeded 10 MB safety limit.")
        catalog = resp.json()

    items = parse_cisa_kev_catalog(catalog, limit=limit)
    result = await _upsert_extracted_iocs(
        session,
        tenant_id=tenant_id,
        items=items,
        actor=actor,
        event_type="ti.cisa_kev_synced",
        extra_ledger={"catalog_version": str(catalog.get("catalogVersion") or ""), "limit": limit},
    )
    result["catalog_version"] = str(catalog.get("catalogVersion") or "")
    return result


def _to_feed_dict(row: TaxiiFeedModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "discovery_url": row.discovery_url,
        "api_root": row.api_root,
        "collection_id": row.collection_id,
        "auth_type": row.auth_type,
        "api_key_set": bool(row.api_key_enc),
        "enabled": row.enabled,
        "last_sync_at_wib": format_wib(row.last_sync_at) if row.last_sync_at else NOT_RECORDED,
        "last_status": row.last_status,
        "last_ingested_count": row.last_ingested_count,
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


async def list_taxii_feeds(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(TaxiiFeedModel).where(TaxiiFeedModel.tenant_id == tenant_id).order_by(TaxiiFeedModel.updated_at.desc())
        )
    ).scalars().all()
    return [_to_feed_dict(r) for r in rows]


async def create_taxii_feed(
    session: AsyncSession,
    *,
    tenant_id: str,
    name: str,
    discovery_url: str,
    api_root: str = "",
    collection_id: str = "",
    auth_type: str = "none",
    api_key: str = "",
    enabled: bool = True,
    actor: str,
) -> dict[str, Any]:
    clean_url = validate_ti_url(discovery_url)
    clean_root = validate_ti_url(api_root) if api_root.strip() else ""
    clean_auth = auth_type.strip().lower()
    if clean_auth not in _ALLOWED_AUTH_TYPES:
        raise ValueError(f"Unsupported auth_type '{auth_type}'.")

    feed_id = f"taxii-{uuid.uuid4().hex[:10]}"
    enc_key = (
        encrypt_secret(api_key.strip(), tenant_id=tenant_id, record_id=f"taxii:{feed_id}", field_name="api_key")
        if api_key.strip()
        else ""
    )
    row = TaxiiFeedModel(
        id=feed_id,
        tenant_id=tenant_id,
        name=name.strip(),
        discovery_url=clean_url,
        api_root=clean_root,
        collection_id=collection_id.strip(),
        auth_type=clean_auth,
        api_key_enc=enc_key,
        enabled=enabled,
        last_status="never",
        last_ingested_count=0,
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ti.taxii_feed_saved",
        actor=actor,
        payload={"feed_id": feed_id, "name": row.name, "discovery_url": clean_url, "auth_type": clean_auth},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    await session.refresh(row)
    return _to_feed_dict(row)


async def delete_taxii_feed(session: AsyncSession, *, tenant_id: str, feed_id: str, actor: str) -> None:
    row = await session.get(TaxiiFeedModel, feed_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"TAXII feed '{feed_id}' not found.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ti.taxii_feed_deleted",
        actor=actor,
        payload={"feed_id": feed_id, "name": row.name},
    )
    await session.commit()


def _build_taxii_headers(row: TaxiiFeedModel) -> dict[str, str]:
    headers = {"Accept": TAXII_ACCEPT}
    if not row.api_key_enc or row.auth_type == "none":
        return headers
    secret = decrypt_secret(
        row.api_key_enc,
        tenant_id=row.tenant_id,
        record_id=f"taxii:{row.id}",
        field_name="api_key",
    )
    if not secret:
        return headers
    if row.auth_type == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    elif row.auth_type == "api_key":
        headers["X-API-Key"] = secret
    elif row.auth_type == "basic":
        headers["Authorization"] = f"Basic {secret}"
    return headers


async def sync_taxii_feed(
    session: AsyncSession,
    *,
    tenant_id: str,
    feed_id: str,
    actor: str,
    limit: int = 100,
) -> dict[str, Any]:
    """Pull STIX 2.1 objects from a configured TAXII 2.1 feed with SSRF protection."""
    row = await session.get(TaxiiFeedModel, feed_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"TAXII feed '{feed_id}' not found.")

    headers = _build_taxii_headers(row)
    capped = max(1, min(MAX_STIX_OBJECTS, int(limit)))
    target_url = (
        f"{row.api_root.rstrip('/')}/collections/{row.collection_id}/objects/?limit={capped}"
        if row.api_root and row.collection_id
        else row.discovery_url
    )
    validate_ti_url(target_url)

    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
            resp = await client.get(target_url, headers=headers)
            resp.raise_for_status()
            if len(resp.content) > MAX_FEED_BYTES:
                raise ValueError("TAXII response exceeded 10 MB safety limit.")
            body = resp.json()

            if isinstance(body, dict) and "objects" not in body and body.get("api_roots"):
                root_url = validate_ti_url(str(body.get("default") or body["api_roots"][0]).rstrip("/") + "/")
                col_resp = await client.get(f"{root_url}collections/", headers=headers)
                col_resp.raise_for_status()
                collections = (col_resp.json() or {}).get("collections") or []
                if not collections:
                    raise ValueError("TAXII API root returned zero collections.")
                col_id = str(collections[0]["id"])
                obj_url = validate_ti_url(f"{root_url}collections/{col_id}/objects/?limit={capped}")
                obj_resp = await client.get(obj_url, headers=headers)
                obj_resp.raise_for_status()
                body = obj_resp.json()

        result = await ingest_stix_bundle(
            session,
            tenant_id=tenant_id,
            bundle=body,
            actor=actor,
            source_label=f"taxii2.1:{row.name[:40]}",
        )
        await set_tenant_rls(session, tenant_id)
        refreshed = await session.get(TaxiiFeedModel, feed_id)
        if refreshed is not None:
            refreshed.last_sync_at = utc_now()
            refreshed.last_status = "ok"
            refreshed.last_ingested_count = int(result["ingested"])
            refreshed.updated_at = utc_now()
            await session.commit()
        result["feed_id"] = feed_id
        result["status"] = "ok"
        return result
    except Exception as exc:
        await set_tenant_rls(session, tenant_id)
        refreshed = await session.get(TaxiiFeedModel, feed_id)
        if refreshed is not None:
            refreshed.last_sync_at = utc_now()
            refreshed.last_status = f"error:{str(exc)[:48]}"
            refreshed.updated_at = utc_now()
            await session.commit()
        raise
