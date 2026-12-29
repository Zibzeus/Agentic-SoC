"""Live free public TI feeds (Abuse.ch Feodo Tracker, CINS Army, Blocklist.de) & BYOK IOC Auto-Enrichment."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import Severity
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.integrations import _decrypt_integration_secrets
from services.api.core.stix_taxii import validate_ti_url
from services.api.core.threat_intel import run_retrospective_resweep
from services.api.db.models import IntegrationModel, IOCEnrichmentCacheModel, IOCModel

PUBLIC_TI_FEEDS: dict[str, dict[str, str]] = {
    "feodo": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        "source": "abusech-feodo",
        "label": "Abuse.ch Feodo Tracker (Botnet C2)",
        "severity": Severity.CRITICAL.value,
    },
    "cins": {
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "source": "cins-army",
        "label": "CINS Army Malicious IPs",
        "severity": Severity.HIGH.value,
    },
    "blocklist_de": {
        "url": "https://lists.blocklist.de/lists/all.txt",
        "source": "blocklist-de",
        "label": "Blocklist.de Active Attackers",
        "severity": Severity.HIGH.value,
    },
}

BYOK_TI_PROVIDERS = frozenset({"virustotal", "abuseipdb", "greynoise", "shodan", "otx", "misp"})


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


async def sync_public_ti_feed(
    session: AsyncSession,
    *,
    tenant_id: str,
    feed_kind: str,
    actor: str,
    limit: int = 50,
) -> dict[str, Any]:
    """Pull real malicious IP IOCs from a verified zero-API-key public threat feed and run resweep."""
    key = feed_kind.lower().strip()
    if key not in PUBLIC_TI_FEEDS:
        raise ValueError(f"Unsupported public feed '{feed_kind}'. Choose one of {sorted(PUBLIC_TI_FEEDS)}.")
    meta = PUBLIC_TI_FEEDS[key]
    cap = max(1, min(int(limit), 500))
    url = validate_ti_url(meta["url"])

    async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
        resp = await client.get(url, headers={"User-Agent": "Agentic-Soc/1.0.0"})
        resp.raise_for_status()

    parsed_items: list[dict[str, str]] = []
    if key == "feodo":
        rows = resp.json() if resp.content else []
        if isinstance(rows, list):
            for entry in rows:
                if not isinstance(entry, dict):
                    continue
                ip_val = str(entry.get("ip_address") or "").strip()
                if not _valid_ip(ip_val):
                    continue
                malware = str(entry.get("malware") or "Botnet C2").strip()
                status = str(entry.get("status") or "unknown").strip()
                asn = str(entry.get("as_name") or "").strip()
                parsed_items.append(
                    {
                        "value": ip_val,
                        "description": f"Feodo Tracker {malware} ({status}){f' · {asn}' if asn else ''}"[:400],
                    }
                )
    else:
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            token = line.split()[0].strip()
            if _valid_ip(token):
                parsed_items.append({"value": token, "description": f"{meta['label']} listed IP"})
            if len(parsed_items) >= cap:
                break

    candidates = parsed_items[:cap]
    existing = {
        r[0]
        for r in (
            await session.execute(select(IOCModel.value).where(IOCModel.tenant_id == tenant_id))
        ).all()
    }

    ingested_items: list[dict[str, str]] = []
    skipped = 0
    now = utc_now()
    for item in candidates:
        val = item["value"]
        if val in existing:
            skipped += 1
            continue
        ioc_id = f"ioc-{uuid.uuid4().hex[:12]}"
        session.add(
            IOCModel(
                id=ioc_id,
                tenant_id=tenant_id,
                ioc_type="ip",
                value=val,
                source=meta["source"],
                severity=meta["severity"],
                cve_id=None,
                description=item["description"],
                created_at=now,
            )
        )
        existing.add(val)
        ingested_items.append(
            {
                "id": ioc_id,
                "ioc_type": "ip",
                "value": val,
                "severity": meta["severity"],
                "description": item["description"],
            }
        )

    await session.flush()
    resweep_hits = 0
    if ingested_items:
        hits = await run_retrospective_resweep(session, tenant_id=tenant_id, actor=actor)
        resweep_hits = int(hits.new_matches)

    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="ti.public_feed_synced",
        actor=actor,
        payload={
            "feed": key,
            "source": meta["source"],
            "fetched": len(candidates),
            "ingested": len(ingested_items),
            "skipped": skipped,
            "resweep_matches": resweep_hits,
        },
    )
    await session.commit()
    return {
        "feed": key,
        "source": meta["source"],
        "label": meta["label"],
        "fetched": len(candidates),
        "ingested": len(ingested_items),
        "skipped": skipped,
        "resweep_matches": resweep_hits,
        "ingested_items": ingested_items[:50],
        "synced_at_wib": format_wib(now),
    }


async def _query_byok_provider(
    provider: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    ioc_type: str,
    value: str,
) -> dict[str, Any]:
    api_key = (secrets.get("api_key") or secrets.get("api_token") or secrets.get("token") or "").strip()
    if not api_key:
        return {"verdict": "unknown", "score": None, "summary": "API key missing.", "raw": {}}

    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        if provider == "virustotal":
            base = str(config.get("base_url") or "https://www.virustotal.com/api/v3").rstrip("/")
            path_map = {"ip": f"ip_addresses/{value}", "domain": f"domains/{value}", "hash": f"files/{value}"}
            if ioc_type not in path_map:
                return {"verdict": "unknown", "score": None, "summary": f"VT lookup unsupported for type '{ioc_type}'.", "raw": {}}
            url = validate_ti_url(f"{base}/{path_map[ioc_type]}")
            r = await client.get(url, headers={"x-apikey": api_key})
            r.raise_for_status()
            stats = (((r.json() or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
            mal = int(stats.get("malicious") or 0)
            susp = int(stats.get("suspicious") or 0)
            total = max(1, sum(int(v or 0) for v in stats.values()))
            score = min(100, round(((mal + susp * 0.5) / total) * 100))
            verdict = "malicious" if mal >= 3 else "suspicious" if (mal > 0 or susp > 0) else "benign"
            return {"verdict": verdict, "score": score, "summary": f"VT: {mal} malicious, {susp} suspicious of {total} engines", "raw": stats}

        if provider == "abuseipdb":
            if ioc_type != "ip":
                return {"verdict": "unknown", "score": None, "summary": "AbuseIPDB supports IP addresses only.", "raw": {}}
            base = str(config.get("base_url") or "https://api.abuseipdb.com/api/v2").rstrip("/")
            url = validate_ti_url(f"{base}/check")
            r = await client.get(url, params={"ipAddress": value, "maxAgeInDays": 90}, headers={"Key": api_key, "Accept": "application/json"})
            r.raise_for_status()
            data = (r.json() or {}).get("data") or {}
            score = int(data.get("abuseConfidenceScore") or 0)
            reports = int(data.get("totalReports") or 0)
            verdict = "malicious" if score >= 50 else "suspicious" if score >= 15 else "benign"
            return {"verdict": verdict, "score": score, "summary": f"AbuseIPDB confidence {score}% ({reports} reports)", "raw": {"score": score, "reports": reports, "country": data.get("countryCode")}}

        if provider == "greynoise":
            if ioc_type != "ip":
                return {"verdict": "unknown", "score": None, "summary": "GreyNoise supports IP addresses only.", "raw": {}}
            base = str(config.get("base_url") or "https://api.greynoise.io/v3/community").rstrip("/")
            url = validate_ti_url(f"{base}/{value}")
            r = await client.get(url, headers={"key": api_key, "Accept": "application/json"})
            if r.status_code == 404:
                return {"verdict": "unknown", "score": 0, "summary": "GreyNoise: IP not observed scanning.", "raw": {}}
            r.raise_for_status()
            data = r.json() or {}
            cls = str(data.get("classification") or "unknown").lower()
            verdict = "malicious" if cls == "malicious" else "benign" if cls == "benign" else "unknown"
            score = 85 if cls == "malicious" else 10 if cls == "benign" else None
            return {"verdict": verdict, "score": score, "summary": f"GreyNoise: {cls} ({data.get('name') or 'unknown'})", "raw": data}

        if provider == "shodan":
            if ioc_type != "ip":
                return {"verdict": "unknown", "score": None, "summary": "Shodan host lookup supports IP addresses only.", "raw": {}}
            base = str(config.get("base_url") or "https://api.shodan.io").rstrip("/")
            url = validate_ti_url(f"{base}/shodan/host/{value}")
            r = await client.get(url, params={"key": api_key})
            if r.status_code == 404:
                return {"verdict": "unknown", "score": None, "summary": "Shodan: no host record found.", "raw": {}}
            r.raise_for_status()
            data = r.json() or {}
            ports = list(data.get("ports") or [])
            vulns = list(data.get("vulns") or [])
            verdict = "suspicious" if vulns else "unknown"
            return {"verdict": verdict, "score": min(100, len(vulns) * 20) if vulns else None, "summary": f"Shodan: {len(ports)} open port(s), {len(vulns)} vuln(s)", "raw": {"ports": ports[:20], "vulns": vulns[:20], "org": data.get("org")}}

        if provider == "otx":
            base = str(config.get("base_url") or "https://otx.alienvault.com/api/v1").rstrip("/")
            otx_type = {"ip": "IPv4", "domain": "domain", "hash": "file"}.get(ioc_type)
            if not otx_type:
                return {"verdict": "unknown", "score": None, "summary": f"OTX unsupported type '{ioc_type}'.", "raw": {}}
            url = validate_ti_url(f"{base}/indicators/{otx_type}/{value}/general")
            r = await client.get(url, headers={"X-OTX-API-KEY": api_key})
            r.raise_for_status()
            data = r.json() or {}
            pulses = int(((data.get("pulse_info") or {}).get("count")) or 0)
            verdict = "malicious" if pulses >= 5 else "suspicious" if pulses >= 1 else "benign"
            return {"verdict": verdict, "score": min(100, pulses * 15), "summary": f"OTX: present in {pulses} threat pulse(s)", "raw": {"pulse_count": pulses}}

        if provider == "misp":
            base = str(config.get("base_url") or "").rstrip("/")
            if not base:
                return {"verdict": "unknown", "score": None, "summary": "MISP base_url not configured.", "raw": {}}
            url = validate_ti_url(f"{base}/attributes/restSearch")
            r = await client.post(
                url,
                json={"returnFormat": "json", "value": value, "limit": 10},
                headers={"Authorization": api_key, "Accept": "application/json"},
            )
            r.raise_for_status()
            attrs = (((r.json() or {}).get("response") or {}).get("Attribute")) or []
            verdict = "malicious" if len(attrs) > 0 else "unknown"
            return {"verdict": verdict, "score": 80 if attrs else None, "summary": f"MISP: {len(attrs)} matching attribute(s)", "raw": {"match_count": len(attrs)}}

    return {"verdict": "unknown", "score": None, "summary": f"Provider '{provider}' not implemented.", "raw": {}}


async def enrich_ioc(
    session: AsyncSession,
    *,
    tenant_id: str,
    ioc_type: str,
    value: str,
    actor: str,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Enrich an IOC against the local real watchlist and any enabled BYOK TI integrations (24h cache)."""
    itype = ioc_type.lower().strip()
    clean_val = value.strip()
    if not clean_val:
        raise ValueError("IOC value is required.")

    local_rows = (
        await session.execute(
            select(IOCModel).where(IOCModel.tenant_id == tenant_id, IOCModel.value == clean_val)
        )
    ).scalars().all()
    local_hits = [
        {"source": r.source, "severity": r.severity, "description": r.description, "cve_id": r.cve_id}
        for r in local_rows
    ]

    int_rows = (
        await session.execute(
            select(IntegrationModel).where(
                IntegrationModel.tenant_id == tenant_id,
                IntegrationModel.enabled.is_(True),
            )
        )
    ).scalars().all()
    ti_ints = [r for r in int_rows if (r.base_id or r.id).lower() in BYOK_TI_PROVIDERS]

    now = utc_now()
    results: list[dict[str, Any]] = []
    for row in ti_ints:
        provider = (row.base_id or row.id).lower()
        cached = (
            await session.execute(
                select(IOCEnrichmentCacheModel).where(
                    IOCEnrichmentCacheModel.tenant_id == tenant_id,
                    IOCEnrichmentCacheModel.ioc_type == itype,
                    IOCEnrichmentCacheModel.ioc_value == clean_val,
                    IOCEnrichmentCacheModel.provider == provider,
                )
            )
        ).scalar_one_or_none()

        if cached and not force_refresh and cached.expires_at > now:
            results.append(
                {
                    "provider": provider,
                    "verdict": cached.verdict,
                    "score": cached.score,
                    "summary": cached.summary,
                    "cached": True,
                    "enriched_at_wib": format_wib(cached.enriched_at),
                }
            )
            continue

        try:
            secrets = _decrypt_integration_secrets(row)
            res = await _query_byok_provider(provider, dict(row.config_json or {}), secrets, itype, clean_val)
        except Exception as exc:
            res = {"verdict": "error", "score": None, "summary": str(exc)[:220], "raw": {}}

        expires = now + timedelta(hours=24)
        if cached:
            cached.verdict = str(res["verdict"])
            cached.score = res["score"]
            cached.summary = str(res["summary"])
            cached.raw_json = dict(res.get("raw") or {})
            cached.enriched_at = now
            cached.expires_at = expires
        else:
            session.add(
                IOCEnrichmentCacheModel(
                    id=f"enr-{uuid.uuid4().hex[:12]}",
                    tenant_id=tenant_id,
                    ioc_type=itype,
                    ioc_value=clean_val,
                    provider=provider,
                    verdict=str(res["verdict"]),
                    score=res["score"],
                    summary=str(res["summary"]),
                    raw_json=dict(res.get("raw") or {}),
                    enriched_at=now,
                    expires_at=expires,
                )
            )
        results.append(
            {
                "provider": provider,
                "verdict": str(res["verdict"]),
                "score": res["score"],
                "summary": str(res["summary"]),
                "cached": False,
                "enriched_at_wib": format_wib(now),
            }
        )

    if results:
        await append_ledger_entry(
            session,
            tenant_id=tenant_id,
            event_type="ti.ioc_enriched",
            actor=actor,
            payload={"ioc_type": itype, "value": clean_val, "providers": [r["provider"] for r in results]},
        )
        await session.commit()

    return {
        "ioc_type": itype,
        "value": clean_val,
        "local_watchlist_hits": local_hits,
        "configured_providers": [(r.base_id or r.id).lower() for r in ti_ints],
        "results": results,
    }


async def list_enrichment_history(
    session: AsyncSession, *, tenant_id: str, limit: int = 50
) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(IOCEnrichmentCacheModel)
            .where(IOCEnrichmentCacheModel.tenant_id == tenant_id)
            .order_by(IOCEnrichmentCacheModel.enriched_at.desc())
            .limit(max(1, min(int(limit), 200)))
        )
    ).scalars().all()
    return [
        {
            "id": r.id,
            "ioc_type": r.ioc_type,
            "ioc_value": r.ioc_value,
            "provider": r.provider,
            "verdict": r.verdict,
            "score": r.score,
            "summary": r.summary,
            "enriched_at_wib": format_wib(r.enriched_at),
            "expires_at_wib": format_wib(r.expires_at),
        }
        for r in rows
    ]
