"""Native Syslog (RFC 5424 / RFC 3164), ArcSight CEF, QRadar LEEF, and NDJSON parser."""

from __future__ import annotations

import json
import re

from packages.shared.schemas import FindingCreate, Severity
from services.connectors.siem_generic import normalize_siem_record

_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
_RFC5424_RE = re.compile(r"^\d+\s+\S+\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(.*)$", re.DOTALL)
_RFC3164_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$")
_CEF_KV_RE = re.compile(r"([a-zA-Z0-9_]+)=((?:\\=|[^\s])+)")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def _pri_to_severity(pri: int) -> Severity:
    sev_num = pri & 0x07
    if sev_num <= 2:
        return Severity.CRITICAL
    if sev_num == 3:
        return Severity.HIGH
    if sev_num == 4:
        return Severity.MEDIUM
    if sev_num <= 5:
        return Severity.LOW
    return Severity.INFO


def _cef_sev_to_enum(raw: str) -> Severity:
    val = str(raw or "").strip().lower()
    if val in {"critical", "very-high"}:
        return Severity.CRITICAL
    if val == "high":
        return Severity.HIGH
    if val == "low":
        return Severity.LOW
    if val.isdigit():
        num = int(val)
        if num >= 9:
            return Severity.CRITICAL
        if num >= 7:
            return Severity.HIGH
        if num >= 4:
            return Severity.MEDIUM
        if num >= 2:
            return Severity.LOW
        return Severity.INFO
    return Severity.MEDIUM


def parse_syslog_line(
    line: str, *, source_id: str = "src-syslog-lan", tenant_id: str = "default-soc"
) -> FindingCreate | None:
    text = (line or "").strip()
    if not text:
        return None

    pri_sev = Severity.MEDIUM
    body = text
    m_pri = _PRI_RE.match(text)
    if m_pri:
        pri_sev = _pri_to_severity(int(m_pri.group(1)))
        body = m_pri.group(2).strip()

    # JSON / NDJSON line
    if body.startswith("{") and body.endswith("}"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                finding, _ = normalize_siem_record(obj, source_id=source_id, tenant_id=tenant_id)
                return finding
        except json.JSONDecodeError:
            pass

    # ArcSight CEF
    cef_idx = body.find("CEF:")
    if cef_idx != -1:
        parts = body[cef_idx:].split("|", 7)
        if len(parts) >= 7:
            vendor, product, sig_id, name, sev_raw = parts[1], parts[2], parts[4], parts[5], parts[6]
            ext_str = parts[7] if len(parts) > 7 else ""
            ext = {k: v.replace(r"\=", "=") for k, v in _CEF_KV_RE.findall(ext_str)}
            mitres = sorted({m.upper() for m in _MITRE_RE.findall(body)})
            ioc_set = {m.upper() for m in _CVE_RE.findall(body)}
            for h_key in ("fileHash", "fileHashSha256", "cs1", "cs2", "request", "src", "dst"):
                h_val = (ext.get(h_key) or "").strip()
                if h_val and (
                    _SHA256_RE.fullmatch(h_val)
                    or _IP_RE.fullmatch(h_val)
                    or h_key in {"fileHash", "fileHashSha256"}
                ):
                    ioc_set.add(h_val)
            for sha in _SHA256_RE.findall(ext_str):
                ioc_set.add(sha.lower())
            iocs = sorted(ioc_set)
            ext_id = ext.get("externalId") or ext.get("deviceExternalId") or ext.get("cn1") or sig_id or None
            desc = (ext.get("msg") or ext.get("cat") or ext.get("cs1") or ext_str or body)[:2000]
            return FindingCreate(
                tenant_id=tenant_id,
                source_id=source_id,
                external_id=str(ext_id) if ext_id else None,
                title=f"[{vendor}/{product}] {name or sig_id}"[:500],
                description=desc,
                severity=_cef_sev_to_enum(sev_raw),
                entity_host=(ext.get("dhost") or ext.get("shost") or ext.get("dvchost") or "")[:200],
                entity_ip=(ext.get("src") or ext.get("dst") or "")[:80],
                entity_user=(ext.get("duser") or ext.get("suser") or "")[:160],
                mitre_techniques=mitres,
                iocs=iocs,
                raw_payload={"format": "cef", "raw": text[:2000], "ext": ext},
            )

    # QRadar LEEF
    leef_idx = body.find("LEEF:")
    if leef_idx != -1:
        parts = body[leef_idx:].split("|", 5)
        if len(parts) >= 5:
            vendor, product, event_id = parts[1], parts[2], parts[4]
            ext_str = parts[5] if len(parts) > 5 else ""
            kv: dict[str, str] = {}
            for tok in re.split(r"[\t\s]+", ext_str):
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k.strip()] = v.strip()
            sev = _cef_sev_to_enum(kv.get("sev", "")) if kv.get("sev") else pri_sev
            return FindingCreate(
                tenant_id=tenant_id,
                source_id=source_id,
                external_id=event_id or None,
                title=f"[{vendor}/{product}] {kv.get('cat') or event_id}"[:500],
                description=(kv.get("msg") or ext_str or body)[:2000],
                severity=sev,
                entity_host=(kv.get("hostName") or kv.get("devName") or "")[:200],
                entity_ip=(kv.get("src") or kv.get("dst") or "")[:80],
                entity_user=(kv.get("usrName") or "")[:160],
                mitre_techniques=sorted({m.upper() for m in _MITRE_RE.findall(body)}),
                iocs=sorted({m.upper() for m in _CVE_RE.findall(body)}),
                raw_payload={"format": "leef", "raw": text[:2000], "ext": kv},
            )

    # Generic RFC 5424 / RFC 3164
    host = ""
    app = "syslog"
    msg = body
    m5424 = _RFC5424_RE.match(body)
    if m5424:
        host, app, msg = m5424.group(1), m5424.group(2), m5424.group(3)
    else:
        m3164 = _RFC3164_RE.match(body)
        if m3164:
            host, app, msg = m3164.group(1), m3164.group(2), m3164.group(3)

    ips = _IP_RE.findall(msg)
    return FindingCreate(
        tenant_id=tenant_id,
        source_id=source_id,
        title=f"[{app}] {msg[:120]}"[:500],
        description=msg[:2000],
        severity=pri_sev,
        entity_host="" if host == "-" else host[:200],
        entity_ip=ips[0][:80] if ips else "",
        mitre_techniques=sorted({m.upper() for m in _MITRE_RE.findall(body)}),
        iocs=sorted({m.upper() for m in _CVE_RE.findall(body)}),
        raw_payload={"format": "syslog", "raw": text[:2000]},
    )


def parse_syslog_batch(
    raw_text: str,
    *,
    source_id: str = "src-syslog-lan",
    tenant_id: str = "default-soc",
    max_lines: int = 200,
) -> list[FindingCreate]:
    items: list[FindingCreate] = []
    for line in (raw_text or "").splitlines():
        if len(items) >= max_lines:
            break
        parsed = parse_syslog_line(line, source_id=source_id, tenant_id=tenant_id)
        if parsed is not None:
            items.append(parsed)
    return items
