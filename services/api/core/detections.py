"""Detection Engineering Studio: Sigma YAML / YARA CRUD, pure-Python live scanner & AI generator."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import wrap_untrusted_tool_result
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.llm_runtime import invoke_tenant_llm
from services.api.db.models import CaseModel, DetectionRuleModel, FindingModel
from services.api.deps import set_tenant_rls

_STARTER_RULES: tuple[dict[str, Any], ...] = (
    {
        "slug": "sigma-encoded-powershell",
        "name": "Encoded PowerShell Execution",
        "rule_type": "sigma",
        "severity": "high",
        "description": "Detects encoded PowerShell command lines or suspicious Office-to-PowerShell spawns.",
        "mitre_techniques": ["T1059.001"],
        "rule_content": (
            "title: Encoded PowerShell Execution\n"
            "status: experimental\n"
            "level: high\n"
            "logsource:\n"
            "  category: process_creation\n"
            "detection:\n"
            "  selection:\n"
            "    title|contains:\n"
            "      - powershell\n"
            "      - encoded\n"
            "      - winword\n"
            "  condition: selection\n"
        ),
    },
    {
        "slug": "yara-credential-access",
        "name": "Suspicious LSASS / Mimikatz Indicators",
        "rule_type": "yara",
        "severity": "critical",
        "description": "Matches credential dumping indicators across finding payloads and titles.",
        "mitre_techniques": ["T1003.001"],
        "rule_content": (
            "rule Suspicious_LSASS_Access {\n"
            "  meta:\n"
            "    severity = \"critical\"\n"
            "  strings:\n"
            "    $a = \"lsass\" nocase\n"
            "    $b = \"mimikatz\" nocase\n"
            "    $c = \"sekurlsa\" nocase\n"
            "  condition:\n"
            "    any of them\n"
            "}\n"
        ),
    },
)

_YARA_STR_RE = re.compile(r'\$(\w+)\s*=\s*"([^"]+)"(\s+nocase)?', re.IGNORECASE)


def _rule_id(tenant_id: str, slug: str) -> str:
    return f"det-{slug}" if tenant_id == "default-soc" else f"det-{slug}-{tenant_id[:8]}"


def _serialize_rule(row: DetectionRuleModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "rule_type": row.rule_type,
        "severity": row.severity,
        "description": row.description,
        "rule_content": row.rule_content,
        "mitre_techniques": list(row.mitre_techniques_json or []),
        "enabled": bool(row.enabled),
        "match_count": row.match_count,
        "last_matched_at_wib": format_wib(row.last_matched_at) if row.last_matched_at else NOT_RECORDED,
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


def _finding_fields(f: FindingModel) -> dict[str, str]:
    raw_txt = json.dumps(f.raw_payload_json or {}, default=str)
    combined = " ".join(
        [
            f.title or "",
            f.description or "",
            f.entity_host or "",
            f.entity_ip or "",
            f.entity_user or "",
            " ".join(f.mitre_techniques_json or []),
            " ".join(f.iocs_json or []),
            raw_txt,
        ]
    )
    return {
        "title": f.title or "",
        "description": f.description or "",
        "entity_host": f.entity_host or "",
        "host": f.entity_host or "",
        "entity_ip": f.entity_ip or "",
        "ip": f.entity_ip or "",
        "entity_user": f.entity_user or "",
        "user": f.entity_user or "",
        "mitre": " ".join(f.mitre_techniques_json or []),
        "iocs": " ".join(f.iocs_json or []),
        "raw": raw_txt,
        "_all": combined,
    }


def _match_value(haystack: str, pattern: str, modifier: str) -> bool:
    h = haystack.lower()
    p = str(pattern).lower()
    if modifier == "startswith":
        return h.startswith(p)
    if modifier == "endswith":
        return h.endswith(p)
    if modifier == "re":
        try:
            return re.search(str(pattern), haystack, re.IGNORECASE) is not None
        except re.error:
            return False
    return p in h


def _match_sigma_selection(sel: Any, fields: dict[str, str]) -> bool:
    if isinstance(sel, list):
        return any(_match_sigma_selection(item, fields) for item in sel)
    if not isinstance(sel, dict):
        return False
    for key, val in sel.items():
        parts = str(key).split("|", 1)
        fname = parts[0].lower()
        mod = parts[1].lower() if len(parts) > 1 else "contains"
        target = fields.get(fname) or fields["_all"]
        patterns = val if isinstance(val, list) else [val]
        if not any(_match_value(target, str(p), mod) for p in patterns):
            return False
    return True


def evaluate_rule_against_findings(
    *, rule_type: str, rule_content: str, findings: list[FindingModel]
) -> list[dict[str, Any]]:
    """Pure-Python Sigma YAML or YARA evaluator over real FindingModel rows."""
    matches: list[dict[str, Any]] = []
    if rule_type == "sigma":
        doc = yaml.safe_load(rule_content)
        if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
            raise ValueError("Sigma rule YAML must contain a 'detection:' mapping.")
        detection = doc["detection"]
        condition = str(detection.get("condition") or "").strip().lower()
        selections = {
            str(k).lower(): v for k, v in detection.items() if str(k).lower() != "condition"
        }
        if not selections:
            raise ValueError("Sigma detection block requires at least one selection.")

        for f in findings:
            fields = _finding_fields(f)
            results = {k: _match_sigma_selection(v, fields) for k, v in selections.items()}
            hit = False
            if not condition or "1 of " in condition or "any of" in condition:
                hit = any(results.values())
            elif "all of" in condition:
                hit = all(results.values())
            else:
                expr = condition
                for k, val in results.items():
                    expr = re.sub(rf"\b{re.escape(k)}\b", "True" if val else "False", expr)
                # Restrict evaluation strictly to boolean literals and operators
                if re.fullmatch(r"[\s()TrueFalseandort]+", expr):
                    hit = bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307
                else:
                    hit = any(results.values())
            if hit:
                matches.append(
                    {
                        "finding_id": f.id,
                        "title": f.title,
                        "severity": f.severity,
                        "entity_host": f.entity_host,
                        "entity_ip": f.entity_ip,
                        "created_at_wib": format_wib(f.created_at),
                    }
                )
        return matches

    # YARA pure-Python string literal matcher
    literals = _YARA_STR_RE.findall(rule_content)
    if not literals:
        raise ValueError("YARA rule must define at least one literal string in 'strings:'.")
    cond_m = re.search(r"condition\s*:\s*(.+?)(?:\}|$)", rule_content, re.IGNORECASE | re.DOTALL)
    cond = (cond_m.group(1).strip().lower() if cond_m else "any of them")
    for f in findings:
        blob = _finding_fields(f)["_all"]
        blob_low = blob.lower()
        found_count = sum(
            1 for _, val, nocase in literals if (val.lower() in blob_low if nocase else val in blob)
        )
        m_num = re.search(r"(\d+)\s+of\s+them", cond)
        if "all of them" in cond:
            hit = found_count == len(literals)
        elif m_num:
            hit = found_count >= int(m_num.group(1))
        else:
            hit = found_count >= 1
        if hit:
            matches.append(
                {
                    "finding_id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "entity_host": f.entity_host,
                    "entity_ip": f.entity_ip,
                    "created_at_wib": format_wib(f.created_at),
                }
            )
    return matches


async def ensure_starter_rules(session: AsyncSession, *, tenant_id: str) -> None:
    await set_tenant_rls(session, tenant_id)
    count_rows = (
        await session.execute(select(DetectionRuleModel.id).where(DetectionRuleModel.tenant_id == tenant_id))
    ).all()
    if count_rows:
        return
    for spec in _STARTER_RULES:
        session.add(
            DetectionRuleModel(
                id=_rule_id(tenant_id, spec["slug"]),
                tenant_id=tenant_id,
                name=spec["name"],
                rule_type=spec["rule_type"],
                severity=spec["severity"],
                description=spec["description"],
                rule_content=spec["rule_content"],
                mitre_techniques_json=list(spec["mitre_techniques"]),
                enabled=True,
                match_count=0,
                created_by="system",
                updated_at=utc_now(),
            )
        )
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
    await set_tenant_rls(session, tenant_id)


async def list_detection_rules(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    await ensure_starter_rules(session, tenant_id=tenant_id)
    rows = (
        await session.execute(
            select(DetectionRuleModel)
            .where(DetectionRuleModel.tenant_id == tenant_id)
            .order_by(DetectionRuleModel.updated_at.desc())
        )
    ).scalars().all()
    return [_serialize_rule(r) for r in rows]


async def create_detection_rule(
    session: AsyncSession,
    *,
    tenant_id: str,
    name: str,
    rule_type: str,
    severity: str,
    description: str,
    rule_content: str,
    mitre_techniques: list[str],
    actor: str,
) -> dict[str, Any]:
    rtype = rule_type.strip().lower()
    if rtype not in {"sigma", "yara"}:
        raise ValueError("rule_type must be 'sigma' or 'yara'.")
    rid = f"det-{uuid.uuid4().hex[:10]}"
    row = DetectionRuleModel(
        id=rid,
        tenant_id=tenant_id,
        name=name.strip(),
        rule_type=rtype,
        severity=severity.strip().lower() or "high",
        description=description.strip(),
        rule_content=rule_content,
        mitre_techniques_json=[m.strip().upper() for m in mitre_techniques if m.strip()],
        enabled=True,
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="detection.rule_saved",
        actor=actor,
        payload={"rule_id": rid, "rule_type": rtype, "name": row.name},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    await session.refresh(row)
    return _serialize_rule(row)


async def update_detection_rule(
    session: AsyncSession,
    *,
    tenant_id: str,
    rule_id: str,
    data: dict[str, Any],
    actor: str,
) -> dict[str, Any]:
    row = await session.get(DetectionRuleModel, rule_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Detection rule '{rule_id}' not found.")
    for field in ("name", "description", "rule_content"):
        if field in data and data[field] is not None:
            setattr(row, field, str(data[field]))
    if data.get("severity"):
        row.severity = str(data["severity"]).strip().lower()
    if data.get("mitre_techniques") is not None:
        row.mitre_techniques_json = [str(m).strip().upper() for m in data["mitre_techniques"] if str(m).strip()]
    if data.get("enabled") is not None:
        row.enabled = bool(data["enabled"])
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="detection.rule_updated",
        actor=actor,
        payload={"rule_id": rule_id, "name": row.name},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    await session.refresh(row)
    return _serialize_rule(row)


async def delete_detection_rule(session: AsyncSession, *, tenant_id: str, rule_id: str, actor: str) -> None:
    row = await session.get(DetectionRuleModel, rule_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Detection rule '{rule_id}' not found.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="detection.rule_deleted",
        actor=actor,
        payload={"rule_id": rule_id, "name": row.name},
    )
    await session.commit()


async def scan_detection_rule(
    session: AsyncSession, *, tenant_id: str, rule_id: str, actor: str
) -> dict[str, Any]:
    await ensure_starter_rules(session, tenant_id=tenant_id)
    row = await session.get(DetectionRuleModel, rule_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Detection rule '{rule_id}' not found.")
    findings = (
        await session.execute(select(FindingModel).where(FindingModel.tenant_id == tenant_id))
    ).scalars().all()
    matches = evaluate_rule_against_findings(
        rule_type=row.rule_type, rule_content=row.rule_content, findings=list(findings)
    )
    row.match_count = len(matches)
    if matches:
        row.last_matched_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="detection.rule_scanned",
        actor=actor,
        payload={"rule_id": rule_id, "scanned": len(findings), "matches": len(matches)},
    )
    await session.commit()
    return {
        "rule_id": row.id,
        "rule_name": row.name,
        "rule_type": row.rule_type,
        "scanned_findings": len(findings),
        "match_count": len(matches),
        "matches": matches[:50],
    }


async def generate_ai_detection_rule(
    session: AsyncSession,
    *,
    tenant_id: str,
    rule_type: str,
    prompt_context: str,
    case_id: str | None = None,
    finding_id: str | None = None,
    actor: str,
) -> dict[str, Any]:
    rtype = rule_type.strip().lower()
    if rtype not in {"sigma", "yara"}:
        raise ValueError("rule_type must be 'sigma' or 'yara'.")
    evidence: dict[str, Any] = {"analyst_prompt": prompt_context}
    if case_id:
        c = await session.get(CaseModel, case_id)
        if c and c.tenant_id == tenant_id:
            evidence["case"] = {"id": c.id, "title": c.title, "severity": c.severity}
    if finding_id:
        f = await session.get(FindingModel, finding_id)
        if f and f.tenant_id == tenant_id:
            evidence["finding"] = {
                "title": f.title,
                "description": f.description,
                "host": f.entity_host,
                "ip": f.entity_ip,
                "mitre": f.mitre_techniques_json,
            }
    wrapped = wrap_untrusted_tool_result("soc-database", "detection_evidence", json.dumps(evidence))
    fmt_hint = (
        "Output ONLY a valid Sigma YAML rule with title, level, logsource, detection (selection + condition)."
        if rtype == "sigma"
        else "Output ONLY a valid YARA rule with meta, strings ($a = \"...\" nocase), and condition."
    )
    res = await invoke_tenant_llm(
        session,
        tenant_id=tenant_id,
        tier="L2",
        messages=[
            {"role": "system", "content": f"You are a SOC Detection Engineer. {fmt_hint} No markdown prose."},
            {"role": "user", "content": f"Draft a {rtype.upper()} rule strictly from this evidence:\n{wrapped}"},
        ],
        max_tokens=360,
        actor=actor,
    )
    raw = res["content"].strip()
    raw = re.sub(r"^```(?:yaml|yml|yara)?\s*", "", raw, flags=re.IGNORECASE)
    raw = re.sub(r"\s*```$", "", raw).strip()
    return {
        "rule_type": rtype,
        "draft_content": raw,
        "model": res["model"],
        "latency_ms": res["latency_ms"],
        "usage": res["usage"],
    }
