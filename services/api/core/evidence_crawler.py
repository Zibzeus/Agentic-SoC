"""Smart Gate + Vendor-Agnostic Active 3-Stage Evidence Crawler (API/TI/Memory -> Read-Only MCP -> AI Synthesis)."""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import wrap_untrusted_tool_result
from packages.shared.runtime_config import (
    get_bool_setting,
    get_int_setting,
    get_list_setting,
    get_str_setting,
)
from packages.shared.schemas import ClaimVerification, EpistemicBrief, FindingCreate
from packages.shared.time_utils import format_wib, utc_now
from services.api.core.enrichment import enrich_ioc
from services.api.core.governance import append_ledger_entry
from services.api.core.integrations import (
    _decrypt_integration_secrets,
    discover_integration_tools,
    invoke_integration_tool,
)
from services.api.core.llm_runtime import invoke_tenant_llm, should_use_live_llm
from services.api.core.memory import recall_verdicts
from services.api.db.models import (
    CaseModel,
    EvidenceCrawlModel,
    FindingModel,
    IntegrationModel,
    ScheduledJobModel,
)
from services.connectors.pull_adapters import PULL_ADAPTER_IDS, fetch_entity_evidence

_SEV_ORDER: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_BLOCKED_MCP_TOKENS = (
    "isolate", "contain", "block", "disable", "delete", "remove", "kill",
    "exec", "rtr", "quarantine", "reset", "update", "create", "write",
    "patch", "drop", "approve", "reject", "ban", "revoke",
)

_READONLY_MCP_HINTS = (
    "get", "list", "search", "query", "lookup", "find", "fetch", "describe",
    "inspect", "read", "enrich", "check", "info", "status", "detail",
    "alert", "detect", "device", "host", "event", "ioc",
)


def is_readonly_mcp_tool(tool_name: str) -> bool:
    """Allow only strictly read-only MCP tool names during automated evidence crawling."""
    low = (tool_name or "").lower().strip()
    if not low:
        return False
    if any(tok in low for tok in _BLOCKED_MCP_TOKENS):
        return False
    return any(h in low for h in _READONLY_MCP_HINTS)


async def evaluate_passive_gate(
    session: AsyncSession,
    *,
    tenant_id: str,
    finding: FindingCreate,
) -> tuple[bool, str]:
    """Smart Gate for passive Syslog/Webhook ingest: drop noise below min severity and dedup bursts."""
    min_sev = get_str_setting("passive_min_ingest_severity", "PASSIVE_MIN_INGEST_SEVERITY", "low").lower().strip()
    if _SEV_ORDER.get(finding.severity.value, 2) < _SEV_ORDER.get(min_sev, 1):
        return False, "dropped_below_min_severity"

    window_min = get_int_setting("passive_dedup_window_minutes", "PASSIVE_DEDUP_WINDOW_MINUTES", 15)
    if window_min > 0:
        cutoff = utc_now() - timedelta(minutes=window_min)
        existing = (
            await session.execute(
                select(FindingModel.id)
                .where(
                    FindingModel.tenant_id == tenant_id,
                    FindingModel.title == finding.title,
                    FindingModel.entity_host == finding.entity_host,
                    FindingModel.entity_ip == finding.entity_ip,
                    FindingModel.created_at >= cutoff,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if existing is not None:
            return False, "dedup_suppressed"

    return True, "accepted"


def _serialize_crawl(row: EvidenceCrawlModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "finding_id": row.finding_id,
        "case_id": row.case_id,
        "trigger_mode": row.trigger_mode,
        "status": row.status,
        "evidence_count": int(row.evidence_count),
        "mcp_calls": int(row.mcp_calls),
        "duration_ms": int(row.duration_ms),
        "stages": list(row.stages_json or []),
        "blind_spots": list(row.blind_spots_json or []),
        "ai_summary": row.ai_summary or "",
        "triggered_by": row.triggered_by,
        "created_at_wib": format_wib(row.created_at),
    }


def _match_tool_args(schema: dict[str, Any] | None, *, ip: str, host: str, user: str, ioc: str) -> dict[str, Any]:
    props = (schema or {}).get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return {"query": host or ip or ioc or user}
    args: dict[str, Any] = {}
    for key in props:
        lk = key.lower()
        if "ip" in lk and ip:
            args[key] = ip
        elif ("host" in lk or "device" in lk) and host:
            args[key] = host
        elif "user" in lk and user:
            args[key] = user
        elif ("ioc" in lk or "indicator" in lk or "value" in lk) and (ioc or ip):
            args[key] = ioc or ip
        elif ("query" in lk or lk in {"q", "search", "filter"}) and (host or ip or ioc or user):
            args[key] = host or ip or ioc or user
    return args


async def run_active_evidence_crawl(
    session: AsyncSession,
    *,
    tenant_id: str,
    finding_id: str | None = None,
    case_id: str | None = None,
    actor: str = "system",
    trigger_mode: str = "manual",
    run_ai_synthesis: bool | None = None,
) -> dict[str, Any]:
    """Execute bounded 3-stage evidence crawl for a finding or case (strictly read-only)."""
    t_start = time.monotonic()
    finding: FindingModel | None = None
    case: CaseModel | None = None
    related_findings: list[FindingModel] = []

    if finding_id:
        finding = await session.get(FindingModel, finding_id)
        if finding is None or finding.tenant_id != tenant_id:
            raise LookupError(f"Finding '{finding_id}' not found.")
        related_findings = [finding]
        if finding.case_id:
            case = await session.get(CaseModel, finding.case_id)
    if case_id:
        case = await session.get(CaseModel, case_id)
        if case is None or case.tenant_id != tenant_id:
            raise LookupError(f"Case '{case_id}' not found.")
        c_rows = (
            await session.execute(
                select(FindingModel).where(FindingModel.tenant_id == tenant_id, FindingModel.case_id == case_id)
            )
        ).scalars().all()
        if c_rows:
            related_findings = list(c_rows)
            if finding is None:
                finding = c_rows[0]

    if finding is None and case is None:
        raise ValueError("Provide finding_id or case_id to crawl evidence.")

    entity_host = next((f.entity_host for f in related_findings if f.entity_host), "")
    entity_ip = next((f.entity_ip for f in related_findings if f.entity_ip), "")
    entity_user = next((f.entity_user for f in related_findings if f.entity_user), "")
    ext_id = next((f.external_id for f in related_findings if f.external_id), None)
    all_iocs = list(dict.fromkeys(v for f in related_findings for v in (f.iocs_json or []) if v))
    title = finding.title if finding else (case.title if case else "Detection")

    all_ints = (
        await session.execute(
            select(IntegrationModel).where(IntegrationModel.tenant_id == tenant_id, IntegrationModel.enabled.is_(True))
        )
    ).scalars().all()
    pull_ints = [i for i in all_ints if (i.base_id or i.id).lower() in PULL_ADAPTER_IDS]
    mcp_ints = [i for i in all_ints if i.transport in {"http", "stdio"}]

    # --- STAGE 1: Parallel deterministic API + TI + Memory lookups (0 LLM tokens) ---
    stage1_items: list[dict[str, Any]] = []
    blind_spots: list[str] = []

    if pull_ints:
        async def _run_api(it: IntegrationModel) -> dict[str, Any]:
            t0 = time.monotonic()
            aid = (it.base_id or it.id).lower()
            try:
                secrets = _decrypt_integration_secrets(it)
                res = await fetch_entity_evidence(
                    aid,
                    dict(it.config_json or {}),
                    secrets,
                    entity_host=entity_host,
                    entity_ip=entity_ip,
                    entity_user=entity_user,
                    external_id=ext_id,
                    iocs=all_iocs,
                )
            except Exception as exc:
                res = {"adapter": aid, "ok": False, "items": [], "summary": str(exc)[:180]}
            return {
                "source": it.name,
                "adapter": aid,
                "kind": "api_context",
                "ok": bool(res.get("ok")),
                "hit_count": len(res.get("items") or []),
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "summary": str(res.get("summary") or ""),
            }

        stage1_items.extend(await asyncio.gather(*[_run_api(it) for it in pull_ints]))
    else:
        blind_spots.append("No active SIEM/EDR/NDR API integration configured for live entity context.")

    ti_targets: list[tuple[str, str]] = []
    if entity_ip:
        ti_targets.append(("ip", entity_ip))
    for v in all_iocs[:3]:
        if v == entity_ip:
            continue
        itype = "hash" if len(v) in {32, 40, 64} and all(c in "0123456789abcdefABCDEF" for c in v) else "ip" if v.count(".") == 3 else "cve" if v.upper().startswith("CVE-") else "domain"
        ti_targets.append((itype, v))

    for itype, val in ti_targets[:3]:
        t0 = time.monotonic()
        try:
            enr = await enrich_ioc(session, tenant_id=tenant_id, ioc_type=itype, value=val, actor=actor)
            hit_cnt = len(enr.get("local_watchlist_hits") or []) + sum(
                1 for r in (enr.get("results") or []) if r.get("verdict") in {"malicious", "suspicious"}
            )
            byok_sum = "; ".join(f"{r['provider']}:{r['verdict']}" for r in (enr.get("results") or []))
            stage1_items.append({
                "source": f"TI ({val})",
                "adapter": "ti_enrichment",
                "kind": "threat_intel",
                "ok": True,
                "hit_count": hit_cnt,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "summary": f"Watchlist hits={len(enr.get('local_watchlist_hits') or [])}{f' · {byok_sum}' if byok_sum else ''}",
            })
        except Exception as exc:
            stage1_items.append({
                "source": f"TI ({val})",
                "adapter": "ti_enrichment",
                "kind": "threat_intel",
                "ok": False,
                "hit_count": 0,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "summary": str(exc)[:180],
            })

    t0 = time.monotonic()
    recalled = await recall_verdicts(session, tenant_id=tenant_id, query=f"{entity_host} {entity_ip} {title}", top_k=3)
    stage1_items.append({
        "source": "Verdict Memory (pgvector)",
        "adapter": "verdict_memory",
        "kind": "memory",
        "ok": True,
        "hit_count": len(recalled),
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "summary": f"Recalled {len(recalled)} historical verdict(s).",
    })

    # --- STAGE 2: Bounded Read-Only MCP Tools ---
    max_mcp = get_int_setting("active_crawl_max_mcp_calls", "ACTIVE_CRAWL_MAX_MCP_CALLS", 3)
    stage2_items: list[dict[str, Any]] = []
    mcp_calls = 0

    if max_mcp > 0 and mcp_ints:
        first_ioc = all_iocs[0] if all_iocs else ""
        for it in mcp_ints:
            if mcp_calls >= max_mcp:
                break
            try:
                disc = await asyncio.wait_for(
                    discover_integration_tools(session, tenant_id=tenant_id, integration_id=it.id),
                    timeout=10.0,
                )
                tools = list(disc.get("tools") or [])
            except Exception as exc:
                stage2_items.append({
                    "source": it.name,
                    "tool": "discover",
                    "ok": False,
                    "hit_count": 0,
                    "latency_ms": 0,
                    "summary": f"MCP discover skipped: {str(exc)[:160]}",
                })
                continue

            for tool in tools:
                if mcp_calls >= max_mcp:
                    break
                tname = str(tool.get("name") or "")
                if not is_readonly_mcp_tool(tname):
                    continue
                t_args = _match_tool_args(tool.get("inputSchema"), ip=entity_ip, host=entity_host, user=entity_user, ioc=first_ioc)
                if not t_args:
                    continue
                t_mcp = time.monotonic()
                mcp_calls += 1
                try:
                    call_res = await asyncio.wait_for(
                        invoke_integration_tool(
                            session,
                            tenant_id=tenant_id,
                            integration_id=it.id,
                            tool_name=tname,
                            arguments=t_args,
                            actor=f"crawler:{actor}",
                        ),
                        timeout=10.0,
                    )
                    stage2_items.append({
                        "source": it.name,
                        "tool": tname,
                        "ok": True,
                        "hit_count": 1,
                        "latency_ms": int((time.monotonic() - t_mcp) * 1000),
                        "summary": str(call_res.get("result") or call_res)[:240],
                    })
                except Exception as exc:
                    stage2_items.append({
                        "source": it.name,
                        "tool": tname,
                        "ok": False,
                        "hit_count": 0,
                        "latency_ms": int((time.monotonic() - t_mcp) * 1000),
                        "summary": str(exc)[:180],
                    })
    elif not mcp_ints:
        blind_spots.append("No active read-only MCP servers connected for Stage 2 tool crawling.")

    evidence_count = sum(int(i.get("hit_count") or 0) for i in [*stage1_items, *stage2_items] if i.get("ok"))

    # --- STAGE 3: 1x Bounded AI Epistemic Synthesis ---
    want_ai = get_bool_setting("active_crawl_ai_synthesis", "ACTIVE_CRAWL_AI_SYNTHESIS", True) if run_ai_synthesis is None else run_ai_synthesis
    ai_summary = ""
    stage3_items: list[dict[str, Any]] = []
    digest = json.dumps({"stage1": stage1_items, "stage2": stage2_items, "blind_spots": blind_spots})
    if want_ai and should_use_live_llm():
        t_ai = time.monotonic()
        try:
            wrapped = wrap_untrusted_tool_result("evidence-crawler", "stages_1_2", digest)
            llm_res = await invoke_tenant_llm(
                session,
                tenant_id=tenant_id,
                tier="L1",
                messages=[
                    {"role": "system", "content": "Summarize gathered SOC evidence in 2 concise sentences. Cite only provided counts; never invent missing telemetry."},
                    {"role": "user", "content": f"Detection: {title}\nHost: {entity_host or 'Not recorded'} IP: {entity_ip or 'Not recorded'}\n{wrapped}"},
                ],
                max_tokens=220,
                actor=actor,
            )
            ai_summary = str(llm_res.get("content") or "").strip()
            stage3_items.append({
                "source": f"AI Synthesis ({llm_res.get('model')})",
                "kind": "ai_synthesis",
                "ok": True,
                "hit_count": 1 if ai_summary else 0,
                "latency_ms": int((time.monotonic() - t_ai) * 1000),
                "summary": ai_summary[:260] or "Empty synthesis returned.",
            })
        except Exception as exc:
            stage3_items.append({
                "source": "AI Synthesis",
                "kind": "ai_synthesis",
                "ok": False,
                "hit_count": 0,
                "latency_ms": int((time.monotonic() - t_ai) * 1000),
                "summary": str(exc)[:180],
            })
    else:
        ai_summary = f"Deterministic crawl collected {evidence_count} evidence hit(s) across {len(stage1_items)} Stage-1 lookup(s) and {mcp_calls} read-only MCP call(s)."
        stage3_items.append({
            "source": "Deterministic Summary",
            "kind": "summary",
            "ok": True,
            "hit_count": evidence_count,
            "latency_ms": 0,
            "summary": ai_summary,
        })

    stages = [
        {"stage": 1, "name": "API, Threat Intel & Memory (Parallel)", "items": stage1_items},
        {"stage": 2, "name": f"Bounded Read-Only MCP Tools ({mcp_calls}/{max_mcp})", "items": stage2_items},
        {"stage": 3, "name": "Epistemic Synthesis", "items": stage3_items},
    ]

    crawl_id = f"crawl-{uuid.uuid4().hex[:12]}"
    duration_ms = int((time.monotonic() - t_start) * 1000)

    if case is not None and case.tenant_id == tenant_id:
        brief = EpistemicBrief.model_validate(case.epistemic_brief_json or {})
        existing_refs = {c.evidence_ref for c in brief.claims}
        for item in [*stage1_items, *stage2_items]:
            if item.get("ok") and int(item.get("hit_count") or 0) > 0:
                ref = f"crawl:{crawl_id}:{item.get('adapter') or item.get('tool') or item.get('source')}"
                if ref not in existing_refs:
                    brief.claims.append(
                        ClaimVerification(
                            claim=str(item.get("summary") or "")[:280],
                            evidence_ref=ref,
                            status="verified",
                        )
                    )
                    existing_refs.add(ref)
        brief.what_it_cannot_see = list(dict.fromkeys([*brief.what_it_cannot_see, *blind_spots]))
        case.epistemic_brief_json = brief.model_dump()
        case.updated_at = utc_now()

    row = EvidenceCrawlModel(
        id=crawl_id,
        tenant_id=tenant_id,
        finding_id=finding.id if finding else None,
        case_id=case.id if case else None,
        trigger_mode=trigger_mode,
        status="completed",
        evidence_count=evidence_count,
        mcp_calls=mcp_calls,
        duration_ms=duration_ms,
        stages_json=stages,
        blind_spots_json=blind_spots,
        ai_summary=ai_summary,
        triggered_by=actor,
        created_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="evidence.crawled",
        actor=actor,
        case_id=case.id if case else None,
        payload={
            "crawl_id": crawl_id,
            "finding_id": finding.id if finding else None,
            "trigger_mode": trigger_mode,
            "evidence_count": evidence_count,
            "mcp_calls": mcp_calls,
            "duration_ms": duration_ms,
        },
    )
    await session.commit()
    return _serialize_crawl(row)


async def list_evidence_crawls(
    session: AsyncSession,
    *,
    tenant_id: str,
    finding_id: str | None = None,
    case_id: str | None = None,
    limit: int = 30,
) -> list[dict[str, Any]]:
    stmt = select(EvidenceCrawlModel).where(EvidenceCrawlModel.tenant_id == tenant_id)
    if finding_id:
        stmt = stmt.where(EvidenceCrawlModel.finding_id == finding_id)
    if case_id:
        stmt = stmt.where(EvidenceCrawlModel.case_id == case_id)
    stmt = stmt.order_by(EvidenceCrawlModel.created_at.desc()).limit(max(1, min(int(limit), 100)))
    rows = (await session.execute(stmt)).scalars().all()
    return [_serialize_crawl(r) for r in rows]


async def get_datafeed_status(session: AsyncSession, *, tenant_id: str) -> dict[str, Any]:
    ints = (
        await session.execute(
            select(IntegrationModel).where(IntegrationModel.tenant_id == tenant_id, IntegrationModel.enabled.is_(True))
        )
    ).scalars().all()
    pull_count = sum(1 for i in ints if (i.base_id or i.id).lower() in PULL_ADAPTER_IDS)
    mcp_count = sum(1 for i in ints if i.transport in {"http", "stdio"})
    siem_job = (
        await session.execute(
            select(ScheduledJobModel).where(
                ScheduledJobModel.tenant_id == tenant_id,
                ScheduledJobModel.job_kind == "siem_poll",
            )
        )
    ).scalar_one_or_none()
    total_crawls = int(
        (await session.execute(select(func.count(EvidenceCrawlModel.id)).where(EvidenceCrawlModel.tenant_id == tenant_id))).scalar() or 0
    )
    total_findings = int(
        (await session.execute(select(func.count(FindingModel.id)).where(FindingModel.tenant_id == tenant_id))).scalar() or 0
    )
    return {
        "syslog_enabled": get_bool_setting("syslog_listener_enabled", "SYSLOG_LISTENER_ENABLED", True),
        "syslog_port": int(os.getenv("SYSLOG_PORT", "5514")),
        "syslog_allowed_cidrs": get_list_setting(
            "syslog_allowed_cidrs",
            "SYSLOG_ALLOWED_CIDRS",
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32"],
        ),
        "passive_min_ingest_severity": get_str_setting("passive_min_ingest_severity", "PASSIVE_MIN_INGEST_SEVERITY", "low"),
        "passive_dedup_window_minutes": get_int_setting("passive_dedup_window_minutes", "PASSIVE_DEDUP_WINDOW_MINUTES", 15),
        "active_crawl_auto_severities": get_list_setting(
            "active_crawl_auto_severities", "ACTIVE_CRAWL_AUTO_SEVERITIES", ["critical", "high"]
        ),
        "active_crawl_max_mcp_calls": get_int_setting("active_crawl_max_mcp_calls", "ACTIVE_CRAWL_MAX_MCP_CALLS", 3),
        "active_crawl_ai_synthesis": get_bool_setting("active_crawl_ai_synthesis", "ACTIVE_CRAWL_AI_SYNTHESIS", True),
        "siem_poll_enabled": bool(siem_job.enabled) if siem_job else False,
        "active_pull_connectors": pull_count,
        "active_mcp_servers": mcp_count,
        "total_crawls": total_crawls,
        "total_findings": total_findings,
    }
