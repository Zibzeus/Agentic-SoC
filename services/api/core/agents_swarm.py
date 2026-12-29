"""DB-backed Custom Agents, reusable SOC Skills Library, and parallel Agent Swarm engine."""

from __future__ import annotations

import asyncio
import re
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.definitions import load_all_agents, wrap_untrusted_tool_result
from packages.shared.runtime_config import get_float_setting, get_int_setting
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.llm_runtime import invoke_tenant_llm, should_use_live_llm
from services.api.core.memory import recall_verdicts
from services.api.core.skill_supply_chain import (
    CURATED_BY_SLUG,
    CURATED_SOC_CATALOG,
    audit_skill_content,
    fetch_github_skill_md,
    parse_skill_markdown,
)
from services.api.db.models import (
    AgentSkillModel,
    AgentSwarmModel,
    CaseModel,
    CustomAgentModel,
    FindingModel,
    SwarmRunModel,
)
from services.api.deps import set_tenant_rls

REPO_ROOT = Path(__file__).resolve().parents[3]

BUILTIN_SKILLS: list[dict[str, Any]] = [
    {
        "slug": "mitre-attack-mapper",
        "name": "MITRE ATT&CK Mapper",
        "category": "triage",
        "description": "Maps alert behaviors, command lines, and kill-chain stages to MITRE ATT&CK techniques.",
        "instructions": "Identify grounded ATT&CK technique IDs strictly from recorded fields. Flag missing evidence as 'Not recorded'.",
        "required_tools": ["list_findings", "get_finding"],
    },
    {
        "slug": "ioc-enrichment",
        "name": "IOC & Threat Intel Enricher",
        "category": "intel",
        "description": "Cross-checks IPs, domains, hashes, and CVEs against local Threat Intel and KEV watchlists.",
        "instructions": "Match recorded observables against local watchlists without fabricating external reputation scores.",
        "required_tools": ["ti_lookup_ioc", "list_findings"],
    },
    {
        "slug": "epistemic-falsifier",
        "name": "Epistemic Hypothesis Falsifier",
        "category": "investigation",
        "description": "Generates competing malicious vs benign hypotheses with explicit falsification criteria.",
        "instructions": "State what evidence would disprove each hypothesis and list concrete missing telemetry under 'Would Settle It'.",
        "required_tools": ["get_case", "recall_verdicts"],
    },
    {
        "slug": "kql-spl-query-builder",
        "name": "KQL / SPL / OCSF Query Builder",
        "category": "hunting",
        "description": "Drafts SIEM-agnostic pivot queries targeting observed hosts, IPs, and user identities.",
        "instructions": "Produce parameterized read-only hunt queries aligned to recorded entities and UTC time windows.",
        "required_tools": ["siem_search_alerts", "list_findings"],
    },
    {
        "slug": "malware-triage",
        "name": "Malware & Script Triage",
        "category": "investigation",
        "description": "Analyzes suspicious scripts, LOLBins, hashes, and persistence artifacts.",
        "instructions": "Summarize observed execution indicators conservatively; never speculate on uncollected memory dumps.",
        "required_tools": ["get_finding", "ti_lookup_ioc"],
    },
    {
        "slug": "executive-brief-writer",
        "name": "Executive Brief & WIB Reporter",
        "category": "reporting",
        "description": "Synthesizes technical findings into concise executive summaries with WIB timestamps.",
        "instructions": "Keep findings factual, separate verified facts from open hypotheses, and state blind spots clearly.",
        "required_tools": ["get_case", "verify_ledger"],
    },
]


def _slugify(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.lower().strip()).strip("-")
    return cleaned[:48] or uuid.uuid4().hex[:8]


def _scoped_id(prefix: str, slug: str, tenant_id: str) -> str:
    if tenant_id == "default-soc":
        return f"{prefix}-{slug}"
    return f"{prefix}-{slug}-{tenant_id[:8]}"


def _serialize_skill(row: AgentSkillModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "category": row.category,
        "description": row.description,
        "instructions": row.instructions,
        "required_tools": list(row.required_tools_json or []),
        "is_builtin": bool(row.is_builtin),
        "enabled": bool(row.enabled),
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


def _serialize_agent(row: CustomAgentModel, skills_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
    skill_ids = list(row.skill_ids_json or [])
    attached = [skills_map[sid] for sid in skill_ids if sid in skills_map]
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "tier": row.tier,
        "description": row.description,
        "system_prompt": row.system_prompt,
        "autonomy_cap": row.autonomy_cap,
        "max_steps": int(row.max_steps),
        "model_override": row.model_override or "",
        "needs": list(row.tools_json or []),
        "tools": list(row.tools_json or []),
        "skill_ids": skill_ids,
        "skills": attached,
        "is_builtin": bool(row.is_builtin),
        "enabled": bool(row.enabled),
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


def _serialize_swarm(row: AgentSwarmModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "description": row.description,
        "coordinator_agent_id": row.coordinator_agent_id,
        "member_agent_ids": list(row.member_agent_ids_json or []),
        "max_rounds": int(row.max_rounds),
        "budget_usd": float(row.budget_usd),
        "enabled": bool(row.enabled),
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


def _serialize_swarm_run(row: SwarmRunModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "swarm_id": row.swarm_id,
        "swarm_name": row.swarm_name,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "objective": row.objective,
        "status": row.status,
        "rounds_completed": int(row.rounds_completed),
        "spent_usd": round(float(row.spent_usd), 6),
        "member_outputs": list(row.member_outputs_json or []),
        "synthesis": row.synthesis,
        "created_by": row.created_by,
        "started_at_wib": format_wib(row.started_at),
        "completed_at_wib": format_wib(row.completed_at) if row.completed_at else NOT_RECORDED,
    }


async def ensure_builtin_seed(session: AsyncSession, *, tenant_id: str) -> None:
    await set_tenant_rls(session, tenant_id)
    existing_skills = set(
        (
            await session.execute(select(AgentSkillModel.id).where(AgentSkillModel.tenant_id == tenant_id))
        )
        .scalars()
        .all()
    )
    dirty = False
    if not existing_skills:
        for item in BUILTIN_SKILLS:
            sid = _scoped_id("skill", item["slug"], tenant_id)
            if sid not in existing_skills:
                session.add(
                    AgentSkillModel(
                        id=sid,
                        tenant_id=tenant_id,
                        name=item["name"],
                        category=item["category"],
                        description=item["description"],
                        instructions=item["instructions"],
                        required_tools_json=item["required_tools"],
                        is_builtin=True,
                        enabled=True,
                        created_by="system",
                        updated_at=utc_now(),
                    )
                )
                dirty = True

    existing_agents = set(
        (
            await session.execute(select(CustomAgentModel.id).where(CustomAgentModel.tenant_id == tenant_id))
        )
        .scalars()
        .all()
    )
    if not existing_agents:
        default_skill_by_agent = {
            "triage": ["mitre-attack-mapper"],
            "investigator": ["epistemic-falsifier", "malware-triage"],
            "correlator": ["kql-spl-query-builder", "mitre-attack-mapper"],
            "threat_intel": ["ioc-enrichment"],
            "responder": ["executive-brief-writer"],
            "reporter": ["executive-brief-writer"],
        }
        yaml_agents = load_all_agents(REPO_ROOT / "agents" / "manifests")
        for aid_slug, ag in yaml_agents.items():
            aid = _scoped_id("agent", aid_slug, tenant_id)
            if aid not in existing_agents:
                skill_ids = [
                    _scoped_id("skill", s, tenant_id) for s in default_skill_by_agent.get(aid_slug, [])
                ]
                session.add(
                    CustomAgentModel(
                        id=aid,
                        tenant_id=tenant_id,
                        name=ag.name,
                        tier=ag.tier,
                        description=ag.description,
                        system_prompt=ag.system,
                        autonomy_cap=ag.autonomy_cap,
                        max_steps=ag.max_steps,
                        model_override="",
                        tools_json=list(ag.needs),
                        skill_ids_json=skill_ids,
                        is_builtin=True,
                        enabled=True,
                        created_by="system",
                        updated_at=utc_now(),
                    )
                )
                dirty = True

    if dirty:
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
        await set_tenant_rls(session, tenant_id)


# --- Skills CRUD ---


async def list_skills(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    rows = (
        await session.execute(
            select(AgentSkillModel)
            .where(AgentSkillModel.tenant_id == tenant_id)
            .order_by(AgentSkillModel.is_builtin.desc(), AgentSkillModel.name.asc())
        )
    ).scalars().all()
    return [_serialize_skill(r) for r in rows]


async def create_skill(session: AsyncSession, *, tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    name = str(data["name"]).strip()
    description = str(data.get("description") or "").strip()
    instructions = str(data.get("instructions") or "").strip()
    audit = audit_skill_content(name=name, description=description, instructions=instructions)
    if audit["verdict"] == "blocked":
        reasons = "; ".join(f["message"] for f in audit["findings"] if f["severity"] == "critical")
        raise ValueError(f"Skill blocked by security auditor: {reasons}")
    slug = _slugify(name)
    sid = f"skill-{slug}-{uuid.uuid4().hex[:6]}"
    row = AgentSkillModel(
        id=sid,
        tenant_id=tenant_id,
        name=name,
        category=str(data.get("category") or "general").strip(),
        description=description,
        instructions=instructions,
        required_tools_json=[str(t).strip() for t in (data.get("required_tools") or []) if str(t).strip()],
        is_builtin=False,
        enabled=bool(data.get("enabled", True)),
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="skill.created",
        actor=actor,
        payload={"skill_id": sid, "name": row.name, "category": row.category, "audit_verdict": audit["verdict"]},
    )
    await session.commit()
    await session.refresh(row)
    return _serialize_skill(row)


async def update_skill(
    session: AsyncSession, *, tenant_id: str, skill_id: str, data: dict[str, Any], actor: str
) -> dict[str, Any]:
    row = await session.get(AgentSkillModel, skill_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Skill '{skill_id}' not found.")
    next_name = str(data["name"]).strip() if data.get("name") is not None else row.name
    next_desc = str(data["description"]).strip() if data.get("description") is not None else row.description
    next_inst = str(data["instructions"]).strip() if data.get("instructions") is not None else row.instructions
    audit = audit_skill_content(name=next_name, description=next_desc, instructions=next_inst)
    if audit["verdict"] == "blocked":
        reasons = "; ".join(f["message"] for f in audit["findings"] if f["severity"] == "critical")
        raise ValueError(f"Skill blocked by security auditor: {reasons}")
    row.name = next_name
    row.description = next_desc
    row.instructions = next_inst
    if data.get("category") is not None:
        row.category = str(data["category"]).strip()
    if "required_tools" in data and data["required_tools"] is not None:
        row.required_tools_json = [str(t).strip() for t in data["required_tools"] if str(t).strip()]
    if "enabled" in data and data["enabled"] is not None:
        row.enabled = bool(data["enabled"])
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="skill.updated",
        actor=actor,
        payload={"skill_id": skill_id, "enabled": row.enabled, "audit_verdict": audit["verdict"]},
    )
    await session.commit()
    await session.refresh(row)
    return _serialize_skill(row)


async def list_curated_catalog(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    rows = (
        await session.execute(select(AgentSkillModel).where(AgentSkillModel.tenant_id == tenant_id))
    ).scalars().all()
    existing_ids = {r.id for r in rows}
    existing_names = {r.name.lower() for r in rows}
    out = []
    for item in CURATED_SOC_CATALOG:
        expected_id = _scoped_id("skill", item["slug"], tenant_id)
        installed = expected_id in existing_ids or item["name"].lower() in existing_names
        out.append({**item, "installed": installed})
    return out


async def preview_skill_import(
    *,
    raw_markdown: str | None = None,
    github_url: str | None = None,
    catalog_slug: str | None = None,
) -> dict[str, Any]:
    if catalog_slug:
        item = CURATED_BY_SLUG.get(catalog_slug.strip())
        if item is None:
            raise ValueError(f"Unknown curated catalog slug '{catalog_slug}'.")
        parsed = {
            "name": item["name"],
            "category": item["category"],
            "description": item["description"],
            "instructions": item["instructions"],
            "required_tools": list(item["required_tools"]),
        }
        source_ref = f"catalog:{item['slug']}"
    elif github_url and github_url.strip():
        fetched, resolved = await fetch_github_skill_md(github_url.strip())
        parsed = parse_skill_markdown(fetched)
        source_ref = resolved
    elif raw_markdown and raw_markdown.strip():
        parsed = parse_skill_markdown(raw_markdown)
        source_ref = "paste:SKILL.md"
    else:
        raise ValueError("Provide catalog_slug, github_url, or raw_markdown.")

    audit = audit_skill_content(
        name=parsed["name"],
        description=parsed["description"],
        instructions=parsed["instructions"],
    )
    return {"parsed": parsed, "audit": audit, "source_ref": source_ref}


async def import_skill(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor: str,
    raw_markdown: str | None = None,
    github_url: str | None = None,
    catalog_slug: str | None = None,
) -> dict[str, Any]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    preview = await preview_skill_import(
        raw_markdown=raw_markdown,
        github_url=github_url,
        catalog_slug=catalog_slug,
    )
    audit = preview["audit"]
    if audit["verdict"] == "blocked":
        reasons = "; ".join(f["message"] for f in audit["findings"] if f["severity"] == "critical")
        raise ValueError(f"Skill import blocked by security auditor: {reasons}")

    parsed = preview["parsed"]
    if catalog_slug:
        expected_id = _scoped_id("skill", catalog_slug.strip(), tenant_id)
        existing = await session.get(AgentSkillModel, expected_id)
        if existing is not None and existing.tenant_id == tenant_id:
            return {"skill": _serialize_skill(existing), "audit": audit, "already_installed": True}
        sid = expected_id
    else:
        sid = f"skill-{_slugify(parsed['name'])}-{uuid.uuid4().hex[:6]}"

    row = AgentSkillModel(
        id=sid,
        tenant_id=tenant_id,
        name=parsed["name"],
        category=parsed["category"],
        description=parsed["description"],
        instructions=parsed["instructions"],
        required_tools_json=list(parsed["required_tools"]),
        is_builtin=False,
        enabled=True,
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="skill.imported",
        actor=actor,
        payload={
            "skill_id": sid,
            "name": row.name,
            "source_ref": preview["source_ref"],
            "audit_verdict": audit["verdict"],
            "risk_score": audit["risk_score"],
        },
    )
    await session.commit()
    await session.refresh(row)
    return {"skill": _serialize_skill(row), "audit": audit, "already_installed": False}


async def audit_existing_skill(session: AsyncSession, *, tenant_id: str, skill_id: str) -> dict[str, Any]:
    row = await session.get(AgentSkillModel, skill_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Skill '{skill_id}' not found.")
    audit = audit_skill_content(name=row.name, description=row.description, instructions=row.instructions)
    return {"skill_id": row.id, "name": row.name, **audit}


async def delete_skill(session: AsyncSession, *, tenant_id: str, skill_id: str, actor: str) -> None:
    row = await session.get(AgentSkillModel, skill_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Skill '{skill_id}' not found.")
    if row.is_builtin:
        raise ValueError("Built-in skills cannot be deleted; disable them instead.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="skill.deleted",
        actor=actor,
        payload={"skill_id": skill_id, "name": row.name},
    )
    await session.commit()


# --- Custom Agents CRUD ---


async def list_custom_agents(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    skill_rows = (
        await session.execute(
            select(AgentSkillModel)
            .where(AgentSkillModel.tenant_id == tenant_id)
            .order_by(AgentSkillModel.is_builtin.desc(), AgentSkillModel.name.asc())
        )
    ).scalars().all()
    skills_map = {r.id: _serialize_skill(r) for r in skill_rows}
    rows = (
        await session.execute(
            select(CustomAgentModel)
            .where(CustomAgentModel.tenant_id == tenant_id)
            .order_by(CustomAgentModel.is_builtin.desc(), CustomAgentModel.name.asc())
        )
    ).scalars().all()
    return [_serialize_agent(r, skills_map) for r in rows]


async def create_custom_agent(
    session: AsyncSession, *, tenant_id: str, data: dict[str, Any], actor: str
) -> dict[str, Any]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    slug = _slugify(str(data["name"]))
    aid = f"agent-{slug}-{uuid.uuid4().hex[:6]}"
    skill_ids = await _validate_skill_ids(session, tenant_id=tenant_id, skill_ids=list(data.get("skill_ids") or []))
    row = CustomAgentModel(
        id=aid,
        tenant_id=tenant_id,
        name=str(data["name"]).strip(),
        tier=str(data.get("tier") or "L2").upper(),
        description=str(data.get("description") or "").strip(),
        system_prompt=str(data.get("system_prompt") or "").strip(),
        autonomy_cap=str(data.get("autonomy_cap") or "enrich_triage").strip(),
        max_steps=max(1, min(30, int(data.get("max_steps") or 6))),
        model_override=str(data.get("model_override") or "").strip(),
        tools_json=[str(t).strip() for t in (data.get("tools") or []) if str(t).strip()],
        skill_ids_json=skill_ids,
        is_builtin=False,
        enabled=bool(data.get("enabled", True)),
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="agent.created",
        actor=actor,
        payload={"agent_id": aid, "name": row.name, "tier": row.tier, "skill_ids": skill_ids},
    )
    await session.commit()
    await session.refresh(row)
    skills_map = {s["id"]: s for s in await list_skills(session, tenant_id=tenant_id)}
    return _serialize_agent(row, skills_map)


async def update_custom_agent(
    session: AsyncSession, *, tenant_id: str, agent_id: str, data: dict[str, Any], actor: str
) -> dict[str, Any]:
    row = await session.get(CustomAgentModel, agent_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Agent '{agent_id}' not found.")
    for field in ("name", "description", "system_prompt", "autonomy_cap", "model_override"):
        if field in data and data[field] is not None:
            setattr(row, field, str(data[field]).strip())
    if "tier" in data and data["tier"] is not None:
        row.tier = str(data["tier"]).upper()
    if "max_steps" in data and data["max_steps"] is not None:
        row.max_steps = max(1, min(30, int(data["max_steps"])))
    if "tools" in data and data["tools"] is not None:
        row.tools_json = [str(t).strip() for t in data["tools"] if str(t).strip()]
    if "skill_ids" in data and data["skill_ids"] is not None:
        row.skill_ids_json = await _validate_skill_ids(session, tenant_id=tenant_id, skill_ids=list(data["skill_ids"]))
    if "enabled" in data and data["enabled"] is not None:
        row.enabled = bool(data["enabled"])
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="agent.updated",
        actor=actor,
        payload={"agent_id": agent_id, "enabled": row.enabled, "skill_ids": list(row.skill_ids_json or [])},
    )
    await session.commit()
    await session.refresh(row)
    skills_map = {s["id"]: s for s in await list_skills(session, tenant_id=tenant_id)}
    return _serialize_agent(row, skills_map)


async def _validate_skill_ids(session: AsyncSession, *, tenant_id: str, skill_ids: list[str]) -> list[str]:
    unique = list(dict.fromkeys(str(s).strip() for s in skill_ids if str(s).strip()))
    for sid in unique:
        srow = await session.get(AgentSkillModel, sid)
        if srow is None or srow.tenant_id != tenant_id:
            raise ValueError(f"Skill '{sid}' does not exist in this tenant.")
    return unique


async def set_agent_skills(
    session: AsyncSession, *, tenant_id: str, agent_id: str, skill_ids: list[str], actor: str
) -> dict[str, Any]:
    row = await session.get(CustomAgentModel, agent_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Agent '{agent_id}' not found.")
    validated = await _validate_skill_ids(session, tenant_id=tenant_id, skill_ids=skill_ids)
    row.skill_ids_json = validated
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="agent.skills_updated",
        actor=actor,
        payload={"agent_id": agent_id, "skill_ids": validated},
    )
    await session.commit()
    await session.refresh(row)
    skills_map = {s["id"]: s for s in await list_skills(session, tenant_id=tenant_id)}
    return _serialize_agent(row, skills_map)


async def delete_custom_agent(session: AsyncSession, *, tenant_id: str, agent_id: str, actor: str) -> None:
    row = await session.get(CustomAgentModel, agent_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Agent '{agent_id}' not found.")
    if row.is_builtin:
        raise ValueError("Built-in agents cannot be deleted; disable them instead.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="agent.deleted",
        actor=actor,
        payload={"agent_id": agent_id, "name": row.name},
    )
    await session.commit()


# --- Agent Swarms CRUD & Parallel Execution ---


async def list_swarms(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(AgentSwarmModel)
            .where(AgentSwarmModel.tenant_id == tenant_id)
            .order_by(AgentSwarmModel.updated_at.desc())
        )
    ).scalars().all()
    return [_serialize_swarm(r) for r in rows]


async def _validate_swarm_agents(
    session: AsyncSession, *, tenant_id: str, coordinator_id: str, member_ids: list[str]
) -> list[str]:
    await ensure_builtin_seed(session, tenant_id=tenant_id)
    coord = await session.get(CustomAgentModel, coordinator_id)
    if coord is None or coord.tenant_id != tenant_id:
        raise ValueError(f"Coordinator agent '{coordinator_id}' not found in tenant.")
    unique_members = list(dict.fromkeys(str(m).strip() for m in member_ids if str(m).strip()))
    max_agents = get_int_setting("swarm_max_agents", "SWARM_MAX_AGENTS", 6)
    if not unique_members:
        raise ValueError("At least one specialist member agent is required.")
    if len(unique_members) > max_agents:
        raise ValueError(f"Swarm exceeds maximum allowed member agents ({max_agents}).")
    for mid in unique_members:
        mrow = await session.get(CustomAgentModel, mid)
        if mrow is None or mrow.tenant_id != tenant_id:
            raise ValueError(f"Member agent '{mid}' not found in tenant.")
    return unique_members


async def create_swarm(session: AsyncSession, *, tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    coord_id = str(data["coordinator_agent_id"]).strip()
    members = await _validate_swarm_agents(
        session,
        tenant_id=tenant_id,
        coordinator_id=coord_id,
        member_ids=list(data.get("member_agent_ids") or []),
    )
    default_budget = get_float_setting("swarm_default_budget_usd", "SWARM_DEFAULT_BUDGET_USD", 1.0)
    swid = f"swarm-{_slugify(str(data['name']))}-{uuid.uuid4().hex[:6]}"
    row = AgentSwarmModel(
        id=swid,
        tenant_id=tenant_id,
        name=str(data["name"]).strip(),
        description=str(data.get("description") or "").strip(),
        coordinator_agent_id=coord_id,
        member_agent_ids_json=members,
        max_rounds=max(1, min(6, int(data.get("max_rounds") or 2))),
        budget_usd=float(data.get("budget_usd") if data.get("budget_usd") is not None else default_budget),
        enabled=bool(data.get("enabled", True)),
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="swarm.created",
        actor=actor,
        payload={"swarm_id": swid, "name": row.name, "members": members},
    )
    await session.commit()
    await session.refresh(row)
    return _serialize_swarm(row)


async def update_swarm(
    session: AsyncSession, *, tenant_id: str, swarm_id: str, data: dict[str, Any], actor: str
) -> dict[str, Any]:
    row = await session.get(AgentSwarmModel, swarm_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Swarm '{swarm_id}' not found.")
    coord_id = str(data.get("coordinator_agent_id") or row.coordinator_agent_id).strip()
    members_raw = list(data["member_agent_ids"]) if "member_agent_ids" in data and data["member_agent_ids"] is not None else list(row.member_agent_ids_json or [])
    row.member_agent_ids_json = await _validate_swarm_agents(
        session, tenant_id=tenant_id, coordinator_id=coord_id, member_ids=members_raw
    )
    row.coordinator_agent_id = coord_id
    for field in ("name", "description"):
        if field in data and data[field] is not None:
            setattr(row, field, str(data[field]).strip())
    if "max_rounds" in data and data["max_rounds"] is not None:
        row.max_rounds = max(1, min(6, int(data["max_rounds"])))
    if "budget_usd" in data and data["budget_usd"] is not None:
        row.budget_usd = float(data["budget_usd"])
    if "enabled" in data and data["enabled"] is not None:
        row.enabled = bool(data["enabled"])
    row.updated_at = utc_now()
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="swarm.updated",
        actor=actor,
        payload={"swarm_id": swarm_id, "enabled": row.enabled},
    )
    await session.commit()
    await session.refresh(row)
    return _serialize_swarm(row)


async def delete_swarm(session: AsyncSession, *, tenant_id: str, swarm_id: str, actor: str) -> None:
    row = await session.get(AgentSwarmModel, swarm_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Swarm '{swarm_id}' not found.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="swarm.deleted",
        actor=actor,
        payload={"swarm_id": swarm_id, "name": row.name},
    )
    await session.commit()


async def _evaluate_member(
    agent: dict[str, Any],
    *,
    session: AsyncSession,
    tenant_id: str,
    actor: str,
    objective: str,
    context: dict[str, Any],
    use_live_llm: bool,
) -> dict[str, Any]:
    active_skills = [s for s in agent.get("skills", []) if s.get("enabled", True)]
    skill_names = [s["name"] for s in active_skills]
    if use_live_llm:
        skill_block = "\n".join(f"- {s['name']}: {s.get('instructions', '')}" for s in active_skills)
        wrapped_ctx = wrap_untrusted_tool_result("soc-database", "swarm_target", str(context))
        sys_prompt = (
            f"{agent.get('system_prompt') or 'You are a SOC specialist agent.'}\n"
            f"Attached skills:\n{skill_block or 'none'}\n"
            "Be concise (3-4 sentences). Report missing telemetry as 'Not recorded'."
        )
        res = await invoke_tenant_llm(
            session,
            tenant_id=tenant_id,
            tier=str(agent.get("tier") or "L2"),
            explicit_model=str(agent.get("model_override") or "") or None,
            messages=[
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": f"Objective: {objective}\nTarget evidence:\n{wrapped_ctx}"},
            ],
            max_tokens=220,
            actor=actor,
        )
        return {
            "agent_id": agent["id"],
            "agent_name": agent["name"],
            "tier": agent["tier"],
            "skills_applied": skill_names,
            "tools_available": list(agent.get("tools") or []),
            "model": res["model"],
            "tokens_used": res["usage"]["total_tokens"],
            "estimated_usd": res["usage"]["estimated_usd"],
            "latency_ms": res["latency_ms"],
            "summary": res["content"],
        }

    await asyncio.sleep(0)
    skill_note = ", ".join(skill_names) if skill_names else "none attached"
    summary = (
        f"[{agent['tier']}] {agent['name']} assessed '{context['title']}' "
        f"({context['finding_count']} finding(s), {len(context['hosts'])} host(s), "
        f"{len(context['mitres'])} MITRE, {len(context['iocs'])} IOC(s)) "
        f"for objective '{objective}'. Applied skills: {skill_note}. "
        f"Uncollected telemetry: {NOT_RECORDED}."
    )
    return {
        "agent_id": agent["id"],
        "agent_name": agent["name"],
        "tier": agent["tier"],
        "skills_applied": skill_names,
        "tools_available": list(agent.get("tools") or []),
        "summary": summary,
    }


async def run_agent_swarm(
    session: AsyncSession,
    *,
    tenant_id: str,
    swarm_id: str,
    target_type: str,
    target_id: str,
    objective: str,
    actor: str,
) -> dict[str, Any]:
    swarm = await session.get(AgentSwarmModel, swarm_id)
    if swarm is None or swarm.tenant_id != tenant_id:
        raise LookupError(f"Swarm '{swarm_id}' not found.")
    if not swarm.enabled:
        raise ValueError(f"Swarm '{swarm.name}' is disabled.")

    agents_list = await list_custom_agents(session, tenant_id=tenant_id)
    agents_map = {a["id"]: a for a in agents_list}
    coordinator = agents_map.get(swarm.coordinator_agent_id)
    members = [agents_map[mid] for mid in (swarm.member_agent_ids_json or []) if mid in agents_map and agents_map[mid]["enabled"]]
    if not members:
        raise ValueError("Swarm has no enabled member agents.")

    # Grounded target context
    findings: list[FindingModel] = []
    title = target_id
    case_id: str | None = None
    if target_type == "case":
        c = await session.get(CaseModel, target_id)
        if c is not None and c.tenant_id == tenant_id:
            title = c.title
            case_id = c.id
            findings = list(
                (await session.execute(select(FindingModel).where(FindingModel.tenant_id == tenant_id, FindingModel.case_id == c.id))).scalars().all()
            )
    elif target_type == "finding":
        f = await session.get(FindingModel, target_id)
        if f is not None and f.tenant_id == tenant_id:
            title = f.title
            case_id = f.case_id
            findings = [f]

    context = {
        "title": title,
        "finding_count": len(findings),
        "hosts": sorted({f.entity_host for f in findings if f.entity_host}),
        "mitres": sorted({m for f in findings for m in (f.mitre_techniques_json or []) if m}),
        "iocs": sorted({i for f in findings for i in (f.iocs_json or []) if i}),
        "recalled": len(await recall_verdicts(session, tenant_id=tenant_id, query=title, top_k=3)),
    }

    use_live_llm = should_use_live_llm()
    goal = objective or swarm.description or "Investigate target"
    member_outputs: list[dict[str, Any]] = []
    if use_live_llm:
        for m in members:
            member_outputs.append(
                await _evaluate_member(
                    m,
                    session=session,
                    tenant_id=tenant_id,
                    actor=actor,
                    objective=goal,
                    context=context,
                    use_live_llm=True,
                )
            )
    else:
        member_outputs = list(
            await asyncio.gather(
                *[
                    _evaluate_member(
                        m,
                        session=session,
                        tenant_id=tenant_id,
                        actor=actor,
                        objective=goal,
                        context=context,
                        use_live_llm=False,
                    )
                    for m in members
                ]
            )
        )

    coord_name = coordinator["name"] if coordinator else swarm.coordinator_agent_id
    total_skills = sum(len(o["skills_applied"]) for o in member_outputs)
    total_spent = sum(float(o.get("estimated_usd") or 0.0) for o in member_outputs)
    if use_live_llm:
        member_digest = "\n".join(f"- {o['agent_name']} ({o['tier']}): {o['summary']}" for o in member_outputs)
        coord_res = await invoke_tenant_llm(
            session,
            tenant_id=tenant_id,
            tier=str((coordinator or {}).get("tier") or "L2"),
            explicit_model=str((coordinator or {}).get("model_override") or "") or None,
            messages=[
                {
                    "role": "system",
                    "content": (
                        f"You are coordinator '{coord_name}'. Synthesize specialist reports into one concise "
                        "SOC brief with next checks. State missing telemetry as 'Not recorded'."
                    ),
                },
                {"role": "user", "content": f"Target: {title}\nObjective: {goal}\nSpecialist outputs:\n{member_digest}"},
            ],
            max_tokens=280,
            actor=actor,
        )
        synthesis = coord_res["content"]
        total_spent = round(total_spent + float(coord_res["usage"]["estimated_usd"]), 6)
    else:
        synthesis = (
            f"Coordinator '{coord_name}' synthesized {len(member_outputs)} parallel specialist agent(s) "
            f"({total_skills} skill attachment(s) applied) on '{title}': "
            f"{context['finding_count']} finding(s), {len(context['hosts'])} host(s), "
            f"{len(context['mitres'])} MITRE technique(s), {len(context['iocs'])} IOC(s), "
            f"{context['recalled']} recalled verdict(s). "
            f"Blind spots: uncollected memory/PCAP telemetry remains '{NOT_RECORDED}'."
        )

    run_id = f"swrun-{uuid.uuid4().hex[:12]}"
    now = utc_now()
    run_row = SwarmRunModel(
        id=run_id,
        tenant_id=tenant_id,
        swarm_id=swarm.id,
        swarm_name=swarm.name,
        target_type=target_type,
        target_id=target_id,
        objective=objective or swarm.description,
        status="completed",
        rounds_completed=1,
        spent_usd=total_spent,
        member_outputs_json=member_outputs,
        synthesis=synthesis,
        created_by=actor,
        started_at=now,
        completed_at=now,
    )
    session.add(run_row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="swarm.completed",
        actor=actor,
        run_id=run_id,
        case_id=case_id,
        payload={
            "swarm_id": swarm.id,
            "swarm_name": swarm.name,
            "members_executed": [m["id"] for m in members],
            "target_id": target_id,
        },
    )
    await session.commit()
    await session.refresh(run_row)
    return _serialize_swarm_run(run_row)


async def list_swarm_runs(session: AsyncSession, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(SwarmRunModel)
            .where(SwarmRunModel.tenant_id == tenant_id)
            .order_by(SwarmRunModel.started_at.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [_serialize_swarm_run(r) for r in rows]
