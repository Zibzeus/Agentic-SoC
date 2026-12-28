"""Parsers and validators for declarative WORKFLOW.md, YAML agent manifests, and injection guards."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from packages.shared.schemas import AutonomyTier

VALID_RUN_KINDS = frozenset({"compose", "investigate", "root_cause", "hunt", "adjudicate"})


class WorkflowPhase(BaseModel):
    id: str
    agent: str
    name: str
    tools: list[str] = Field(default_factory=list)
    approval_required: bool = False
    instructions: str = ""


class WorkflowDefinition(BaseModel):
    name: str
    version: int = 1
    description: str
    use_case: str = ""
    run_kind: str = "compose"
    trigger_examples: list[str] = Field(default_factory=list)
    objectives: list[str] = Field(default_factory=list)
    phases: list[WorkflowPhase] = Field(default_factory=list)
    body: str = ""
    path: str = ""


class AgentManifest(BaseModel):
    id: str
    name: str
    tier: str = Field(pattern="^(L1|L2|L3)$")
    description: str
    needs: list[str] = Field(default_factory=list)
    autonomy_cap: AutonomyTier = AutonomyTier.ENRICH_TRIAGE
    max_steps: int = Field(default=6, ge=1, le=30)
    system: str
    conclusion: str = "prose"
    path: str = ""


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Split YAML frontmatter delimited by leading/closing '---' lines from Markdown body."""
    stripped = text.lstrip()
    if not stripped.startswith("---"):
        raise ValueError("Missing leading YAML frontmatter delimiter '---'")
    parts = stripped.split("---", 2)
    if len(parts) < 3:
        raise ValueError("Unclosed YAML frontmatter delimiter '---'")
    meta = yaml.safe_load(parts[1]) or {}
    if not isinstance(meta, dict):
        raise ValueError("YAML frontmatter must be a mapping")
    return meta, parts[2].strip()


def load_workflow_file(path: Path) -> WorkflowDefinition:
    meta, body = parse_frontmatter(path.read_text(encoding="utf-8"))
    run_kind = str(meta.get("run_kind", "compose"))
    if run_kind not in VALID_RUN_KINDS:
        raise ValueError(f"Invalid run_kind '{run_kind}' in {path}; expected one of {sorted(VALID_RUN_KINDS)}")
    return WorkflowDefinition(
        name=str(meta["name"]),
        version=int(meta.get("version", 1)),
        description=str(meta.get("description", "")),
        use_case=str(meta.get("use_case", "")),
        run_kind=run_kind,
        trigger_examples=list(meta.get("trigger_examples", [])),
        objectives=list(meta.get("objectives", [])),
        phases=[WorkflowPhase.model_validate(p) for p in meta.get("phases", [])],
        body=body,
        path=str(path),
    )


def load_all_workflows(root: Path) -> dict[str, WorkflowDefinition]:
    workflows: dict[str, WorkflowDefinition] = {}
    if not root.exists():
        return workflows
    for wf_path in sorted(root.glob("*/WORKFLOW.md")):
        wf = load_workflow_file(wf_path)
        workflows[wf.name] = wf
    return workflows


def load_agent_manifest(path: Path) -> AgentManifest:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Agent manifest {path} must be a YAML mapping")
    raw["path"] = str(path)
    return AgentManifest.model_validate(raw)


def load_all_agents(root: Path) -> dict[str, AgentManifest]:
    agents: dict[str, AgentManifest] = {}
    if not root.exists():
        return agents
    for mf_path in sorted(root.glob("*.yaml")):
        mf = load_agent_manifest(mf_path)
        agents[mf.id] = mf
    return agents


def wrap_untrusted_tool_result(source: str, tool: str, content: str) -> str:
    """Wrap external tool output in explicit prompt-injection boundaries with tag escaping."""
    safe_source = html.escape(source, quote=True)
    safe_tool = html.escape(tool, quote=True)
    # Prevent breakout attempts closing our delimiter tag inside untrusted text
    sanitized = content.replace("</agentic_soc:tool_result", "&lt;/agentic_soc:tool_result")
    sanitized = sanitized.replace("<agentic_soc:tool_result", "&lt;agentic_soc:tool_result")
    return (
        f'<agentic_soc:tool_result source="{safe_source}" tool="{safe_tool}">\n'
        f"{sanitized}\n"
        f"</agentic_soc:tool_result>"
    )
