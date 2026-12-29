"""Inbound frozen JSON-RPC 2.0 MCP server at POST /mcp with auth, RBAC, and tenant RLS."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import ApprovalRequestCreate, CaseCreate, Role, Severity
from services.api.core.cases import create_case, get_case, list_cases
from services.api.core.governance import (
    append_ledger_entry,
    create_approval_request,
    list_approvals,
    verify_ledger_chain,
)
from services.api.core.memory import recall_verdicts
from services.api.core.triage import list_findings, to_finding_read
from services.api.db.models import FindingModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(tags=["mcp"])

SNAPSHOT_PATH = Path(__file__).resolve().parents[3] / "tools" / "mcp" / "frozen_tools.snapshot.json"
MUTATING_TOOLS: frozenset[str] = frozenset({"create_case", "propose_response_action"})
MUTATING_ROLES: frozenset[str] = frozenset(
    {Role.ADMIN.value, Role.CONTAINMENT_APPROVER.value, Role.TIER2_ANALYST.value, Role.TIER1_ANALYST.value}
)


def _load_frozen_tools() -> list[dict[str, Any]]:
    data = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))
    return list(data["tools"])


@router.post("/mcp")
async def mcp_endpoint(
    payload: dict[str, Any],
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    rpc_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") or {}

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rpc_id, "result": result}

    def err(code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}}

    if method == "initialize":
        return ok(
            {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "agentic-soc", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            }
        )

    if method == "tools/list":
        return ok({"tools": _load_frozen_tools()})

    if method != "tools/call":
        return err(-32601, f"Method '{method}' not found")

    name = params.get("name")
    args = params.get("arguments") or {}
    tenant_id = actor.tenant_id

    if name in MUTATING_TOOLS and actor.role not in MUTATING_ROLES:
        return err(-32003, f"Forbidden: role '{actor.role}' cannot invoke '{name}'.")

    try:
        if name == "list_findings":
            rows = await list_findings(session, tenant_id=tenant_id, limit=int(args.get("limit", 50)))
            result = [r.model_dump(mode="json") for r in rows]
        elif name == "get_finding":
            row = await session.get(FindingModel, str(args["finding_id"]))
            if row is None or row.tenant_id != tenant_id:
                return err(-32004, "Finding not found")
            result = to_finding_read(row).model_dump(mode="json")
        elif name == "list_cases":
            rows = await list_cases(session, tenant_id=tenant_id, limit=int(args.get("limit", 50)))
            result = [r.model_dump(mode="json") for r in rows]
        elif name == "get_case":
            case = await get_case(session, case_id=str(args["case_id"]), tenant_id=tenant_id)
            if case is None:
                return err(-32004, "Case not found")
            result = case.model_dump(mode="json")
        elif name == "create_case":
            created = await create_case(
                session,
                payload=CaseCreate(
                    tenant_id=tenant_id,
                    title=str(args["title"]),
                    severity=Severity(args.get("severity", "medium")),
                    finding_ids=list(args.get("finding_ids") or []),
                ),
                actor=f"mcp:{actor.username}",
            )
            await append_ledger_entry(
                session,
                tenant_id=tenant_id,
                event_type="mcp.tool_called",
                actor=f"mcp:{actor.username}",
                case_id=created.id,
                payload={"tool": name, "role": actor.role},
            )
            await session.commit()
            result = created.model_dump(mode="json")
        elif name == "list_approvals":
            rows = await list_approvals(session, tenant_id=tenant_id, status=args.get("status"))
            result = [r.model_dump(mode="json") for r in rows]
        elif name == "propose_response_action":
            created = await create_approval_request(
                session,
                tenant_id=tenant_id,
                req=ApprovalRequestCreate(
                    case_id=args.get("case_id"),
                    action_type=str(args["action_type"]),
                    target_connector=str(args.get("target_connector", "generic_siem")),
                    parameters=dict(args.get("parameters") or {}),
                    reason=str(args["reason"]),
                    requested_by=f"mcp:{actor.username}",
                ),
                actor=f"mcp:{actor.username}",
            )
            await append_ledger_entry(
                session,
                tenant_id=tenant_id,
                event_type="mcp.tool_called",
                actor=f"mcp:{actor.username}",
                case_id=args.get("case_id"),
                payload={"tool": name, "role": actor.role, "approval_id": created.id},
            )
            await session.commit()
            result = created.model_dump(mode="json")
        elif name == "recall_verdicts":
            matches = await recall_verdicts(
                session,
                tenant_id=tenant_id,
                query=str(args["query"]),
                top_k=int(args.get("top_k", 5)),
            )
            result = [m.model_dump(mode="json") for m in matches]
        elif name == "verify_ledger":
            result = (await verify_ledger_chain(session, tenant_id=tenant_id)).model_dump(mode="json")
        else:
            return err(-32602, f"Unknown tool '{name}'")
    except Exception as exc:
        return err(-32000, str(exc))

    return ok({"content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result})
