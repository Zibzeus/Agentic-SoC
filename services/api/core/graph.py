"""Tenant-scoped Entity & Attack Graph builder with Blast Radius & BFS Shortest Hop Path."""

from __future__ import annotations

from collections import deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from services.api.db.models import CaseModel, FindingModel


def compute_shortest_path(adjacency: dict[str, set[str]], start_id: str, end_id: str) -> list[str]:
    if start_id == end_id and start_id in adjacency:
        return [start_id]
    if start_id not in adjacency or end_id not in adjacency:
        return []
    visited = {start_id}
    queue: deque[list[str]] = deque([[start_id]])
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in sorted(adjacency.get(cur, set())):
            if nxt in visited:
                continue
            new_path = [*path, nxt]
            if nxt == end_id:
                return new_path
            visited.add(nxt)
            queue.append(new_path)
    return []


async def build_case_attack_graph(
    session: AsyncSession,
    *,
    case_id: str,
    tenant_id: str,
    from_node: str | None = None,
    to_node: str | None = None,
) -> dict[str, Any] | None:
    case = await session.get(CaseModel, case_id)
    if case is None or case.tenant_id != tenant_id:
        return None

    case_findings = list(
        (
            await session.execute(
                select(FindingModel).where(
                    FindingModel.tenant_id == tenant_id,
                    FindingModel.case_id == case_id,
                )
            )
        )
        .scalars()
        .all()
    )

    nodes_map: dict[str, dict[str, Any]] = {}
    edges_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    adjacency: dict[str, set[str]] = {}

    def add_node(node_id: str, kind: str, label: str, meta: dict[str, Any] | None = None) -> None:
        if node_id not in nodes_map:
            nodes_map[node_id] = {
                "id": node_id,
                "kind": kind,
                "label": label,
                "meta": meta or {},
            }
            adjacency.setdefault(node_id, set())

    def add_edge(source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key in edges_map or source == target:
            return
        edges_map[key] = {"source": source, "target": target, "relation": relation}
        adjacency.setdefault(source, set()).add(target)
        adjacency.setdefault(target, set()).add(source)

    root_id = f"case:{case.id}"
    add_node(
        root_id,
        "case",
        case.title,
        {"case_id": case.id, "severity": case.severity, "status": case.status, "verdict": case.verdict},
    )

    hosts: set[str] = set()
    ips: set[str] = set()
    users: set[str] = set()
    mitres: set[str] = set()
    iocs: set[str] = set()
    related_cases: set[str] = set()

    for f in case_findings:
        fid = f"finding:{f.id}"
        add_node(
            fid,
            "finding",
            f.title[:60],
            {
                "finding_id": f.id,
                "severity": f.severity,
                "kill_chain_stage": f.kill_chain_stage,
                "risk_score": f.risk_score,
            },
        )
        add_edge(root_id, fid, "correlates")

        if f.entity_host:
            hid = f"host:{f.entity_host}"
            hosts.add(f.entity_host)
            add_node(hid, "host", f.entity_host, {"host": f.entity_host})
            add_edge(fid, hid, "observed_on")
        if f.entity_ip:
            iid = f"ip:{f.entity_ip}"
            ips.add(f.entity_ip)
            add_node(iid, "ip", f.entity_ip, {"ip": f.entity_ip})
            add_edge(fid, iid, "from_ip")
        if f.entity_user:
            uid = f"user:{f.entity_user}"
            users.add(f.entity_user)
            add_node(uid, "user", f.entity_user, {"user": f.entity_user})
            add_edge(fid, uid, "actor")
        for m in f.mitre_techniques_json or []:
            if not m:
                continue
            mid = f"mitre:{m}"
            mitres.add(str(m))
            add_node(mid, "mitre", str(m), {"technique": str(m)})
            add_edge(fid, mid, "mapped_technique")
        for ioc in f.iocs_json or []:
            if not ioc:
                continue
            ioc_id = f"ioc:{ioc}"
            iocs.add(str(ioc))
            add_node(ioc_id, "ioc", str(ioc)[:48], {"value": str(ioc)})
            add_edge(fid, ioc_id, "matched_ioc")

    # Cross-case overlap inside the SAME tenant only
    if hosts or ips or users:
        other_findings = (
            await session.execute(
                select(FindingModel).where(
                    FindingModel.tenant_id == tenant_id,
                    FindingModel.case_id.is_not(None),
                    FindingModel.case_id != case_id,
                )
            )
        ).scalars().all()
        for of in other_findings:
            other_cid = of.case_id
            if not other_cid:
                continue
            overlap_nodes: list[str] = []
            if of.entity_host and of.entity_host in hosts:
                overlap_nodes.append(f"host:{of.entity_host}")
            if of.entity_ip and of.entity_ip in ips:
                overlap_nodes.append(f"ip:{of.entity_ip}")
            if of.entity_user and of.entity_user in users:
                overlap_nodes.append(f"user:{of.entity_user}")
            if overlap_nodes:
                rcid = f"related_case:{other_cid}"
                related_cases.add(other_cid)
                add_node(rcid, "related_case", other_cid, {"case_id": other_cid, "finding_id": of.id})
                for onode in overlap_nodes:
                    add_edge(onode, rcid, "cross_case_overlap")

    nodes = list(nodes_map.values())
    edges = list(edges_map.values())

    shortest_path: list[str] = []
    if from_node and to_node:
        shortest_path = compute_shortest_path(adjacency, from_node, to_node)
    else:
        for priority_kind in ("ioc", "related_case", "mitre", "ip", "host"):
            candidate = next((n["id"] for n in nodes if n["kind"] == priority_kind), None)
            if candidate:
                shortest_path = compute_shortest_path(adjacency, root_id, candidate)
                if shortest_path:
                    break

    return {
        "case_id": case.id,
        "nodes": nodes,
        "edges": edges,
        "shortest_path": shortest_path,
        "blast_radius": {
            "findings": len(case_findings),
            "hosts": len(hosts),
            "ips": len(ips),
            "users": len(users),
            "mitre_techniques": len(mitres),
            "iocs": len(iocs),
            "related_cases": len(related_cases),
            "total_nodes": len(nodes),
            "total_edges": len(edges),
        },
    }
