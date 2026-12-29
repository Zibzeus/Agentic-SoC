"""Tests for Phase 2 Sprint 2: RBAC, 4-Eyes anti self-approval, SSE isolation, verdict upsert, and export verification."""

import asyncio
import copy
import hashlib
import json

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from packages.shared.nats_client import NatsBus
from packages.shared.schemas import Role
from services.api.core.auth import create_access_token
from services.api.db.models import UserModel, VerdictMemoryModel
from services.api.main import create_app
from tools.verify_bundle import verify_bundle


def _hdr(user_id: str, username: str, role: str, tenant_id: str = "tenant-a") -> dict[str, str]:
    tok = create_access_token(user_id=user_id, username=username, role=role, tenant_id=tenant_id)
    return {"Authorization": f"Bearer {tok}"}


@pytest.mark.asyncio
async def test_rbac_readonly_blocked_and_four_eyes_anti_self_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        async with app.state.db.session_maker() as session:
            for uid, uname, role, tid in [
                ("u-admin-1", "admin1", Role.ADMIN.value, "tenant-a"),
                ("u-approver-2", "approver2", Role.CONTAINMENT_APPROVER.value, "tenant-a"),
                ("u-admin-3", "admin3", Role.ADMIN.value, "tenant-a"),
                ("u-ro-a", "auditor_a", Role.READONLY.value, "tenant-a"),
                ("u-ro-b", "auditor_b", Role.READONLY.value, "tenant-b"),
            ]:
                session.add(UserModel(id=uid, tenant_id=tid, username=uname, password_hash="x", role=role))
            await session.commit()

        h_admin1 = _hdr("u-admin-1", "admin1", Role.ADMIN.value, "tenant-a")
        h_apr2 = _hdr("u-approver-2", "approver2", Role.CONTAINMENT_APPROVER.value, "tenant-a")
        h_admin3 = _hdr("u-admin-3", "admin3", Role.ADMIN.value, "tenant-a")
        h_ro_a = _hdr("u-ro-a", "auditor_a", Role.READONLY.value, "tenant-a")
        h_ro_b = _hdr("u-ro-b", "auditor_b", Role.READONLY.value, "tenant-b")

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_case = await client.post(
                "/api/v1/cases",
                json={"title": "Ransomware Prep", "severity": "critical"},
                headers=h_admin1,
            )
            assert r_case.status_code == 201
            cid = r_case.json()["id"]

            # readonly blocked on ALL mutating endpoints
            assert (await client.post("/api/v1/cases", json={"title": "Nope"}, headers=h_ro_a)).status_code == 403
            assert (await client.patch(f"/api/v1/cases/{cid}", json={"title": "Nope"}, headers=h_ro_a)).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/cases/{cid}/claims",
                    json={"claim": "x", "evidence_ref": "y", "status": "verified"},
                    headers=h_ro_a,
                )
            ).status_code == 403
            assert (
                await client.patch(
                    f"/api/v1/cases/{cid}/hypotheses/0",
                    json={"status": "confirmed", "reason": "nope"},
                    headers=h_ro_a,
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/cases/{cid}/verdict",
                    json={"verdict": "true_positive", "confidence_pct": None, "summary": "nope"},
                    headers=h_ro_a,
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/cases/{cid}/containment",
                    json={"action_type": "isolate_host", "reason": "nope"},
                    headers=h_ro_a,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/approvals",
                    json={"action_type": "isolate_host", "reason": "nope"},
                    headers=h_ro_a,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/triage/actions",
                    json={"entity_key": "host-1", "action": "watch"},
                    headers=h_ro_a,
                )
            ).status_code == 403

            # readonly allowed to read/export own tenant case, denied cross-tenant
            assert (await client.get(f"/api/v1/cases/{cid}/export?format=json", headers=h_ro_a)).status_code == 200
            assert (await client.get(f"/api/v1/cases/{cid}/export?format=json", headers=h_ro_b)).status_code == 404

            # admin1 proposes containment bound to case -> cannot self-approve
            r_prop = await client.post(
                f"/api/v1/cases/{cid}/containment",
                json={"action_type": "isolate_host", "parameters": {"host": "fin-01"}, "reason": "C2 confirmed"},
                headers=h_admin1,
            )
            assert r_prop.status_code == 201
            aid = r_prop.json()["id"]
            assert r_prop.json()["proposer_id"] == "u-admin-1"

            # Same user_id with a different username string must STILL be blocked by proposer_id
            h_admin1_alias = _hdr("u-admin-1", "admin1-renamed", Role.ADMIN.value, "tenant-a")
            r_self = await client.post(
                f"/api/v1/approvals/{aid}/decide",
                json={"decision": "approve", "comment": "Self try"},
                headers=h_admin1_alias,
            )
            assert r_self.status_code == 403

            # Two distinct approvers complete 4-Eyes
            r_p1 = await client.post(
                f"/api/v1/approvals/{aid}/decide",
                json={"decision": "approve", "comment": "Check 1"},
                headers=h_apr2,
            )
            assert r_p1.status_code == 200 and r_p1.json()["status"] == "pending"

            r_p2 = await client.post(
                f"/api/v1/approvals/{aid}/decide",
                json={"decision": "approve", "comment": "Check 2"},
                headers=h_admin3,
            )
            assert r_p2.status_code == 200 and r_p2.json()["status"] == "approved"


@pytest.mark.asyncio
async def test_sse_tenant_isolation_and_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        # Missing Bearer token rejected with 401
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_unauth = await client.get("/api/v1/stream/events")
            assert r_unauth.status_code == 401

        # Verify tenant-scoped fan-out and metadata-only payload keys
        bus: NatsBus = app.state.nats
        async with bus.subscribe_ui_events("tenant-a") as qa, bus.subscribe_ui_events("tenant-b") as qb:
            await bus.publish_ui_event("tenant-a", "case.updated", "case-123")
            await bus.publish_ui_event("tenant-b", "finding.ingested", "find-999")

            ev_a = await asyncio.wait_for(qa.get(), timeout=1.0)
            ev_b = await asyncio.wait_for(qb.get(), timeout=1.0)
            assert ev_a["tenant_id"] == "tenant-a"
            assert ev_a["entity_id"] == "case-123"
            assert set(ev_a.keys()) == {"event_type", "tenant_id", "entity_id", "updated_at"}
            assert ev_b["tenant_id"] == "tenant-b"
            assert ev_b["entity_id"] == "find-999"
            assert qa.empty()
            assert qb.empty()


@pytest.mark.asyncio
async def test_verdict_memory_upsert_and_bundle_offline_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        h_admin = _hdr("u-1", "analyst1", Role.ADMIN.value, "tenant-a")
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_case = await client.post(
                "/api/v1/cases",
                json={"title": "LSASS Dump Alert", "severity": "high"},
                headers=h_admin,
            )
            assert r_case.status_code == 201
            cid = r_case.json()["id"]

            # Add claim & update hypothesis
            r_claim = await client.post(
                f"/api/v1/cases/{cid}/claims",
                json={"claim": "Unsigned binary opened LSASS", "evidence_ref": "sysmon-10", "status": "verified"},
                headers=h_admin,
            )
            assert r_claim.status_code == 201
            assert len(r_claim.json()["epistemic_brief"]["claims"]) == 1

            r_hyp = await client.patch(
                f"/api/v1/cases/{cid}/hypotheses/0",
                json={"status": "confirmed", "reason": "Matched process tree"},
                headers=h_admin,
            )
            assert r_hyp.status_code == 200
            assert r_hyp.json()["epistemic_brief"]["hypotheses"][0]["status"] == "confirmed"

            # First verdict with confidence_pct=None (zero fabrication)
            r_v1 = await client.post(
                f"/api/v1/cases/{cid}/verdict",
                json={
                    "verdict": "inconclusive",
                    "confidence_pct": None,
                    "summary": "Waiting on memory dump",
                    "entity_key": "win-fin-01",
                },
                headers=h_admin,
            )
            assert r_v1.status_code == 200
            assert r_v1.json()["confidence_pct"] is None

            # Second verdict on same case -> must UPSERT (no duplicate row)
            r_v2 = await client.post(
                f"/api/v1/cases/{cid}/verdict",
                json={
                    "verdict": "true_positive",
                    "confidence_pct": None,
                    "summary": "Confirmed credential dumping",
                    "close_case": True,
                    "entity_key": "win-fin-01",
                    "mitre_techniques": ["T1003.001"],
                },
                headers=h_admin,
            )
            assert r_v2.status_code == 200
            assert r_v2.json()["status"] == "closed"
            assert r_v2.json()["confidence_pct"] is None

            async with app.state.db.session_maker() as session:
                mem_rows = (
                    await session.execute(
                        select(VerdictMemoryModel).where(VerdictMemoryModel.case_id == cid)
                    )
                ).scalars().all()
                assert len(mem_rows) == 1
                assert mem_rows[0].verdict == "true_positive"
                assert mem_rows[0].confidence_pct is None

            # Export JSON bundle & verify both layers offline
            r_json = await client.get(f"/api/v1/cases/{cid}/export?format=json", headers=h_admin)
            assert r_json.status_code == 200
            bundle = r_json.json()
            assert bundle["exported_at"].endswith("Z")
            assert "what_it_cannot_see" in bundle["case"]["epistemic_brief"]

            ok, errs = verify_bundle(bundle)
            assert ok is True, errs

            # Tamper Layer 1: modify summary without recomputing bundle_sha256
            tampered_l1 = copy.deepcopy(bundle)
            tampered_l1["case"]["title"] = "Tampered Title"
            ok_l1, errs_l1 = verify_bundle(tampered_l1)
            assert ok_l1 is False
            assert any("Layer 1" in e for e in errs_l1)

            # Tamper Layer 2: modify ledger payload AND recompute bundle_sha256
            tampered_l2 = copy.deepcopy(bundle)
            tampered_l2["tenant_ledger_chain"][0]["payload"]["title"] = "Forged"
            payload_only = {k: v for k, v in tampered_l2.items() if k != "bundle_sha256"}
            tampered_l2["bundle_sha256"] = hashlib.sha256(
                json.dumps(payload_only, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest()
            ok_l2, errs_l2 = verify_bundle(tampered_l2)
            assert ok_l2 is False
            assert any("Layer 2" in e for e in errs_l2)

            # Export Markdown report -> WIB timestamps, What It Cannot See, Not recorded
            r_md = await client.get(f"/api/v1/cases/{cid}/export?format=md", headers=h_admin)
            assert r_md.status_code == 200
            md = r_md.text
            assert "WIB" in md
            assert "What It Cannot See" in md
            assert "Not recorded" in md
