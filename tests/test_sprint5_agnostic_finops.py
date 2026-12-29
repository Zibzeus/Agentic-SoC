"""Phase 2 Sprint 5 tests: SIEM-agnostic multi-format normalizer, HMAC webhooks, FinOps budget policy & Ollama fallback."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from packages.shared.schemas import DeepHuntCreate, FinOpsPolicyUpdate, SourceKind
from packages.shared.time_utils import utc_now
from services.api.core.auth import get_bootstrap_code
from services.api.core.deep_hunt import (
    FinOpsBudgetExceededError,
    evaluate_finops_budget,
    run_bounded_deep_hunt,
    upsert_finops_policy,
)
from services.api.db.models import LLMUsageLedgerModel
from services.api.main import create_app
from services.connectors.siem_generic import normalize_siem_record


def _sign_hmac(secret: str, ts: int, raw_body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def test_multiformat_siem_normalizer_auto_detect() -> None:
    # 1. OCSF
    ocsf, fmt = normalize_siem_record(
        {
            "class_uid": 2004,
            "category_uid": 2,
            "severity_id": 4,
            "uid": "ocsf-1",
            "finding_info": {"title": "Encoded PS", "desc": "Base64 command"},
            "device": {"hostname": "win-01"},
            "src_endpoint": {"ip": "10.1.1.5"},
            "actor": {"user": {"name": "alice"}},
            "attacks": [{"technique": {"uid": "T1059.001"}}],
            "observables": [{"value": "198.51.100.1"}],
        },
        source_id="src-1",
    )
    assert fmt == "ocsf"
    assert ocsf.severity.value == "high"
    assert ocsf.entity_host == "win-01"
    assert ocsf.entity_user == "alice"
    assert ocsf.mitre_techniques == ["T1059.001"]
    assert ocsf.iocs == ["198.51.100.1"]

    # 2. Elastic ECS
    ecs, fmt = normalize_siem_record(
        {
            "ecs": {"version": "8.11.0"},
            "event": {"id": "ecs-1", "severity": 95},
            "rule": {"name": "LSASS Dump"},
            "host": {"name": "srv-02"},
            "source": {"ip": "10.2.2.3"},
            "user": {"name": "svc"},
            "threat": {"technique": {"id": ["T1003.001"]}},
        },
        source_id="src-1",
    )
    assert fmt == "ecs"
    assert ecs.severity.value == "critical"
    assert ecs.entity_host == "srv-02"
    assert ecs.mitre_techniques == ["T1003.001"]

    # 3. Wazuh
    wz, fmt = normalize_siem_record(
        {
            "id": "wz-1",
            "agent": {"name": "lin-01", "ip": "10.3.3.4"},
            "rule": {"id": "92051", "level": 12, "description": "Reverse shell", "mitre": {"id": ["T1059.004"]}},
            "data": {"srcip": "203.0.113.9", "srcuser": "www-data"},
        },
        source_id="src-1",
    )
    assert fmt == "wazuh"
    assert wz.severity.value == "critical"
    assert wz.entity_host == "lin-01"
    assert wz.entity_ip == "203.0.113.9"

    # 4. Splunk HEC
    sp, fmt = normalize_siem_record(
        {
            "search_name": "Brute Force",
            "sid": "spl-1",
            "sourcetype": "splunk:notable",
            "urgency": "high",
            "event": {"dest": "idp-01", "src": "198.51.100.7", "user": "ops", "mitre_techniques": ["T1110"]},
        },
        source_id="src-1",
    )
    assert fmt == "splunk"
    assert sp.severity.value == "high"
    assert sp.entity_host == "idp-01"
    assert sp.mitre_techniques == ["T1110"]

    # 5. Generic JSON
    gen, fmt = normalize_siem_record(
        {"title": "DNS Beacon", "severity": "low", "host": "mac-1", "ip": "10.4.4.4"},
        source_id="src-1",
    )
    assert fmt == "generic"
    assert gen.severity.value == "low"


def test_zero_legacy_vendor_coupling_in_contracts() -> None:
    assert "rastrosoc" not in {k.value for k in SourceKind}
    assert SourceKind.GENERIC_SIEM.value == "generic_siem"
    snap = Path(__file__).resolve().parents[1] / "tools" / "mcp" / "frozen_tools.snapshot.json"
    text = snap.read_text(encoding="utf-8").lower()
    assert "rastro" not in text
    assert "generic_siem" in text


@pytest.mark.asyncio
async def test_webhook_hmac_dual_mode_and_finops_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            r_boot = await client.post(
                "/api/v1/auth/bootstrap",
                json={"setup_code": get_bootstrap_code(), "username": "admin1", "password": "StrongPassword!123"},
            )
            assert r_boot.status_code == 201
            admin_hdr = {"Authorization": f"Bearer {r_boot.json()['access_token']}"}

            # Create readonly and analyst users
            await client.post(
                "/api/v1/auth/users",
                json={"username": "ro1", "password": "StrongPassword!123", "role": "readonly"},
                headers=admin_hdr,
            )
            r_ro_login = await client.post("/api/v1/auth/login", json={"username": "ro1", "password": "StrongPassword!123"})
            ro_hdr = {"Authorization": f"Bearer {r_ro_login.json()['access_token']}"}

            await client.post(
                "/api/v1/auth/users",
                json={"username": "an1", "password": "StrongPassword!123", "role": "tier1_analyst"},
                headers=admin_hdr,
            )
            r_an_login = await client.post("/api/v1/auth/login", json={"username": "an1", "password": "StrongPassword!123"})
            an_hdr = {"Authorization": f"Bearer {r_an_login.json()['access_token']}"}

            # Create source & rotate HMAC secret
            r_src = await client.post(
                "/api/v1/sources",
                json={"id": "src-generic", "name": "Generic SIEM", "kind": "generic_siem"},
                headers=admin_hdr,
            )
            assert r_src.status_code == 201

            r_rot = await client.post("/api/v1/sources/src-generic/webhook-secret", headers=admin_hdr)
            assert r_rot.status_code == 200
            secret = r_rot.json()["webhook_secret"]
            assert len(secret) >= 24

            body = {
                "class_uid": 2004,
                "category_uid": 2,
                "severity_id": 5,
                "uid": "ocsf-99",
                "finding_info": {"title": "HMAC Verified Alert"},
                "device": {"hostname": "srv-hmac-01"},
            }
            raw = json.dumps(body).encode("utf-8")
            now_ts = int(time.time())

            # No auth header -> 401
            assert (await client.post("/api/v1/ingest/webhook/src-generic", content=raw)).status_code == 401

            # Invalid signature -> 401
            r_bad = await client.post(
                "/api/v1/ingest/webhook/src-generic",
                content=raw,
                headers={"X-Webhook-Timestamp": str(now_ts), "X-Webhook-Signature": "sha256=deadbeef"},
            )
            assert r_bad.status_code == 401

            # Expired timestamp -> 401
            old_ts = now_ts - 600
            r_exp = await client.post(
                "/api/v1/ingest/webhook/src-generic",
                content=raw,
                headers={"X-Webhook-Timestamp": str(old_ts), "X-Webhook-Signature": _sign_hmac(secret, old_ts, raw)},
            )
            assert r_exp.status_code == 401

            # Valid HMAC -> 201
            r_ok = await client.post(
                "/api/v1/ingest/webhook/src-generic",
                content=raw,
                headers={"X-Webhook-Timestamp": str(now_ts), "X-Webhook-Signature": _sign_hmac(secret, now_ts, raw)},
            )
            assert r_ok.status_code == 201
            assert r_ok.json()["detected_format"] == "ocsf"

            # Readonly JWT blocked -> 403
            r_ro = await client.post("/api/v1/ingest/webhook/src-generic", json=body, headers=ro_hdr)
            assert r_ro.status_code == 403

            # Analyst JWT Test Ingest allowed -> 201
            r_an = await client.post("/api/v1/ingest/webhook/src-generic", json=body, headers=an_hdr)
            assert r_an.status_code == 201

            # FinOps policy RBAC: analyst & readonly blocked on PUT; admin allowed
            policy_payload = {
                "daily_budget_usd": 1.0,
                "monthly_budget_usd": 10.0,
                "daily_token_limit": 50000,
                "warn_pct": 70,
                "critical_pct": 90,
                "ollama_fallback_enabled": True,
                "ollama_fallback_model": "ollama/llama3.1:8b",
            }
            assert (await client.put("/api/v1/finops/policy", json=policy_payload, headers=ro_hdr)).status_code == 403
            assert (await client.put("/api/v1/finops/policy", json=policy_payload, headers=an_hdr)).status_code == 403
            r_pol = await client.put("/api/v1/finops/policy", json=policy_payload, headers=admin_hdr)
            assert r_pol.status_code == 200
            assert r_pol.json()["status"] == "ok"


class _FakeBifrost:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.seen_models: list[str] = []

    async def chat_completion(self, *, messages: list[dict[str, Any]], model: str, max_tokens: int) -> dict[str, Any]:
        self.seen_models.append(model)
        if self.fail:
            raise RuntimeError("Ollama offline")
        return {
            "mode": "ollama",
            "content": f"Fallback analysis using {model}.",
            "usage": {"prompt_tokens": 20, "completion_tokens": 15, "estimated_usd": 0.05},
        }


@pytest.mark.asyncio
async def test_finops_thresholds_ollama_fallback_and_429_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        async with app.state.db.session_maker() as session:
            tid = "default-soc"
            await upsert_finops_policy(
                session,
                tenant_id=tid,
                payload=FinOpsPolicyUpdate(
                    daily_budget_usd=1.0,
                    monthly_budget_usd=10.0,
                    daily_token_limit=100000,
                    warn_pct=70,
                    critical_pct=90,
                    ollama_fallback_enabled=True,
                    ollama_fallback_model="ollama/llama3.1:8b",
                ),
                actor="admin",
            )

            # Seed 75% spend -> warning
            session.add(
                LLMUsageLedgerModel(
                    id="u-warn",
                    tenant_id=tid,
                    model="gpt-4o-mini",
                    mode="bifrost",
                    prompt_tokens=100,
                    completion_tokens=100,
                    total_tokens=200,
                    estimated_usd=0.75,
                    created_at=utc_now(),
                )
            )
            await session.commit()
            assert (await evaluate_finops_budget(session, tenant_id=tid)).status == "warning"

            # Add 20% -> 95% critical
            session.add(
                LLMUsageLedgerModel(
                    id="u-crit",
                    tenant_id=tid,
                    model="gpt-4o-mini",
                    mode="bifrost",
                    prompt_tokens=100,
                    completion_tokens=100,
                    total_tokens=200,
                    estimated_usd=0.20,
                    created_at=utc_now(),
                )
            )
            await session.commit()
            assert (await evaluate_finops_budget(session, tenant_id=tid)).status == "critical"

            # Add 10% -> 105% exceeded -> auto-fallback to Ollama at $0
            session.add(
                LLMUsageLedgerModel(
                    id="u-over",
                    tenant_id=tid,
                    model="gpt-4o-mini",
                    mode="bifrost",
                    prompt_tokens=100,
                    completion_tokens=100,
                    total_tokens=200,
                    estimated_usd=0.10,
                    created_at=utc_now(),
                )
            )
            await session.commit()

            fake_ok = _FakeBifrost()
            hunt = await run_bounded_deep_hunt(
                session,
                tenant_id=tid,
                payload=DeepHuntCreate(hypothesis="Check suspicious DNS beacon", model="gpt-4o", max_rounds=1),
                actor="admin",
                bifrost=fake_ok,  # type: ignore[arg-type]
            )
            assert hunt.model == "ollama/llama3.1:8b"
            assert hunt.spent_usd == 0.0
            assert hunt.routing_note == "budget_auto_fallback_ollama:ollama/llama3.1:8b"
            assert fake_ok.seen_models == ["ollama/llama3.1:8b"]

            # Ollama unavailable -> fail closed with FinOpsBudgetExceededError (mapped to HTTP 429)
            with pytest.raises(FinOpsBudgetExceededError, match="unavailable"):
                await run_bounded_deep_hunt(
                    session,
                    tenant_id=tid,
                    payload=DeepHuntCreate(hypothesis="Check lateral movement", model="gpt-4o", max_rounds=1),
                    actor="admin",
                    bifrost=_FakeBifrost(fail=True),  # type: ignore[arg-type]
                )

            # Ollama fallback disabled -> fail closed immediately
            await upsert_finops_policy(
                session,
                tenant_id=tid,
                payload=FinOpsPolicyUpdate(
                    daily_budget_usd=1.0,
                    monthly_budget_usd=10.0,
                    daily_token_limit=100000,
                    warn_pct=70,
                    critical_pct=90,
                    ollama_fallback_enabled=False,
                    ollama_fallback_model="ollama/llama3.1:8b",
                ),
                actor="admin",
            )
            with pytest.raises(FinOpsBudgetExceededError, match="disabled"):
                await run_bounded_deep_hunt(
                    session,
                    tenant_id=tid,
                    payload=DeepHuntCreate(hypothesis="Check exfil", model="gpt-4o", max_rounds=1),
                    actor="admin",
                    bifrost=_FakeBifrost(),  # type: ignore[arg-type]
                )
