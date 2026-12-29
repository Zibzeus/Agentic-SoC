"""Tests for Phase 2 Sprint 4: ML-KEM-768 hybrid envelope, ML-DSA-65 signed bundles, HS512 JWT, CBOM, User/RBAC, 2FA."""

import base64
import copy
import secrets
from pathlib import Path

import jwt
import pyotp
import pytest
from httpx import ASGITransport, AsyncClient

from packages.shared.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    is_pqc_encrypted,
)
from packages.shared.pqc import pqc_capabilities
from packages.shared.schemas import Role
from services.api.core.auth import create_access_token, decode_access_token, get_jwt_secret, hash_password
from services.api.db.models import UserModel
from services.api.main import create_app
from tools.verify_bundle import verify_bundle


def _key_b64() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _hdr(uid: str, uname: str, role: str, tid: str = "tenant-a") -> dict[str, str]:
    tok = create_access_token(user_id=uid, username=uname, role=role, tenant_id=tid)
    return {"Authorization": f"Bearer {tok}"}


def test_pqc_hybrid_envelope_and_v1_compat(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    caps = pqc_capabilities()
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("PQC_KEYS_DIR", str(tmp_path / "pq"))
    monkeypatch.setenv("PQC_KEY_ID", "pq-test")
    monkeypatch.setenv("SECRETS_KEY_ID", "k1")
    monkeypatch.setenv("SECRETS_MASTER_KEY", _key_b64())

    # Encrypt v1 (hybrid off) and verify backward-compatible decrypt with hybrid on
    monkeypatch.setenv("PQC_HYBRID_ENVELOPE", "false")
    v1_ct = encrypt_secret("legacy-v1-secret", tenant_id="t1", record_id="r1", field_name="api_token")
    assert v1_ct.startswith("enc:v1:")
    assert not is_pqc_encrypted(v1_ct)

    monkeypatch.setenv("PQC_HYBRID_ENVELOPE", "true")
    assert decrypt_secret(v1_ct, tenant_id="t1", record_id="r1", field_name="api_token") == "legacy-v1-secret"
    assert decrypt_secret("old-plain", tenant_id="t1", record_id="r1", field_name="api_token") == "old-plain"

    if caps["ml_kem_768"]:
        pq_ct = encrypt_secret("quantum-safe-secret", tenant_id="t1", record_id="r1", field_name="api_token")
        assert is_pqc_encrypted(pq_ct) and "quantum-safe-secret" not in pq_ct
        assert decrypt_secret(pq_ct, tenant_id="t1", record_id="r1", field_name="api_token") == "quantum-safe-secret"

        with pytest.raises(SecretDecryptionError):
            decrypt_secret(pq_ct, tenant_id="t2", record_id="r1", field_name="api_token")


def test_jwt_hs512_default_and_legacy_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("JWT_ALGORITHM", "HS512")
    monkeypatch.setenv("JWT_ALLOW_LEGACY_HS256", "false")
    tok512 = create_access_token(user_id="u1", username="alice", role=Role.ADMIN.value, tenant_id="t1")
    header = jwt.get_unverified_header(tok512)
    assert header["alg"] == "HS512"
    assert decode_access_token(tok512)["username"] == "alice"

    tok256 = jwt.encode(
        {"sub": "u1", "username": "alice", "role": Role.ADMIN.value, "tenant_id": "t1"},
        get_jwt_secret(),
        algorithm="HS256",
    )
    with pytest.raises(jwt.InvalidAlgorithmError):
        decode_access_token(tok256)

    monkeypatch.setenv("JWT_ALLOW_LEGACY_HS256", "true")
    assert decode_access_token(tok256)["username"] == "alice"


@pytest.mark.asyncio
async def test_ml_dsa_bundle_and_cbom_posture(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    caps = pqc_capabilities()
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("PQC_KEYS_DIR", str(tmp_path / "pq-bundle"))
    monkeypatch.setenv("SECRETS_MASTER_KEY", _key_b64())

    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        h_admin = _hdr("u-a", "admin1", Role.ADMIN.value, "tenant-a")
        h_ro = _hdr("u-r", "auditor", Role.READONLY.value, "tenant-a")
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_case = await client.post(
                "/api/v1/cases",
                json={"title": "PQC Signed Case", "severity": "high"},
                headers=h_admin,
            )
            assert r_case.status_code == 201
            cid = r_case.json()["id"]

            r_exp = await client.get(f"/api/v1/cases/{cid}/export?format=json", headers=h_ro)
            assert r_exp.status_code == 200
            bundle = r_exp.json()
            assert "bundle_sha3_512" in bundle and len(bundle["bundle_sha3_512"]) == 128

            ok, errs = verify_bundle(bundle)
            assert ok is True, errs

            if caps["ml_dsa_65"]:
                assert bundle["pqc_signature"]["alg"] == "ML-DSA-65"
                bad_sig = copy.deepcopy(bundle)
                sig_bytes = bytearray(base64.b64decode(bad_sig["pqc_signature"]["signature_b64"]))
                sig_bytes[0] ^= 0xFF
                bad_sig["pqc_signature"]["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
                ok_bad, errs_bad = verify_bundle(bad_sig)
                assert ok_bad is False
                assert any("Layer 3" in e for e in errs_bad)

            r_cbom = await client.get("/api/v1/security/pqc-posture", headers=h_ro)
            assert r_cbom.status_code == 200
            posture = r_cbom.json()
            assert posture["jwt_algorithm"] == "HS512"
            assert len(posture["cbom"]) >= 5


@pytest.mark.asyncio
async def test_user_rbac_and_encrypted_totp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("PQC_KEYS_DIR", str(tmp_path / "pq-auth"))
    monkeypatch.setenv("SECRETS_MASTER_KEY", _key_b64())

    app = create_app(database_url="sqlite+aiosqlite:///:memory:", nats_url="")
    async with app.router.lifespan_context(app):
        async with app.state.db.session_maker() as session:
            session.add(
                UserModel(
                    id="u-root",
                    tenant_id="tenant-a",
                    username="root_admin",
                    password_hash=hash_password("RootPassword!1"),
                    role=Role.ADMIN.value,
                )
            )
            await session.commit()

        h_admin = _hdr("u-root", "root_admin", Role.ADMIN.value, "tenant-a")
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Create reviewer & duplicate rejected with 409
            r_new = await client.post(
                "/api/v1/auth/users",
                json={"username": "reviewer1", "password": "StrongPassword!1", "role": "containment_approver"},
                headers=h_admin,
            )
            assert r_new.status_code == 201
            rev_id = r_new.json()["id"]
            assert (
                await client.post(
                    "/api/v1/auth/users",
                    json={"username": "reviewer1", "password": "StrongPassword!1", "role": "readonly"},
                    headers=h_admin,
                )
            ).status_code == 409

            # List omits password_hash & totp_secret
            r_list = await client.get("/api/v1/auth/users", headers=h_admin)
            assert r_list.status_code == 200
            for item in r_list.json():
                assert "password_hash" not in item and "totp_secret" not in item

            # Cannot demote or self-delete last admin
            assert (
                await client.patch(
                    "/api/v1/auth/users/u-root/role",
                    json={"role": "readonly"},
                    headers=h_admin,
                )
            ).status_code == 409
            assert (await client.delete("/api/v1/auth/users/u-root", headers=h_admin)).status_code == 400

            # Update reviewer role & verify readonly blocked from user listing
            assert (
                await client.patch(
                    f"/api/v1/auth/users/{rev_id}/role",
                    json={"role": "readonly"},
                    headers=h_admin,
                )
            ).status_code == 200
            h_ro = _hdr(rev_id, "reviewer1", Role.READONLY.value, "tenant-a")
            assert (await client.get("/api/v1/auth/users", headers=h_ro)).status_code == 403

            # Setup encrypted TOTP 2FA -> verify -> login requires valid TOTP -> disable
            r_setup = await client.post("/api/v1/auth/totp/setup", headers=h_admin)
            assert r_setup.status_code == 200
            seed = r_setup.json()["secret"]
            async with app.state.db.session_maker() as session:
                db_user = await session.get(UserModel, "u-root")
                assert db_user is not None and db_user.totp_secret is not None
                assert db_user.totp_secret != seed
                if pqc_capabilities()["ml_kem_768"]:
                    assert is_pqc_encrypted(db_user.totp_secret)

            code = pyotp.TOTP(seed).now()
            assert (
                await client.post("/api/v1/auth/totp/verify", json={"code": code}, headers=h_admin)
            ).status_code == 200
            assert (
                await client.post(
                    "/api/v1/auth/login",
                    json={"username": "root_admin", "password": "RootPassword!1", "totp_code": code},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/api/v1/auth/totp/disable",
                    json={"code": code},
                    headers=h_admin,
                )
            ).status_code == 200
            assert (await client.delete(f"/api/v1/auth/users/{rev_id}", headers=h_admin)).status_code == 204
