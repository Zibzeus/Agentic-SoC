"""Cryptographic Bill of Materials (CBOM) and Post-Quantum Cryptography posture endpoint."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import active_key_id, is_encrypted, is_pqc_encrypted
from packages.shared.pqc import get_ml_dsa_public_key_pem, pqc_capabilities
from packages.shared.time_utils import NOT_RECORDED
from services.api.core.auth import accepted_jwt_algorithms, jwt_algorithm
from services.api.db.models import AIProviderConfigModel, IntegrationModel, UserModel
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(prefix="/api/v1/security", tags=["security-pqc"])


def _count_secret(value: str | None, counts: dict[str, int]) -> None:
    if not value:
        return
    counts["total_secrets"] += 1
    if is_pqc_encrypted(value):
        counts["pqc_v2_encrypted"] += 1
    elif is_encrypted(value):
        counts["aes_v1_encrypted"] += 1
    else:
        counts["legacy_plaintext"] += 1


@router.get("/pqc-posture")
async def api_pqc_posture(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    caps = pqc_capabilities()
    counts = {"total_secrets": 0, "pqc_v2_encrypted": 0, "aes_v1_encrypted": 0, "legacy_plaintext": 0}

    int_rows = (
        await session.execute(select(IntegrationModel).where(IntegrationModel.tenant_id == actor.tenant_id))
    ).scalars().all()
    for row in int_rows:
        for val in (row.secrets_json or {}).values():
            _count_secret(str(val) if val else "", counts)

    ai_row = await session.get(AIProviderConfigModel, actor.tenant_id)
    if ai_row is not None:
        for pcfg in (ai_row.providers_json or {}).values():
            if isinstance(pcfg, dict):
                _count_secret(str(pcfg.get("api_key") or ""), counts)

    user_rows = (
        await session.execute(select(UserModel).where(UserModel.tenant_id == actor.tenant_id))
    ).scalars().all()
    for user in user_rows:
        _count_secret(user.totp_secret, counts)

    pqc_kid = NOT_RECORDED
    pqc_pub_pem = NOT_RECORDED
    if caps["ml_dsa_65"]:
        pqc_kid, pqc_pub_pem = get_ml_dsa_public_key_pem()

    hybrid_on = os.getenv("PQC_HYBRID_ENVELOPE", "true").strip().lower() not in {"0", "false", "no"}
    active_jwt = jwt_algorithm()
    accepted_jwts = accepted_jwt_algorithms()

    cbom = [
        {
            "component": "Secrets & TOTP Envelope",
            "algorithm": "ML-KEM-768 + HKDF-SHA-512 + AES-256-GCM" if (caps["ml_kem_768"] and hybrid_on) else "AES-256-GCM",
            "standard": "NIST FIPS 203 + FIPS 197" if (caps["ml_kem_768"] and hybrid_on) else "NIST FIPS 197",
            "quantum_level": "Hybrid PQC (NIST Level 3)" if (caps["ml_kem_768"] and hybrid_on) else "128-bit Grover-safe",
            "status": "pqc_ready" if (caps["ml_kem_768"] and hybrid_on) else "classical_safe",
        },
        {
            "component": "Forensic Bundle Signature",
            "algorithm": "ML-DSA-65" if caps["ml_dsa_65"] else "Unavailable",
            "standard": "NIST FIPS 204",
            "quantum_level": "PQC (NIST Level 3)" if caps["ml_dsa_65"] else "Not available",
            "status": "pqc_ready" if caps["ml_dsa_65"] else "action_required",
        },
        {
            "component": "Ledger & Bundle Hashing",
            "algorithm": "SHA-256 + SHA3-512 (dual-hash)",
            "standard": "NIST FIPS 180-4 + FIPS 202",
            "quantum_level": "256-bit preimage / 256-bit collision (SHA3-512)",
            "status": "pqc_ready",
        },
        {
            "component": "Session JWT Signing",
            "algorithm": active_jwt,
            "standard": "RFC 7518 HMAC-SHA",
            "quantum_level": "256-bit symmetric" if active_jwt == "HS512" else "128-bit symmetric",
            "status": "pqc_ready" if active_jwt == "HS512" else "transition",
        },
        {
            "component": "Transport TLS Profile",
            "algorithm": "TLS 1.3 X25519MLKEM768",
            "standard": "IETF draft + NIST FIPS 203",
            "quantum_level": "Hybrid PQC profile ready (infra/docker/nginx-pqc-tls.conf)",
            "status": "profile_ready",
        },
        {
            "component": "Password Hashing",
            "algorithm": "bcrypt",
            "standard": "Memory-hard KDF (Argon2id planned)",
            "quantum_level": "Salt + high work factor",
            "status": "transition",
        },
    ]

    return {
        "tenant_id": actor.tenant_id,
        "openssl_version": caps["openssl_version"],
        "capabilities": caps,
        "active_secrets_key_id": active_key_id(),
        "active_pqc_key_id": pqc_kid,
        "ml_dsa_65_public_key_pem": pqc_pub_pem,
        "jwt_algorithm": active_jwt,
        "accepted_jwt_algorithms": accepted_jwts,
        "secrets_inventory": counts,
        "tls_pqc_profile": "infra/docker/nginx-pqc-tls.conf",
        "cbom": cbom,
    }
