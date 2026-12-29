"""Hybrid Post-Quantum secret encryption-at-rest (ML-KEM-768 + HKDF-SHA-512 + AES-256-GCM + AAD)."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from packages.shared.config import is_placeholder_secret, is_production
from packages.shared.pqc import (
    PqcUnavailableError,
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    pqc_capabilities,
)
from packages.shared.runtime_config import get_bool_setting

ENVELOPE_PREFIX = "enc:v1:"
ENVELOPE_V2_PQ_PREFIX = "enc:v2-pq:"
_DEV_FALLBACK_KEY = hashlib.sha256(b"agentic-soc-local-dev-only-key-do-not-use-in-prod").digest()


class SecretDecryptionError(ValueError):
    """Raised when ciphertext is corrupted, AAD mismatches, or key ID is missing."""


def _decode_key(raw: str) -> bytes:
    cleaned = raw.strip()
    try:
        decoded = base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
        if len(decoded) == 32:
            return decoded
    except ValueError:
        pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


def active_key_id() -> str:
    return (os.getenv("SECRETS_KEY_ID") or "k1").strip() or "k1"


def _hybrid_enabled() -> bool:
    if not get_bool_setting("pqc_hybrid_envelope", "PQC_HYBRID_ENVELOPE", True):
        return False
    return bool(pqc_capabilities()["ml_kem_768"])


def _load_keyring() -> tuple[str, dict[str, bytes]]:
    kid = active_key_id()
    raw_master = (os.getenv("SECRETS_MASTER_KEY") or "").strip()
    keys: dict[str, bytes] = {}
    if raw_master:
        if is_production() and is_placeholder_secret(raw_master, min_len=32):
            raise RuntimeError("SECRETS_MASTER_KEY must be a strong non-placeholder secret in production.")
        keys[kid] = _decode_key(raw_master)
    elif is_production():
        raise RuntimeError("SECRETS_MASTER_KEY is required when ENV=production.")
    else:
        keys[kid] = _DEV_FALLBACK_KEY

    prev_raw = (os.getenv("SECRETS_PREVIOUS_KEYS") or "").strip()
    for pair in prev_raw.split(","):
        if ":" not in pair:
            continue
        pkid, pval = pair.split(":", 1)
        pkid = pkid.strip()
        pval = pval.strip()
        if pkid and pval and pkid not in keys:
            keys[pkid] = _decode_key(pval)
    return kid, keys


def _aad(tenant_id: str, record_id: str, field_name: str) -> bytes:
    return f"{tenant_id}:{record_id}:{field_name}".encode()


def _derive_hybrid_key(master_key: bytes, pq_shared_secret: bytes, aad: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=None,
        info=b"agentic-soc:v2-pq:" + aad,
    ).derive(master_key + pq_shared_secret)


def is_encrypted(value: str | None) -> bool:
    s = str(value or "")
    return s.startswith(ENVELOPE_V2_PQ_PREFIX) or s.startswith(ENVELOPE_PREFIX)


def is_pqc_encrypted(value: str | None) -> bool:
    return str(value or "").startswith(ENVELOPE_V2_PQ_PREFIX)


def needs_rotation(value: str | None) -> bool:
    if not value:
        return False
    if not is_encrypted(value):
        return True
    if _hybrid_enabled() and not is_pqc_encrypted(value):
        return True
    parts = value.split(":", 6)
    return len(parts) < 5 or parts[2] != active_key_id()


def encrypt_secret(plaintext: str, *, tenant_id: str, record_id: str, field_name: str) -> str:
    if not plaintext:
        return ""
    kid, keys = _load_keyring()
    aad = _aad(tenant_id, record_id, field_name)
    nonce = secrets.token_bytes(12)

    if _hybrid_enabled():
        kem_kid, kem_ct, pq_ss = ml_kem_768_encapsulate()
        hybrid_key = _derive_hybrid_key(keys[kid], pq_ss, aad)
        aes_ct = AESGCM(hybrid_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
        return f"{ENVELOPE_V2_PQ_PREFIX}{kid}:{kem_kid}:{_b64e(kem_ct)}:{_b64e(nonce)}:{_b64e(aes_ct)}"

    ciphertext = AESGCM(keys[kid]).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return f"{ENVELOPE_PREFIX}{kid}:{_b64e(nonce)}:{_b64e(ciphertext)}"


def decrypt_secret(stored: str, *, tenant_id: str, record_id: str, field_name: str) -> str:
    if not stored:
        return ""
    if not is_encrypted(stored):
        return stored

    aad = _aad(tenant_id, record_id, field_name)
    _, keys = _load_keyring()

    if is_pqc_encrypted(stored):
        parts = stored.split(":", 6)
        if len(parts) != 7:
            raise SecretDecryptionError("Malformed hybrid PQC secret envelope.")
        _, _, kid, kem_kid, kem_ct_b64, nonce_b64, aes_ct_b64 = parts
        key = keys.get(kid)
        if key is None:
            raise SecretDecryptionError(f"Unknown secret key id '{kid}'.")
        try:
            pq_ss = ml_kem_768_decapsulate(kem_kid, _b64d(kem_ct_b64))
            hybrid_key = _derive_hybrid_key(key, pq_ss, aad)
            plaintext = AESGCM(hybrid_key).decrypt(_b64d(nonce_b64), _b64d(aes_ct_b64), aad)
            return plaintext.decode("utf-8")
        except (PqcUnavailableError, InvalidTag, ValueError, UnicodeDecodeError) as exc:
            raise SecretDecryptionError(
                "Hybrid PQC decryption failed: invalid key, corrupted payload, or tenant AAD mismatch."
            ) from exc

    parts = stored.split(":", 4)
    if len(parts) != 5:
        raise SecretDecryptionError("Malformed secret envelope.")
    _, _, kid, nonce_b64, ct_b64 = parts
    key = keys.get(kid)
    if key is None:
        raise SecretDecryptionError(f"Unknown secret key id '{kid}'.")
    try:
        plaintext = AESGCM(key).decrypt(_b64d(nonce_b64), _b64d(ct_b64), aad)
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise SecretDecryptionError(
            "Secret decryption failed: invalid key, corrupted payload, or tenant AAD mismatch."
        ) from exc
