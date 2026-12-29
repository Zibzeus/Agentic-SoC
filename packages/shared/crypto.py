"""AES-256-GCM secret encryption-at-rest with tenant-bound AAD and zero-downtime key rotation."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from packages.shared.config import is_placeholder_secret, is_production

ENVELOPE_PREFIX = "enc:v1:"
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


def active_key_id() -> str:
    return (os.getenv("SECRETS_KEY_ID") or "k1").strip() or "k1"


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


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(ENVELOPE_PREFIX)


def needs_rotation(value: str | None) -> bool:
    if not value:
        return False
    if not is_encrypted(value):
        return True
    parts = value.split(":", 4)
    if len(parts) != 5:
        return True
    return parts[2] != active_key_id()


def encrypt_secret(plaintext: str, *, tenant_id: str, record_id: str, field_name: str) -> str:
    if not plaintext:
        return ""
    kid, keys = _load_keyring()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(keys[kid]).encrypt(
        nonce,
        plaintext.encode("utf-8"),
        _aad(tenant_id, record_id, field_name),
    )
    nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
    ct_b64 = base64.urlsafe_b64encode(ciphertext).decode("ascii")
    return f"{ENVELOPE_PREFIX}{kid}:{nonce_b64}:{ct_b64}"


def decrypt_secret(stored: str, *, tenant_id: str, record_id: str, field_name: str) -> str:
    if not stored:
        return ""
    if not is_encrypted(stored):
        # Legacy plaintext pass-through so existing rows remain readable until rotated.
        return stored
    parts = stored.split(":", 4)
    if len(parts) != 5:
        raise SecretDecryptionError("Malformed secret envelope.")
    _, _, kid, nonce_b64, ct_b64 = parts
    _, keys = _load_keyring()
    key = keys.get(kid)
    if key is None:
        raise SecretDecryptionError(f"Unknown secret key id '{kid}'.")
    try:
        nonce = base64.urlsafe_b64decode(nonce_b64 + "=" * (-len(nonce_b64) % 4))
        ciphertext = base64.urlsafe_b64decode(ct_b64 + "=" * (-len(ct_b64) % 4))
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _aad(tenant_id, record_id, field_name))
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise SecretDecryptionError("Secret decryption failed: invalid key, corrupted payload, or tenant AAD mismatch.") from exc
