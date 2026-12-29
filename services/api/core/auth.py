"""Native authentication (bcrypt + JWT + TOTP 2FA) and RBAC enforcement."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta

import bcrypt
import jwt
import pyotp

from packages.shared.config import is_placeholder_secret, is_production
from packages.shared.runtime_config import get_bool_setting
from packages.shared.schemas import Role
from packages.shared.time_utils import utc_now

FOUR_EYES_APPROVER_ROLES: frozenset[str] = frozenset({Role.ADMIN.value, Role.CONTAINMENT_APPROVER.value})
_EPHEMERAL_DEV_SECRET = secrets.token_urlsafe(48)
_BOOTSTRAP_CODE = os.getenv("BOOTSTRAP_SETUP_CODE") or secrets.token_urlsafe(12)


def get_jwt_secret() -> str:
    env_val = os.getenv("JWT_SECRET_KEY", "")
    if is_production():
        if is_placeholder_secret(env_val):
            raise RuntimeError("JWT_SECRET_KEY must be a strong non-placeholder secret in production.")
        return env_val
    return env_val or _EPHEMERAL_DEV_SECRET


def get_bootstrap_code() -> str:
    return os.getenv("BOOTSTRAP_SETUP_CODE") or _BOOTSTRAP_CODE


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


_ALLOWED_JWT_ALGS: frozenset[str] = frozenset({"HS512", "HS384", "HS256"})


def jwt_algorithm() -> str:
    alg = (os.getenv("JWT_ALGORITHM") or "HS512").strip().upper()
    return alg if alg in _ALLOWED_JWT_ALGS else "HS512"


def accepted_jwt_algorithms() -> list[str]:
    primary = jwt_algorithm()
    allow_legacy = get_bool_setting("jwt_allow_legacy_hs256", "JWT_ALLOW_LEGACY_HS256", True)
    if allow_legacy and primary != "HS256":
        return [primary, "HS256"]
    return [primary]


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: str,
    tenant_id: str = "default-soc",
    ttl_hours: int = 12,
) -> str:
    now = utc_now()
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "tenant_id": tenant_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=ttl_hours)).timestamp()),
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=jwt_algorithm())


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, get_jwt_secret(), algorithms=accepted_jwt_algorithms())


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Agentic-Soc")


def verify_totp_code(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
