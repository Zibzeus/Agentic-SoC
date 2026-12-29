"""Authentication, User/RBAC Management, bootstrap, and PQC-encrypted TOTP 2FA routes."""

from __future__ import annotations

import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import decrypt_secret, encrypt_secret
from packages.shared.schemas import Role
from packages.shared.time_utils import format_wib
from services.api.core.auth import (
    create_access_token,
    generate_totp_secret,
    get_bootstrap_code,
    get_totp_uri,
    hash_password,
    verify_password,
    verify_totp_code,
)
from services.api.core.governance import append_ledger_entry
from services.api.db.models import UserModel
from services.api.deps import AuthContext, get_current_actor, get_db, get_tenant_db, set_auth_lookup_context

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class BootstrapRequest(BaseModel):
    setup_code: str
    username: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=8, max_length=128)
    tenant_id: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = None


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=8, max_length=128)
    role: Role = Role.TIER1_ANALYST


class UserRoleUpdateRequest(BaseModel):
    role: Role


class TOTPVerifyRequest(BaseModel):
    code: str


class TOTPDisableRequest(BaseModel):
    code: str | None = None
    password: str | None = None


def _decrypt_user_totp(user: UserModel) -> str:
    if not user.totp_secret:
        return ""
    return decrypt_secret(
        user.totp_secret,
        tenant_id=user.tenant_id,
        record_id=user.id,
        field_name="totp_secret",
    )


def _user_summary(user: UserModel) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "tenant_id": user.tenant_id,
        "totp_enabled": bool(user.totp_enabled),
        "created_at_wib": format_wib(user.created_at),
    }


@router.get("/status")
async def auth_status(session: AsyncSession = Depends(get_db)) -> dict:
    await set_auth_lookup_context(session)
    count = int((await session.execute(select(func.count(UserModel.id)))).scalar_one() or 0)
    return {"bootstrapped": count > 0, "user_count": count}


@router.post("/bootstrap", status_code=status.HTTP_201_CREATED)
async def bootstrap_admin(req: BootstrapRequest, session: AsyncSession = Depends(get_db)) -> dict:
    await set_auth_lookup_context(session)
    count = int((await session.execute(select(func.count(UserModel.id)))).scalar_one() or 0)
    if count > 0:
        raise HTTPException(status_code=409, detail="Platform is already bootstrapped.")
    if req.setup_code != get_bootstrap_code():
        raise HTTPException(status_code=403, detail="Invalid setup code.")
    tenant = req.tenant_id or os.getenv("DEFAULT_TENANT_ID", "default-soc")
    user = UserModel(
        id=f"usr-{uuid.uuid4().hex[:10]}",
        tenant_id=tenant,
        username=req.username.strip(),
        password_hash=hash_password(req.password),
        role=Role.ADMIN.value,
    )
    session.add(user)
    await session.commit()
    token = create_access_token(
        user_id=user.id, username=user.username, role=user.role, tenant_id=user.tenant_id
    )
    return {"access_token": token, "user": _user_summary(user)}


@router.post("/login")
async def login(req: LoginRequest, session: AsyncSession = Depends(get_db)) -> dict:
    await set_auth_lookup_context(session)
    stmt = select(UserModel).where(UserModel.username == req.username.strip())
    user = (await session.execute(stmt)).scalar_one_or_none()
    if user is None or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if user.totp_enabled and not verify_totp_code(_decrypt_user_totp(user), req.totp_code or ""):
        raise HTTPException(status_code=401, detail="Valid TOTP 2FA code required.")
    token = create_access_token(
        user_id=user.id, username=user.username, role=user.role, tenant_id=user.tenant_id
    )
    return {"access_token": token, "token_type": "bearer", "user": _user_summary(user)}


@router.get("/users")
async def list_users(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> list[dict]:
    if actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may list users.")
    rows = (
        await session.execute(
            select(UserModel)
            .where(UserModel.tenant_id == actor.tenant_id)
            .order_by(UserModel.created_at.asc())
        )
    ).scalars().all()
    return [_user_summary(u) for u in rows]


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    req: UserCreateRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    if actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may create users.")
    uname = req.username.strip()
    existing = (await session.execute(select(UserModel).where(UserModel.username == uname))).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"Username '{uname}' already exists.")
    user = UserModel(
        id=f"usr-{uuid.uuid4().hex[:10]}",
        tenant_id=actor.tenant_id,
        username=uname,
        password_hash=hash_password(req.password),
        role=req.role.value,
    )
    session.add(user)
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="user.created",
        actor=actor.username,
        payload={"user_id": user.id, "username": uname, "role": req.role.value},
    )
    await session.commit()
    return _user_summary(user)


@router.patch("/users/{user_id}/role")
async def update_user_role(
    user_id: str,
    req: UserRoleUpdateRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    if actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may update user roles.")
    user = await session.get(UserModel, user_id)
    if user is None or user.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.role == Role.ADMIN.value and req.role != Role.ADMIN:
        admin_count = int(
            (
                await session.execute(
                    select(func.count(UserModel.id)).where(
                        UserModel.tenant_id == actor.tenant_id,
                        UserModel.role == Role.ADMIN.value,
                    )
                )
            ).scalar_one()
            or 0
        )
        if admin_count <= 1:
            raise HTTPException(status_code=409, detail="Cannot demote the last admin in this tenant.")
    prev_role = user.role
    user.role = req.role.value
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="user.role_updated",
        actor=actor.username,
        payload={"user_id": user.id, "username": user.username, "from_role": prev_role, "to_role": user.role},
    )
    await session.commit()
    return _user_summary(user)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: str,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> None:
    if actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may delete users.")
    if user_id == actor.user_id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account.")
    user = await session.get(UserModel, user_id)
    if user is None or user.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.role == Role.ADMIN.value:
        admin_count = int(
            (
                await session.execute(
                    select(func.count(UserModel.id)).where(
                        UserModel.tenant_id == actor.tenant_id,
                        UserModel.role == Role.ADMIN.value,
                    )
                )
            ).scalar_one()
            or 0
        )
        if admin_count <= 1:
            raise HTTPException(status_code=409, detail="Cannot delete the last admin in this tenant.")
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="user.deleted",
        actor=actor.username,
        payload={"user_id": user.id, "username": user.username, "role": user.role},
    )
    await session.delete(user)
    await session.commit()


@router.get("/me")
async def me(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    user = await session.get(UserModel, actor.user_id)
    return {
        "user_id": actor.user_id,
        "username": actor.username,
        "role": actor.role,
        "tenant_id": actor.tenant_id,
        "actor_type": actor.actor_type,
        "totp_enabled": bool(user.totp_enabled) if user else False,
    }


@router.post("/totp/setup")
async def totp_setup(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    user = await session.get(UserModel, actor.user_id)
    if user is None or user.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="User not found.")
    secret = generate_totp_secret()
    user.totp_secret = encrypt_secret(
        secret,
        tenant_id=user.tenant_id,
        record_id=user.id,
        field_name="totp_secret",
    )
    user.totp_enabled = False
    await session.commit()
    return {"secret": secret, "otpauth_uri": get_totp_uri(secret, user.username)}


@router.post("/totp/verify")
async def totp_verify(
    req: TOTPVerifyRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    user = await session.get(UserModel, actor.user_id)
    if user is None or not user.totp_secret:
        raise HTTPException(status_code=400, detail="TOTP setup has not been started.")
    if not verify_totp_code(_decrypt_user_totp(user), req.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code.")
    user.totp_enabled = True
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="user.totp_enabled",
        actor=actor.username,
        payload={"user_id": user.id},
    )
    await session.commit()
    return {"totp_enabled": True}


@router.post("/totp/disable")
async def totp_disable(
    req: TOTPDisableRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    user = await session.get(UserModel, actor.user_id)
    if user is None or user.tenant_id != actor.tenant_id:
        raise HTTPException(status_code=404, detail="User not found.")
    totp_ok = bool(req.code and user.totp_secret and verify_totp_code(_decrypt_user_totp(user), req.code))
    pw_ok = bool(req.password and verify_password(req.password, user.password_hash))
    if not (totp_ok or pw_ok):
        raise HTTPException(status_code=401, detail="Valid TOTP code or current password required to disable 2FA.")
    user.totp_secret = None
    user.totp_enabled = False
    await append_ledger_entry(
        session,
        tenant_id=actor.tenant_id,
        event_type="user.totp_disabled",
        actor=actor.username,
        payload={"user_id": user.id},
    )
    await session.commit()
    return {"totp_enabled": False}
