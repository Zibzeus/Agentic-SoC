"""Authentication, bootstrap, and TOTP 2FA routes."""

from __future__ import annotations

import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.schemas import Role
from services.api.core.auth import (
    create_access_token,
    generate_totp_secret,
    get_bootstrap_code,
    get_totp_uri,
    hash_password,
    verify_password,
    verify_totp_code,
)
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


class TOTPVerifyRequest(BaseModel):
    code: str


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
    return {"access_token": token, "user": {"id": user.id, "username": user.username, "role": user.role}}


@router.post("/login")
async def login(req: LoginRequest, session: AsyncSession = Depends(get_db)) -> dict:
    await set_auth_lookup_context(session)
    stmt = select(UserModel).where(UserModel.username == req.username.strip())
    user = (await session.execute(stmt)).scalar_one_or_none()
    if user is None or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if user.totp_enabled and not verify_totp_code(user.totp_secret or "", req.totp_code or ""):
        raise HTTPException(status_code=401, detail="Valid TOTP 2FA code required.")
    token = create_access_token(
        user_id=user.id, username=user.username, role=user.role, tenant_id=user.tenant_id
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "tenant_id": user.tenant_id,
            "totp_enabled": user.totp_enabled,
        },
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    req: UserCreateRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    if actor.role != Role.ADMIN.value:
        raise HTTPException(status_code=403, detail="Only admins may create users.")
    user = UserModel(
        id=f"usr-{uuid.uuid4().hex[:10]}",
        tenant_id=actor.tenant_id,
        username=req.username.strip(),
        password_hash=hash_password(req.password),
        role=req.role.value,
    )
    session.add(user)
    await session.commit()
    return {"id": user.id, "username": user.username, "role": user.role, "tenant_id": user.tenant_id}


@router.get("/me")
async def me(actor: AuthContext = Depends(get_current_actor)) -> dict:
    return {
        "user_id": actor.user_id,
        "username": actor.username,
        "role": actor.role,
        "tenant_id": actor.tenant_id,
        "actor_type": actor.actor_type,
    }


@router.post("/totp/setup")
async def totp_setup(
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict:
    user = await session.get(UserModel, actor.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    secret = generate_totp_secret()
    user.totp_secret = secret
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
    if not verify_totp_code(user.totp_secret, req.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code.")
    user.totp_enabled = True
    await session.commit()
    return {"totp_enabled": True}
