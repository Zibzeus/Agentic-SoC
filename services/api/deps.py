"""FastAPI dependencies for DB sessions, PostgreSQL RLS tenant context, auth, and RBAC."""

from __future__ import annotations

import hmac
import logging
import os
from collections.abc import AsyncGenerator
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.config import is_production
from packages.shared.schemas import Role
from services.api.core.auth import decode_access_token

logger = logging.getLogger(__name__)


@dataclass
class AuthContext:
    user_id: str
    username: str
    role: str
    tenant_id: str
    actor_type: str = "human"


def _reapply_tenant_rls(sync_session, transaction, connection) -> None:
    """Re-bind transaction-local app.tenant_id whenever a new transaction begins on a pooled connection."""
    tid = sync_session.info.get("rls_tenant_id")
    if tid and connection.dialect.name == "postgresql":
        connection.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": tid})


async def set_tenant_rls(session: AsyncSession, tenant_id: str) -> None:
    """Bind app.tenant_id transaction-locally so RLS survives commits and never bleeds across pooled connections."""
    session.info["rls_tenant_id"] = tenant_id
    if not session.info.get("_rls_hook_attached"):
        event.listen(session.sync_session, "after_begin", _reapply_tenant_rls)
        session.info["_rls_hook_attached"] = True
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(text("SELECT set_config('app.tenant_id', :tid, true)"), {"tid": tenant_id})


async def set_auth_lookup_context(session: AsyncSession) -> None:
    """Enable narrow auth lookup policy for bootstrap/login before a tenant JWT exists."""
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await session.execute(text("SELECT set_config('app.auth_lookup', 'on', false)"))


async def get_db(request: Request) -> AsyncGenerator[AsyncSession, None]:
    async with request.app.state.db.session_maker() as session:
        yield session


def is_dev_mode() -> bool:
    if is_production():
        return False
    return os.getenv("DEV_MODE", "false").lower() in {"1", "true", "yes"}


async def get_current_actor(
    authorization: str | None = Header(default=None),
    x_internal_token: str | None = Header(default=None, alias="X-Agent-Internal-Token"),
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
) -> AuthContext:
    internal_secret = os.getenv("AGENT_INTERNAL_TOKEN", "")
    if x_internal_token and internal_secret and hmac.compare_digest(x_internal_token, internal_secret):
        return AuthContext(
            user_id="agent-runtime",
            username="agent-runtime",
            role=Role.TIER2_ANALYST.value,
            tenant_id=x_tenant_id or os.getenv("DEFAULT_TENANT_ID", "default-soc"),
            actor_type="agent",
        )

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token)
            return AuthContext(
                user_id=str(payload["sub"]),
                username=str(payload["username"]),
                role=str(payload["role"]),
                tenant_id=str(payload.get("tenant_id", "default-soc")),
                actor_type="human",
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid authentication token: {exc}",
            ) from exc

    if is_dev_mode():
        return AuthContext(
            user_id="dev-admin",
            username="dev-admin",
            role=Role.ADMIN.value,
            tenant_id=x_tenant_id or os.getenv("DEFAULT_TENANT_ID", "default-soc"),
            actor_type="human",
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required. Provide Bearer token.",
    )


async def get_tenant_db(
    request: Request,
    actor: AuthContext = Depends(get_current_actor),
) -> AsyncGenerator[AsyncSession, None]:
    """Yield a DB session bound to actor.tenant_id for PostgreSQL Row-Level Security."""
    async with request.app.state.db.session_maker() as session:
        await set_tenant_rls(session, actor.tenant_id)
        try:
            yield session
        finally:
            session.info.pop("rls_tenant_id", None)
            bind = session.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                try:
                    await session.execute(text("RESET app.tenant_id"))
                except Exception:
                    logger.debug("Failed to reset app.tenant_id on DB session", exc_info=True)


def require_roles(*allowed_roles: str):
    async def _checker(actor: AuthContext = Depends(get_current_actor)) -> AuthContext:
        if actor.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.role}' lacks permission; requires one of {sorted(allowed_roles)}.",
            )
        return actor

    return _checker
