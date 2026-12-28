"""Async database engine and session factory supporting PostgreSQL+asyncpg and SQLite+aiosqlite."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from packages.shared.config import is_production
from services.api.db.models import Base


def get_database_url() -> str:
    return os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./agentic_soc.db")


class DatabaseManager:
    def __init__(self, url: str | None = None) -> None:
        self.url = url or get_database_url()
        connect_args = {"check_same_thread": False} if self.url.startswith("sqlite") else {}
        self.engine: AsyncEngine = create_async_engine(self.url, future=True, connect_args=connect_args)
        self.session_maker = async_sessionmaker(self.engine, class_=AsyncSession, expire_on_commit=False)

    async def init_schema(self) -> None:
        if is_production() and self.engine.dialect.name == "postgresql":
            # In production Postgres, migrations + RLS are applied by init scripts; verify connectivity.
            async with self.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def session(self) -> AsyncGenerator[AsyncSession, None]:
        async with self.session_maker() as s:
            yield s

    async def dispose(self) -> None:
        await self.engine.dispose()
