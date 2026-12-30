"""FastAPI Control Plane application factory with fail-closed production startup checks."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from packages.shared.config import is_production, validate_runtime_env
from packages.shared.logging_utils import configure_logging
from packages.shared.nats_client import NatsBus
from packages.shared.runtime_config import clear_runtime_overrides, get_list_setting
from packages.shared.time_utils import format_wib, wib_now
from services.api.core.auth import get_bootstrap_code
from services.api.core.bifrost_sync import sync_providers_to_bifrost
from services.api.core.metrics import metrics_registry
from services.api.core.scheduler import scheduler_background_loop
from services.api.core.settings import load_startup_settings
from services.api.db.session import DatabaseManager
from services.api.deps import set_tenant_rls
from services.api.routers import (
    agents_swarm,
    approvals,
    auth,
    cases,
    copilot,
    detections,
    evals,
    federation,
    hunts,
    integrations,
    mcp_server,
    memory_ti,
    metrics,
    ops_automation,
    security,
    settings,
    stream,
    triage,
    workflows,
)

configure_logging("api")
logger = logging.getLogger(__name__)


def create_app(database_url: str | None = None, nats_url: str | None = None) -> FastAPI:
    clear_runtime_overrides()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        validate_runtime_env("api")
        app.state.db = DatabaseManager(database_url)
        await app.state.db.init_schema()
        try:
            default_tid = os.getenv("DEFAULT_TENANT_ID", "default-soc")
            async with app.state.db.session_maker() as session:
                await set_tenant_rls(session, default_tid)
                await load_startup_settings(session, tenant_id=default_tid)
                await sync_providers_to_bifrost(session, tenant_id=default_tid)
        except Exception:
            logger.debug("Startup platform settings/Bifrost sync skipped", exc_info=True)
        resolved_nats = os.getenv("NATS_URL", "") if nats_url is None else nats_url
        app.state.nats = NatsBus(resolved_nats)
        nats_ok = await app.state.nats.connect()
        if is_production() and not nats_ok:
            raise RuntimeError("NATS JetStream connection is required when ENV=production.")
        if not is_production():
            if os.getenv("DEV_MODE", "false").lower() in {"1", "true", "yes"}:
                logger.warning("DEV_MODE=true is active: auth bypass enabled for local development only.")
            else:
                logger.info("First-boot admin setup code: %s", get_bootstrap_code())
        sched_task = asyncio.create_task(scheduler_background_loop(app))
        try:
            yield
        finally:
            sched_task.cancel()
            try:
                await sched_task
            except asyncio.CancelledError:
                pass
            await app.state.nats.close()
            await app.state.db.dispose()

    app = FastAPI(
        title="Agentic-Soc Control Plane",
        version="1.2.0",
        description="Standalone SIEM-agnostic AGPL-3.0 Agentic SOC Platform.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def record_metrics_middleware(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        if request.url.path != "/metrics":
            route = request.scope.get("route")
            route_path = getattr(route, "path", request.url.path)
            metrics_registry.record_http_request(
                request.method,
                str(route_path),
                response.status_code,
                time.perf_counter() - start,
            )
        return response

    default_origins = [
        "http://127.0.0.1:7100",
        "http://localhost:7100",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    configured_origins = get_list_setting("cors_allowed_origins", "CORS_ALLOWED_ORIGINS", [])
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(dict.fromkeys([*default_origins, *configured_origins])),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/healthz")
    async def healthz() -> dict:
        return {
            "ok": True,
            "service": "agentic-soc-api",
            "version": "1.2.0",
            "env": os.getenv("ENV", "development"),
            "time_wib": format_wib(wib_now()),
        }

    app.include_router(auth.router)
    app.include_router(federation.router)
    app.include_router(triage.router)
    app.include_router(cases.router)
    app.include_router(approvals.router)
    app.include_router(workflows.router)
    app.include_router(agents_swarm.router)
    app.include_router(memory_ti.router)
    app.include_router(hunts.router)
    app.include_router(copilot.router)
    app.include_router(detections.router)
    app.include_router(ops_automation.router)
    app.include_router(evals.router)
    app.include_router(integrations.router)
    app.include_router(mcp_server.router)
    app.include_router(security.router)
    app.include_router(settings.router)
    app.include_router(stream.router)
    app.include_router(metrics.router)
    return app


app = create_app()
