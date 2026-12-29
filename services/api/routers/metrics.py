"""Authenticated Prometheus /metrics endpoint."""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from packages.shared.pqc import pqc_capabilities
from services.api.core.auth import decode_access_token
from services.api.core.metrics import metrics_registry
from services.api.db.models import ApprovalModel, FindingModel, WorkflowRunModel
from services.api.deps import set_tenant_rls

router = APIRouter(tags=["observability"])


def _authorize_metrics(
    authorization: str | None,
    x_internal_token: str | None,
    x_metrics_token: str | None,
) -> str | None:
    """Return tenant_id if JWT-scoped, '' if service-scoped token, or raise 401."""
    scrape_secret = (os.getenv("METRICS_SCRAPE_TOKEN") or "").strip()
    if x_metrics_token and scrape_secret and hmac.compare_digest(x_metrics_token, scrape_secret):
        return ""

    internal_secret = (os.getenv("AGENT_INTERNAL_TOKEN") or "").strip()
    if x_internal_token and internal_secret and hmac.compare_digest(x_internal_token, internal_secret):
        return ""

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(token)
            return str(payload.get("tenant_id") or "default-soc")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid authentication token: {exc}",
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Metrics authentication required (Bearer JWT, X-Agent-Internal-Token, or X-Metrics-Token).",
    )


@router.get("/metrics")
async def api_prometheus_metrics(
    request: Request,
    authorization: str | None = Header(default=None),
    x_internal_token: str | None = Header(default=None, alias="X-Agent-Internal-Token"),
    x_metrics_token: str | None = Header(default=None, alias="X-Metrics-Token"),
) -> PlainTextResponse:
    tenant_scope = _authorize_metrics(authorization, x_internal_token, x_metrics_token)
    caps = pqc_capabilities()
    extra: dict[str, Any] = {
        "pqc": {
            "ml_kem_768": bool(caps.get("ml_kem_768")),
            "ml_dsa_65": bool(caps.get("ml_dsa_65")),
        },
        "findings_total": 0,
        "approvals_pending": 0,
        "workflow_runs_by_status": {},
    }

    if tenant_scope:
        async with request.app.state.db.session_maker() as session:
            await set_tenant_rls(session, tenant_scope)
            extra["findings_total"] = int(
                (
                    await session.execute(
                        select(func.count(FindingModel.id)).where(FindingModel.tenant_id == tenant_scope)
                    )
                ).scalar()
                or 0
            )
            extra["approvals_pending"] = int(
                (
                    await session.execute(
                        select(func.count(ApprovalModel.id)).where(
                            ApprovalModel.tenant_id == tenant_scope,
                            ApprovalModel.status == "pending",
                        )
                    )
                ).scalar()
                or 0
            )
            rows = (
                await session.execute(
                    select(WorkflowRunModel.status, func.count(WorkflowRunModel.id))
                    .where(WorkflowRunModel.tenant_id == tenant_scope)
                    .group_by(WorkflowRunModel.status)
                )
            ).all()
            extra["workflow_runs_by_status"] = {str(st): int(cnt) for st, cnt in rows}

    body = metrics_registry.render_prometheus(extra)
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")
