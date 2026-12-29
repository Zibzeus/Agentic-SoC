"""Copilot real-LLM chat route."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from services.api.core.copilot import run_copilot_chat
from services.api.core.deep_hunt import FinOpsBudgetExceededError
from services.api.deps import AuthContext, get_current_actor, get_tenant_db

router = APIRouter(prefix="/api/v1/copilot", tags=["copilot"])


class CopilotMessageIn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(min_length=1, max_length=4000)


class CopilotChatRequest(BaseModel):
    messages: list[CopilotMessageIn] = Field(min_length=1, max_length=16)
    model: str | None = None
    max_tokens: int = Field(default=512, ge=32, le=2048)


@router.post("/chat")
async def api_copilot_chat(
    payload: CopilotChatRequest,
    actor: AuthContext = Depends(get_current_actor),
    session: AsyncSession = Depends(get_tenant_db),
) -> dict[str, Any]:
    try:
        return await run_copilot_chat(
            session,
            tenant_id=actor.tenant_id,
            messages=[m.model_dump() for m in payload.messages],
            actor=actor.username,
            model=payload.model,
            max_tokens=payload.max_tokens,
        )
    except FinOpsBudgetExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Bifrost LLM request failed: {exc}") from exc
