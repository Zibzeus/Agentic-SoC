"""Bifrost LLM gateway client with FinOps pricing, tier routing, and fail-closed production mode."""

from __future__ import annotations

import hashlib
import logging
import math
import os
import re
from typing import Any

import httpx

from packages.shared.config import is_production

logger = logging.getLogger(__name__)

# USD per 1,000 tokens (prompt, completion). Local Ollama models are always $0.00.
MODEL_PRICING_USD: dict[str, tuple[float, float]] = {
    "ollama/": (0.0, 0.0),
    "mock/": (0.0, 0.0),
    "gpt-4o-mini": (0.00015, 0.0006),
    "gpt-4o": (0.0025, 0.01),
    "claude-3-5-sonnet": (0.003, 0.015),
    "gemini-2.0-flash": (0.0001, 0.0004),
}
DEFAULT_PRICING_USD: tuple[float, float] = (0.002, 0.008)


class BudgetExceededError(RuntimeError):
    """Raised when a FinOps budget or token cap blocks an LLM invocation."""


def get_model_pricing(model: str) -> tuple[float, float]:
    low = (model or "").lower()
    if low.startswith(("ollama/", "mock/")):
        return (0.0, 0.0)
    for key, rate in MODEL_PRICING_USD.items():
        if key in low:
            return rate
    return DEFAULT_PRICING_USD


def is_zero_cost_model(model: str) -> bool:
    p_rate, c_rate = get_model_pricing(model)
    return p_rate == 0.0 and c_rate == 0.0


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    p_rate, c_rate = get_model_pricing(model)
    return round((prompt_tokens / 1000.0) * p_rate + (completion_tokens / 1000.0) * c_rate, 6)


def select_model(tier: str, default: str | None = None) -> str:
    env_key = f"BIFROST_MODEL_{tier.upper()}"
    return (
        os.getenv(env_key, "").strip()
        or default
        or os.getenv("BIFROST_DEFAULT_MODEL", "ollama/qwen2.5:7b")
    )


_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def clean_reasoning_output(raw_text: str) -> tuple[str, str]:
    """Strip <think>...</think> or stray leading reasoning ending in </think>; return (clean, reasoning)."""
    text = (raw_text or "").strip()
    if not text:
        return "", ""
    reasoning_parts: list[str] = []
    for m in _THINK_BLOCK_RE.finditer(text):
        reasoning_parts.append(m.group(0).replace("<think>", "").replace("</think>", "").strip())
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    if "</think>" in cleaned:
        before, after = cleaned.rsplit("</think>", 1)
        reasoning_parts.append(before.replace("<think>", "").strip())
        cleaned = after.strip()
    reasoning = "\n".join(p for p in reasoning_parts if p).strip()
    if not cleaned and reasoning:
        return reasoning, reasoning
    return cleaned, reasoning


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def deterministic_embedding(text: str, dim: int = 64) -> list[float]:
    """Generate a normalized deterministic 64-dim vector embedding for offline/air-gapped recall."""
    vec = [0.0] * dim
    tokens = [tok.strip(".,:;!?()[]{}\"'").lower() for tok in text.split() if tok.strip()]
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        for i in range(0, min(len(digest), dim), 2):
            idx = digest[i] % dim
            sign = 1.0 if (digest[i + 1] & 1) == 0 else -1.0
            vec[idx] += sign * (1.0 + (digest[i + 1] / 255.0) * 0.25)
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


class BifrostClient:
    """Async client calling Bifrost (/v1/chat/completions, /v1/embeddings).

    In ENV=production, offline_fallback defaults to False so unreachable gateways fail loudly
    unless a caller explicitly opts into allow_offline_fallback=True for eval/mock execution.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7108",
        default_model: str = "ollama/qwen2.5:7b",
        api_key: str | None = None,
        offline_fallback: bool | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model
        self.api_key = api_key
        self.offline_fallback = (not is_production()) if offline_fallback is None else offline_fallback
        self.timeout_seconds = timeout_seconds

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def chat_completion(
        self,
        messages: list[dict[str, str]],
        model: str | None = None,
        temperature: float = 0.1,
        max_tokens: int | None = None,
        allow_offline_fallback: bool | None = None,
    ) -> dict[str, Any]:
        target_model = model or self.default_model
        use_fallback = self.offline_fallback if allow_offline_fallback is None else allow_offline_fallback
        prompt_text = " ".join(m.get("content", "") for m in messages)
        payload: dict[str, Any] = {
            "model": target_model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False) as client:
                resp = await client.post(
                    f"{self.base_url}/v1/chat/completions",
                    json=payload,
                    headers=self._headers(),
                )
                resp.raise_for_status()
                data = resp.json()
                msg = data["choices"][0]["message"]
                raw_content = (msg.get("content") or msg.get("reasoning_content") or msg.get("reasoning") or "").strip()
                content, reasoning = clean_reasoning_output(raw_content)
                if not reasoning and msg.get("reasoning_content"):
                    reasoning = str(msg["reasoning_content"]).strip()
                raw_usage = data.get("usage") or {}
                p_tok = int(raw_usage.get("prompt_tokens") or estimate_tokens(prompt_text))
                c_tok = int(raw_usage.get("completion_tokens") or estimate_tokens(content))
                return {
                    "content": content,
                    "reasoning": reasoning,
                    "model": data.get("model", target_model),
                    "mode": "bifrost",
                    "usage": {
                        "prompt_tokens": p_tok,
                        "completion_tokens": c_tok,
                        "total_tokens": p_tok + c_tok,
                        "estimated_usd": estimate_cost_usd(target_model, p_tok, c_tok),
                    },
                }
        except Exception as exc:
            if not use_fallback:
                raise
            logger.warning("Bifrost unavailable (%s); returning explicit mock/offline response", exc)
            content = (
                "Offline fallback assessment: Bifrost gateway was unreachable. "
                "Automated reasoning paused; evidence gathered deterministically and queued for analyst review."
            )
            p_tok = estimate_tokens(prompt_text)
            c_tok = estimate_tokens(content)
            return {
                "content": content,
                "model": target_model,
                "mode": "offline_fallback",
                "error": str(exc),
                "usage": {
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": p_tok + c_tok,
                    "estimated_usd": estimate_cost_usd(target_model, p_tok, c_tok),
                },
            }

    async def embed(self, text: str, dim: int = 64) -> list[float]:
        """Compute embedding via Bifrost when configured without fallback, else deterministic vector."""
        if self.offline_fallback:
            return deterministic_embedding(text, dim=dim)
        async with httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False) as client:
            resp = await client.post(
                f"{self.base_url}/v1/embeddings",
                json={"model": self.default_model, "input": text},
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()
            raw = data["data"][0]["embedding"][:dim]
            if len(raw) < dim:
                raw = raw + [0.0] * (dim - len(raw))
            return raw
