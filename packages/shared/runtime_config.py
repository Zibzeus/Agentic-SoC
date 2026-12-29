"""Shared in-process live runtime configuration overrides (Web UI over .env defaults)."""

from __future__ import annotations

import os
from typing import Any

_OVERRIDES: dict[str, Any] = {}


def set_runtime_overrides(overrides: dict[str, Any]) -> None:
    _OVERRIDES.clear()
    for k, v in overrides.items():
        if v is not None:
            _OVERRIDES[k] = v


def clear_runtime_overrides() -> None:
    _OVERRIDES.clear()


def get_runtime_overrides() -> dict[str, Any]:
    return dict(_OVERRIDES)


def get_bool_setting(key: str, env_var: str, default: bool) -> bool:
    if key in _OVERRIDES:
        val = _OVERRIDES[key]
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in {"1", "true", "yes", "on"}
    raw = os.getenv(env_var)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def get_str_setting(key: str, env_var: str, default: str = "") -> str:
    if key in _OVERRIDES:
        return str(_OVERRIDES[key]).strip()
    raw = os.getenv(env_var)
    return raw.strip() if raw is not None else default


def get_int_setting(key: str, env_var: str, default: int) -> int:
    if key in _OVERRIDES:
        try:
            return int(_OVERRIDES[key])
        except (TypeError, ValueError):
            return default
    raw = os.getenv(env_var)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def get_float_setting(key: str, env_var: str, default: float) -> float:
    if key in _OVERRIDES:
        try:
            return float(_OVERRIDES[key])
        except (TypeError, ValueError):
            return default
    raw = os.getenv(env_var)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def get_list_setting(key: str, env_var: str, default: list[str] | tuple[str, ...]) -> list[str]:
    if key in _OVERRIDES:
        val = _OVERRIDES[key]
        if isinstance(val, list):
            return [str(item).strip() for item in val if str(item).strip()]
        return [item.strip() for item in str(val).split(",") if item.strip()]
    raw = os.getenv(env_var)
    if raw is None or raw.strip() == "":
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]
