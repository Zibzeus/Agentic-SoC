"""WIB (Asia/Jakarta, UTC+7) timezone helpers and zero-fabrication constants."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

WIB_TZ = timezone(timedelta(hours=7), name="WIB")
NOT_RECORDED = "Not recorded"


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def wib_now() -> datetime:
    """Return current timezone-aware WIB (UTC+7) datetime."""
    return datetime.now(WIB_TZ)


def format_wib(dt: datetime | None) -> str:
    """Format a datetime in WIB (Asia/Jakarta), or return NOT_RECORDED when absent."""
    if dt is None:
        return NOT_RECORDED
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")


def ensure_recorded(value: object) -> object:
    """Enforce zero-fabrication policy: replace empty/None metrics with 'Not recorded'."""
    if value is None or value == "":
        return NOT_RECORDED
    return value
