"""Encrypted outbound alerting channels (Telegram, Slack, Discord, Teams, Webhook) with anti-SSRF."""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.shared.crypto import decrypt_secret, encrypt_secret
from packages.shared.time_utils import NOT_RECORDED, format_wib, utc_now
from services.api.core.governance import append_ledger_entry
from services.api.core.stix_taxii import validate_ti_url
from services.api.db.models import NotificationChannelModel, NotificationDeliveryModel
from services.api.deps import set_tenant_rls

CHANNEL_TYPES = frozenset({"telegram", "slack", "discord", "teams", "webhook"})
ALERT_EVENTS = (
    "critical_finding",
    "approval_pending",
    "ti_resweep",
    "finops_warning",
    "sla_breach",
)


def _serialize_channel(row: NotificationChannelModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "name": row.name,
        "channel_type": row.channel_type,
        "target_url_set": bool(row.target_url_enc),
        "secret_set": bool(row.secret_enc),
        "chat_id": row.chat_id,
        "events": list(row.events_json or []),
        "enabled": bool(row.enabled),
        "last_sent_at_wib": format_wib(row.last_sent_at) if row.last_sent_at else NOT_RECORDED,
        "last_status": row.last_status,
        "created_by": row.created_by,
        "updated_at_wib": format_wib(row.updated_at),
    }


def _serialize_delivery(row: NotificationDeliveryModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "channel_id": row.channel_id,
        "channel_name": row.channel_name,
        "event_type": row.event_type,
        "status": row.status,
        "detail": row.detail,
        "created_at_wib": format_wib(row.created_at),
    }


async def list_channels(session: AsyncSession, *, tenant_id: str) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(NotificationChannelModel)
            .where(NotificationChannelModel.tenant_id == tenant_id)
            .order_by(NotificationChannelModel.updated_at.desc())
        )
    ).scalars().all()
    return [_serialize_channel(r) for r in rows]


async def list_deliveries(session: AsyncSession, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    rows = (
        await session.execute(
            select(NotificationDeliveryModel)
            .where(NotificationDeliveryModel.tenant_id == tenant_id)
            .order_by(NotificationDeliveryModel.created_at.desc())
            .limit(max(1, min(200, limit)))
        )
    ).scalars().all()
    return [_serialize_delivery(r) for r in rows]


async def create_channel(
    session: AsyncSession,
    *,
    tenant_id: str,
    name: str,
    channel_type: str,
    target_url: str = "",
    secret: str = "",
    chat_id: str = "",
    events: list[str] | None = None,
    enabled: bool = True,
    actor: str,
) -> dict[str, Any]:
    ctype = channel_type.strip().lower()
    if ctype not in CHANNEL_TYPES:
        raise ValueError(f"Unsupported channel_type '{channel_type}'. Allowed: {sorted(CHANNEL_TYPES)}.")

    clean_url = target_url.strip()
    clean_secret = secret.strip()
    clean_chat_id = chat_id.strip()
    if ctype == "telegram":
        if not clean_secret or not clean_chat_id:
            raise ValueError("Telegram channels require bot token (secret) and chat_id.")
    else:
        if not clean_url:
            raise ValueError(f"Channel type '{ctype}' requires target_url.")
        clean_url = validate_ti_url(clean_url)

    selected_events = [e for e in (events or list(ALERT_EVENTS)) if e in ALERT_EVENTS]
    cid = f"chn-{uuid.uuid4().hex[:10]}"
    row = NotificationChannelModel(
        id=cid,
        tenant_id=tenant_id,
        name=name.strip(),
        channel_type=ctype,
        target_url_enc=(
            encrypt_secret(clean_url, tenant_id=tenant_id, record_id=f"alert:{cid}", field_name="target_url")
            if clean_url
            else ""
        ),
        secret_enc=(
            encrypt_secret(clean_secret, tenant_id=tenant_id, record_id=f"alert:{cid}", field_name="secret")
            if clean_secret
            else ""
        ),
        chat_id=clean_chat_id,
        events_json=selected_events,
        enabled=bool(enabled),
        last_status="never",
        created_by=actor,
        updated_at=utc_now(),
    )
    session.add(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="alerting.channel_created",
        actor=actor,
        payload={"channel_id": cid, "channel_type": ctype, "events": selected_events},
    )
    await session.commit()
    await set_tenant_rls(session, tenant_id)
    await session.refresh(row)
    return _serialize_channel(row)


async def delete_channel(session: AsyncSession, *, tenant_id: str, channel_id: str, actor: str) -> None:
    row = await session.get(NotificationChannelModel, channel_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Alert channel '{channel_id}' not found.")
    await session.delete(row)
    await append_ledger_entry(
        session,
        tenant_id=tenant_id,
        event_type="alerting.channel_deleted",
        actor=actor,
        payload={"channel_id": channel_id, "name": row.name},
    )
    await session.commit()


def _format_payload(
    channel_type: str,
    *,
    chat_id: str,
    event_type: str,
    title: str,
    body: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    text = f"[Agentic-Soc | {event_type}] {title}\n{body}".strip()
    if channel_type == "telegram":
        return {"chat_id": chat_id, "text": text[:3900], "disable_web_page_preview": True}
    if channel_type == "discord":
        return {"content": text[:1900]}
    if channel_type in {"slack", "teams"}:
        return {"text": text[:3500]}
    return {
        "source": "agentic-soc",
        "event_type": event_type,
        "title": title,
        "body": body,
        "metadata": metadata,
        "timestamp_wib": format_wib(utc_now()),
    }


async def send_channel_notification(
    session: AsyncSession,
    channel: NotificationChannelModel,
    *,
    event_type: str,
    title: str,
    body: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    secret = (
        decrypt_secret(
            channel.secret_enc,
            tenant_id=channel.tenant_id,
            record_id=f"alert:{channel.id}",
            field_name="secret",
        )
        if channel.secret_enc
        else ""
    )
    headers = {"Content-Type": "application/json"}
    if channel.channel_type == "telegram":
        url = f"https://api.telegram.org/bot{secret}/sendMessage"
    else:
        raw_url = decrypt_secret(
            channel.target_url_enc,
            tenant_id=channel.tenant_id,
            record_id=f"alert:{channel.id}",
            field_name="target_url",
        )
        url = validate_ti_url(raw_url)
        if channel.channel_type == "webhook" and secret:
            headers["Authorization"] = f"Bearer {secret}"

    payload = _format_payload(
        channel.channel_type,
        chat_id=channel.chat_id,
        event_type=event_type,
        title=title,
        body=body,
        metadata=metadata or {},
    )
    status_str = "sent"
    detail = ""
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            resp = await client.post(url, json=payload, headers=headers)
            detail = f"HTTP {resp.status_code}"
            if resp.status_code >= 400:
                status_str = "failed"
                detail = f"HTTP {resp.status_code}: {resp.text[:160]}"
    except Exception as exc:
        status_str = "failed"
        detail = str(exc)[:200]

    channel.last_sent_at = utc_now()
    channel.last_status = status_str
    delivery = NotificationDeliveryModel(
        id=f"deliv-{uuid.uuid4().hex[:12]}",
        tenant_id=channel.tenant_id,
        channel_id=channel.id,
        channel_name=channel.name,
        event_type=event_type,
        status=status_str,
        detail=detail,
        created_at=utc_now(),
    )
    session.add(delivery)
    await session.commit()
    await set_tenant_rls(session, channel.tenant_id)
    return _serialize_delivery(delivery)


async def dispatch_alert_event(
    session: AsyncSession,
    *,
    tenant_id: str,
    event_type: str,
    title: str,
    body: str,
    metadata: dict[str, Any] | None = None,
) -> int:
    rows = (
        await session.execute(
            select(NotificationChannelModel).where(
                NotificationChannelModel.tenant_id == tenant_id,
                NotificationChannelModel.enabled.is_(True),
            )
        )
    ).scalars().all()
    sent = 0
    for ch in rows:
        if event_type in (ch.events_json or []):
            res = await send_channel_notification(
                session, ch, event_type=event_type, title=title, body=body, metadata=metadata
            )
            if res["status"] == "sent":
                sent += 1
    return sent


async def test_channel(session: AsyncSession, *, tenant_id: str, channel_id: str, actor: str) -> dict[str, Any]:
    row = await session.get(NotificationChannelModel, channel_id)
    if row is None or row.tenant_id != tenant_id:
        raise LookupError(f"Alert channel '{channel_id}' not found.")
    return await send_channel_notification(
        session,
        row,
        event_type="test",
        title=f"Test alert from {actor}",
        body=json.dumps({"channel": row.name, "type": row.channel_type}),
        metadata={"actor": actor},
    )
