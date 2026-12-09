"""Ticket SMS through Africa's Talking: one message with the ticket link once an order is paid.

Sending never raises and is capped at a few seconds, so it can't break or stall payment
confirmation. The database (claim_order_sms in supabase/sms.sql) makes sure each order gets
the automatic SMS at most once, however many times or places the payment is confirmed.
"""
import asyncio
import logging
import re
import unicodedata

import httpx

from . import db
from .config import settings
from .fmt import NAIROBI, parse_dt

log = logging.getLogger("shangwepass.sms")

ENDPOINTS = {
    "sandbox": "https://api.sandbox.africastalking.com/version1/messaging",
    "live": "https://api.africastalking.com/version1/messaging",
}
TIMEOUT = 8  # seconds for the Africa's Talking request
BUDGET = 12  # seconds for the whole send, database calls included


class SmsError(Exception):
    pass


def _ascii(text: str) -> str:
    """Plain GSM-friendly text: accents and emoji would make the SMS cost double."""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()).strip()


def _when(value: str | None) -> str:
    """ISO timestamp -> "Sat 20 Dec 8PM" / "Sat 20 Dec 7:30PM" in Nairobi time."""
    d = parse_dt(value)
    if not d:
        return ""
    d = d.astimezone(NAIROBI)
    clock = f"{d.hour % 12 or 12}" + (f":{d:%M}" if d.minute else "") + ("PM" if d.hour >= 12 else "AM")
    return f"{d:%a} {d.day} {d:%b} {clock}"


def ticket_link(order_id: str, access_token: str) -> str:
    return f"{settings.app_url}/orders/{order_id}?t={access_token}"


def ticket_message(order: dict) -> str:
    """The SMS text for an order row loaded by _load_order."""
    n = sum(i["quantity"] for i in order.get("order_items") or []) or 1
    ev = order.get("event") or {}
    title = _ascii(ev.get("title") or "your event")
    if len(title) > 40:
        title = title[:39].rstrip() + "."
    when = _when(ev.get("starts_at"))
    text = (f"ShangwePass: {n} ticket{'s' if n != 1 else ''} for {title}{', ' + when if when else ''}. "
            f"Show QR at gate: {ticket_link(order['id'], order['access_token'])}")
    if order.get("mpesa_receipt"):
        text += f" M-Pesa {order['mpesa_receipt']}"
    return text


def _masked(phone: str) -> str:
    return phone[:6] + "***" + phone[-3:]


async def _load_order(order_id: str) -> dict | None:
    return await db.select_one("orders", {
        "id": f"eq.{order_id}",
        "select": "id,status,access_token,buyer_phone,mpesa_receipt,event:events(title,starts_at),order_items(quantity)",
    }, admin=True)


async def deliver(phone: str, message: str) -> str:
    """Sends one SMS. Returns the Africa's Talking message id; raises SmsError on failure."""
    mode = settings.sms_mode
    if not re.fullmatch(r"254[17]\d{8}", phone or ""):
        raise SmsError("Bad phone number")
    if mode == "mock":
        log.info("SMS (mock) to %s: %s", _masked(phone), re.sub(r"\?t=[\w-]+", "?t=…", message))
        return "mock"
    if mode not in ENDPOINTS:
        raise SmsError("SMS is off")
    username = "sandbox" if mode == "sandbox" else settings.at_username
    if not username:
        raise SmsError("AT_USERNAME is not set")
    data = {"username": username, "to": "+" + phone, "message": message}
    if settings.at_sender_id:
        data["from"] = settings.at_sender_id
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            res = await client.post(ENDPOINTS[mode], data=data,
                                    headers={"apiKey": settings.at_api_key, "Accept": "application/json"})
    except httpx.HTTPError as e:
        raise SmsError(f"Africa's Talking unreachable: {type(e).__name__}") from None
    try:
        body = res.json()
    except ValueError:
        body = None
    result = body.get("SMSMessageData") if isinstance(body, dict) else None
    result = result if isinstance(result, dict) else {}
    recipients = result.get("Recipients") or []
    first = recipients[0] if isinstance(recipients, list) and recipients and isinstance(recipients[0], dict) else {}
    # 100 Processed, 101 Sent, 102 Queued: anything else means the message didn't go out.
    if res.is_success and first.get("statusCode") in (100, 101, 102):
        return str(first.get("messageId") or "")
    detail = first.get("status") or result.get("Message") or res.text[:150] or "no details"
    raise SmsError(f"Africa's Talking {res.status_code}: {detail}")


async def _send(order_id: str, resend: bool) -> str:
    claim = "claim_order_sms_resend" if resend else "claim_order_sms"
    if not await db.rpc(claim, {"p_order_id": order_id}, admin=True):
        return "rate_limited" if resend else "already_sent"
    try:
        order = await _load_order(order_id)
        if not order:
            raise SmsError("Order not found")
        await deliver(order["buyer_phone"], ticket_message(order))
    except Exception as e:  # noqa: BLE001 - record any failure on the order, never raise
        error = str(e) if isinstance(e, (SmsError, db.DBError)) else type(e).__name__
        log.warning("Ticket SMS failed for %s: %s", order_id, error)
        await db.rpc("record_order_sms_error", {"p_order_id": order_id, "p_error": error[:300]}, admin=True)
        return "failed"
    log.info("Ticket SMS sent for %s", order_id)
    return "sent"


async def send_ticket_sms(order_id: str | None, resend: bool = False) -> str:
    """Texts the buyer their ticket link. Call only after the order is saved as paid.
    Returns "sent", "already_sent", "rate_limited", "failed" or "off". Never raises."""
    if not order_id or settings.sms_mode == "off":
        return "off"
    try:
        return await asyncio.wait_for(_send(str(order_id), resend), BUDGET)
    except Exception as e:  # noqa: BLE001 - SMS must never break payment confirmation
        log.warning("Ticket SMS for %s not sent: %s", order_id,
                    "timed out" if isinstance(e, asyncio.TimeoutError) else type(e).__name__)
        return "failed"
