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


# GSM-7: these ASCII characters fit in one 160-character SMS. Anything else (backtick, and the
# 2-septet extension characters {}[]~^|\) is replaced so counting characters counts septets.
_GSM_SAFE = re.compile(r"[^A-Za-z0-9 !\"#$%&'()*+,\-./:;<=>?@_]")
SMS_LIMIT = 160
SHORT_CODE = re.compile(r"[a-hjkmnp-z2-9]{10}")


def _gsm(text: str) -> str:
    text = _ascii(text).translate(str.maketrans("[]{}", "()()"))
    return re.sub(r"\s+", " ", _GSM_SAFE.sub(" ", text)).strip()


def ticket_link(order_id: str, access_token: str, short_code: str | None = None) -> str:
    """The short /t/<code> link when the order has a code (supabase/shortlinks.sql), else the long one."""
    if short_code and SHORT_CODE.fullmatch(short_code):
        return f"{settings.app_url}/t/{short_code}"
    return f"{settings.app_url}/orders/{order_id}?t={access_token}"


def _trim(title: str, size: int) -> str:
    """Shortens the title to at most size characters, at a word break when one is close."""
    if len(title) <= size:
        return title
    cut = title[:size]
    if title[size] != " " and " " in cut[-12:]:
        cut = cut[:cut.rindex(" ")]
    return cut.rstrip(" ,.-:;&")


def ticket_message(order: dict) -> str:
    """The SMS text for an order row loaded by _load_order. Always at most 160 GSM-7 characters
    (one SMS) when the order has a short code: drops the M-Pesa code first, then shortens the title.
    For example "ShangwePass: 2 tickets, Kitale Vibe, Sat 20 Dec 8PM. Tickets: https://.../t/abcd2345ef"."""
    n = sum(i["quantity"] for i in order.get("order_items") or []) or 1
    ev = order.get("event") or {}
    title = _gsm(ev.get("title") or "") or "your event"
    when = _when(ev.get("starts_at"))
    link = ticket_link(order["id"], order["access_token"], order.get("short_code"))
    receipt = re.sub(r"[^A-Za-z0-9]", "", order.get("mpesa_receipt") or "")[:20]
    # Without a short code (shortlinks.sql not run yet) the long link can't fit one SMS: allow two.
    limit = SMS_LIMIT if link.endswith("/t/" + str(order.get("short_code"))) else 2 * 153

    def build(title: str, when: str, receipt: str) -> str:
        what = ", ".join(x for x in (title, when) if x)
        return (f"ShangwePass: {n} ticket{'s' if n != 1 else ''}{', ' + what if what else ''}. "
                f"Tickets: {link}" + (f" M-Pesa {receipt}" if receipt else ""))

    for r in ([receipt, ""] if receipt else [""]):
        text = build(title, when, r)
        if len(text) <= limit:
            return text
    # Still too long without the receipt: shorten the title (keep at least a few letters of it).
    room = limit - len(build("", when, "")) - 2  # - 2: the ", " before the title
    if room >= 8:
        return build(_trim(title, room), when, "")
    # Very long APP_URL: drop the date, then the title. The link always stays whole.
    room = limit - len(build("", "", "")) - 2
    text = build(_trim(title, room), "", "") if room >= 4 else build("", "", "")
    if len(text) > limit:
        log.warning("Ticket SMS is %d characters: APP_URL is too long", len(text))
    return text


def _masked(phone: str) -> str:
    return phone[:6] + "***" + phone[-3:]


async def _load_order(order_id: str) -> dict | None:
    return await db.select_one("orders", {
        "id": f"eq.{order_id}",
        "select": "id,status,access_token,short_code,buyer_phone,mpesa_receipt,event:events(title,starts_at),order_items(quantity)",
    }, admin=True)


async def deliver(phone: str, message: str) -> str:
    """Sends one SMS. Returns the Africa's Talking message id; raises SmsError on failure."""
    mode = settings.sms_mode
    if not re.fullmatch(r"254[17]\d{8}", phone or ""):
        raise SmsError("Bad phone number")
    if mode == "mock":
        log.info("SMS (mock) to %s: %s", _masked(phone), re.sub(r"(\?t=|/t/)[\w-]+", r"\1…", message))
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


async def send_transfer_sms(phone: str, from_name: str, title: str, starts_at: str | None, link: str) -> str:
    """Texts someone the link to a ticket that was just sent to them. Returns "sent", "failed" or "off".
    Never raises. Each ticket can be sent on at most 5 times (supabase/transfer.sql), which caps
    how many texts one ticket can trigger."""
    if settings.sms_mode not in ("mock", "sandbox", "live"):
        return "off"
    who = _trim(_gsm(from_name.split(" ")[0]) if from_name else "", 20) or "Someone"
    what = ", ".join(x for x in (_trim(_gsm(title), 40), _when(starts_at)) if x)
    message = f"ShangwePass: {who} sent you a ticket for {what}. Open at the gate: {link}"
    try:
        await asyncio.wait_for(deliver(phone, message), BUDGET)
        return "sent"
    except Exception as e:  # noqa: BLE001 - the transfer already happened; the sender also gets a WhatsApp button
        log.warning("Transfer SMS not sent: %s", "timed out" if isinstance(e, asyncio.TimeoutError) else type(e).__name__)
        return "failed"
