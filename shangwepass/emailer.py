"""Ticket and alert emails, sent through Gmail's SMTP server with an app password.

Like the SMS, sending never raises and has a time limit, so it can't break or stall payment
confirmation. The database (claim_order_email in supabase/protect.sql) makes sure each paid
order gets its ticket email at most once.
"""
import asyncio
import html
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from . import db
from .config import settings
from .fmt import event_date, place_of_event
from .sms import ticket_link

log = logging.getLogger("shangwepass.email")

SMTP_HOST, SMTP_PORT = "smtp.gmail.com", 465
TIMEOUT = 10  # seconds for the SMTP conversation
BUDGET = 14  # seconds for the whole send, database calls included
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class EmailError(Exception):
    pass


def _send_now(to: list[str], subject: str, text: str, body_html: str | None) -> None:
    msg = EmailMessage()
    msg["From"] = formataddr((settings.email_from_name, settings.gmail_user))
    msg["To"] = ", ".join(to)
    msg["Subject"] = " ".join(subject.split())  # a line break in an event title must not break the email
    msg["Message-ID"] = make_msgid(domain=settings.gmail_user.split("@")[-1])
    msg.set_content(text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")
    try:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=TIMEOUT, context=ssl.create_default_context()) as s:
            s.login(settings.gmail_user, settings.gmail_app_password)
            s.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise EmailError("Gmail refused the login: check GMAIL_USER and GMAIL_APP_PASSWORD") from None
    except (smtplib.SMTPException, OSError) as e:
        raise EmailError(f"Gmail unreachable or refused: {type(e).__name__}") from None


async def deliver(to: list[str], subject: str, text: str, body_html: str | None = None) -> None:
    """Sends one email. Raises EmailError on failure."""
    to = [a for a in to if a and EMAIL.match(a)]
    if not to:
        raise EmailError("No valid address")
    if settings.email_mode == "mock":
        log.info("Email (mock) to %d recipient(s): %s", len(to), subject)
        return
    if settings.email_mode != "live":
        raise EmailError("Email is off")
    await asyncio.to_thread(_send_now, to, subject, text, body_html)


# ---------- Tickets ----------

def ticket_email(order: dict) -> tuple[str, str, str]:
    """(subject, plain text, HTML) for an order row loaded by _load_order."""
    ev = order.get("event") or {}
    title = ev.get("title") or "your event"
    n = sum(i["quantity"] for i in order.get("order_items") or []) or 1
    tickets = f"{n} ticket{'s' if n != 1 else ''}"
    when = event_date(ev.get("starts_at"))
    where = place_of_event(ev)
    link = ticket_link(order["id"], order["access_token"], order.get("short_code"))
    first = ((order.get("buyer_name") or "").split() or [""])[0][:20]
    receipt = order.get("mpesa_receipt")
    subject = f"Your {tickets} for {title}"
    lines = [f"Hi {first}," if first else "Hi,", "",
             f"Here {'are' if n != 1 else 'is'} your {tickets} for {title}.",
             f"When: {when}" if when else "", f"Where: {where}" if where else "",
             f"M-Pesa receipt: {receipt}" if receipt else "", "",
             "Open your tickets here and show the moving QR code at the gate:", link, "",
             "Keep this link private: anyone with it can use your tickets.",
             "You can also find your tickets any time at " + settings.app_url + "/tickets", "", "ShangwePass"]
    text = "\n".join(line for i, line in enumerate(lines) if line or (i and lines[i - 1]))
    e = html.escape
    rows = "".join(f"<tr><td style='padding:2px 12px 2px 0;color:#6b6b6b'>{k}</td><td>{e(v)}</td></tr>"
                   for k, v in (("When", when), ("Where", where), ("M-Pesa receipt", receipt or "")) if v)
    body = f"""<!doctype html><html><body style="margin:0;background:#f6f3ee;font-family:Arial,Helvetica,sans-serif;color:#1d1d1d">
<div style="max-width:520px;margin:0 auto;padding:24px">
  <p style="font-size:20px;font-weight:bold;margin:0 0 16px"><span style="color:#f2542d">Shangwe</span>Pass</p>
  <div style="background:#fff;border-radius:12px;padding:24px">
    <p style="margin:0 0 8px">{e("Hi " + first + ",") if first else "Hi,"}</p>
    <p style="margin:0 0 16px">Here {'are' if n != 1 else 'is'} your <strong>{e(tickets)}</strong> for <strong>{e(title)}</strong>.</p>
    <table style="font-size:14px;margin:0 0 20px">{rows}</table>
    <p style="margin:0 0 20px"><a href="{e(link)}" style="display:inline-block;background:#f2542d;color:#fff;text-decoration:none;font-weight:bold;padding:12px 20px;border-radius:999px">Open my tickets</a></p>
    <p style="font-size:14px;margin:0 0 8px">Show the moving QR code on that page at the gate. Screenshots won't work.</p>
    <p style="font-size:13px;color:#6b6b6b;margin:0">Keep this email private: anyone with the link can use your tickets.
      Lost it? Find your tickets at <a href="{e(settings.app_url)}/tickets" style="color:#6b6b6b">{e(settings.app_url.split("://")[-1])}/tickets</a>.</p>
  </div>
</div></body></html>"""
    return subject, text, body


async def _load_order(order_id: str) -> dict | None:
    return await db.select_one("orders", {
        "id": f"eq.{order_id}",
        "select": "id,status,access_token,short_code,buyer_name,buyer_email,mpesa_receipt,"
                  "event:events(title,starts_at,venue,city),order_items(quantity)",
    }, admin=True)


async def _send_tickets(order_id: str) -> str:
    if not await db.rpc("claim_order_email", {"p_order_id": order_id}, admin=True):
        return "already_sent"
    try:
        order = await _load_order(order_id)
        if not order:
            raise EmailError("Order not found")
        await deliver([order.get("buyer_email") or ""], *ticket_email(order))
    except Exception as e:  # noqa: BLE001 - record any failure on the order, never raise
        error = str(e) if isinstance(e, (EmailError, db.DBError)) else type(e).__name__
        log.warning("Ticket email failed for %s: %s", order_id, error)
        await db.rpc("record_order_email_error", {"p_order_id": order_id, "p_error": error[:300]}, admin=True)
        return "failed"
    log.info("Ticket email sent for %s", order_id)
    return "sent"


async def send_ticket_email(order_id: str | None) -> str:
    """Emails the buyer their ticket link. Call only after the order is saved as paid.
    Returns "sent", "already_sent", "failed" or "off". Never raises."""
    if not order_id or settings.email_mode == "off":
        return "off"
    try:
        return await asyncio.wait_for(_send_tickets(str(order_id)), BUDGET)
    except Exception as e:  # noqa: BLE001 - email must never break payment confirmation
        log.warning("Ticket email for %s not sent: %s", order_id,
                    "timed out" if isinstance(e, asyncio.TimeoutError) else type(e).__name__)
        return "failed"


# ---------- Fraud alerts ----------

ALERT_TITLES = {
    "bulk_buyers": "Bulk buyer", "many_events": "Buying for many events", "failed_payments": "Many failed payments",
    "resold": "Ticket passed on many times", "typed_entries": "Many typed entries at the gate",
    "repeat_scans": "Used ticket tried again", "fake_tickets": "Fake tickets at the gate",
}


def _describe(category: str, item: dict) -> str:
    phone = item.get("phone")
    who = ("0" + phone[3:]) if isinstance(phone, str) and phone.startswith("254") else (phone or "")
    bits = {
        "bulk_buyers": f"{who} {item.get('name') or ''}: {item.get('tickets')} tickets for {item.get('event')}",
        "many_events": f"{who} {item.get('name') or ''}: paid for {item.get('events')} events in 30 days",
        "failed_payments": f"{who} {item.get('name') or ''}: {item.get('failed')} failed payments in 24 hours",
        "resold": f"Ticket {item.get('code')} for {item.get('event')}: sent on {item.get('times')} times",
        "typed_entries": f"{item.get('email')} at {item.get('event')}: {item.get('typed')} of {item.get('admitted')} entries typed",
        "repeat_scans": f"Ticket {item.get('code')} ({item.get('holder_name') or ''}) for {item.get('event')}: tried {item.get('tries')} times after use",
        "fake_tickets": f"{item.get('event')}: {item.get('attempts')} invalid, screenshot or sent-on tickets shown",
    }
    return re.sub(r"\s+", " ", bits.get(category, category)).strip()


async def _check_alerts() -> str:
    found = await db.rpc("claim_new_alerts", {}, admin=True)
    if not found:
        return "too_soon"
    alerts, admins = found.get("alerts") or [], found.get("admins") or []
    if not alerts:
        return "none"
    if not admins:
        log.warning("%d new fraud alert(s) but no platform admin email to send them to", len(alerts))
        return "no_admins"
    lines = [f"- {ALERT_TITLES.get(a['category'], a['category'])}: {_describe(a['category'], a['item'])}"
             for a in alerts[:40]]
    if len(alerts) > 40:
        lines.append(f"- …and {len(alerts) - 40} more")
    text = (f"ShangwePass found {len(alerts)} new possible fraud alert{'s' if len(alerts) != 1 else ''}:\n\n"
            + "\n".join(lines) + f"\n\nAn alert isn't proof. Look at the details before acting:\n"
            f"{settings.app_url}/admin?tab=alerts\n")
    await deliver(admins, f"ShangwePass: {len(alerts)} new fraud alert{'s' if len(alerts) != 1 else ''}", text)
    log.info("Emailed %d new fraud alert(s)", len(alerts))
    return "sent"


async def check_alerts() -> str:
    """Emails the platform admins about fraud alerts they haven't been told about yet.
    Cheap to call often: the database runs the checks at most once every 10 minutes. Never raises."""
    if settings.email_mode == "off":
        return "off"
    try:
        return await asyncio.wait_for(_check_alerts(), BUDGET)
    except Exception as e:  # noqa: BLE001
        log.warning("Alert email not sent: %s", "timed out" if isinstance(e, asyncio.TimeoutError) else e)
        return "failed"
