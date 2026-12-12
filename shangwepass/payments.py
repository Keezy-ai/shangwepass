"""Starting and reconciling M-Pesa payments for orders."""
import logging
import time
import uuid
from datetime import datetime, timezone

import asyncio

from . import db, emailer, mpesa, sms
from .config import settings
from .fmt import parse_dt

log = logging.getLogger("shangwepass.payments")


async def request_payment(order_id: str) -> str:
    """Sends the M-Pesa prompt for a pending order and records the request on it."""
    order = await db.select_one("orders", {
        "id": f"eq.{order_id}", "select": "id,status,total_kes,buyer_phone,expires_at",
    }, admin=True)
    if not order or order["status"] != "pending":
        raise mpesa.MpesaError("This order can no longer be paid.")
    if parse_dt(order["expires_at"]) < datetime.now(timezone.utc):
        raise mpesa.MpesaError("This order has expired. Please start again.")

    # At most 4 prompts per order, a minute apart: stops anyone spamming a phone with prompts.
    try:
        await db.rpc("claim_payment_prompt", {"p_order_id": order_id}, admin=True)
    except db.DBError as e:
        if "RESEND_TOO_SOON" in e.message:
            raise mpesa.MpesaError("RESEND_TOO_SOON") from None
        if "RESEND_LIMIT" in e.message:
            raise mpesa.MpesaError("RESEND_LIMIT") from None
        if "ORDER_NOT_PENDING" in e.message:
            raise mpesa.MpesaError("This order can no longer be paid.") from None
        raise
    if settings.mode == "mock":
        checkout_id = f"mock_{uuid.uuid4()}"
    else:
        checkout_id = await mpesa.stk_push(
            phone=order["buyer_phone"],
            amount=order["total_kes"],
            reference="SP" + order["id"].replace("-", "")[:10].upper(),
            description="Tickets",
        )
    await db.rpc("attach_checkout_request",
                 {"p_order_id": order_id, "p_checkout_request_id": checkout_id}, admin=True)
    return checkout_id


async def mark_paid(checkout_request_id: str, receipt: str | None, amount: int) -> dict:
    """Records a confirmed M-Pesa payment, then texts the buyer their tickets.
    The SMS is sent only after the paid state is saved, at most once per order (the database
    claims it), and a failed or slow SMS never makes this fail."""
    result = await db.rpc("mark_order_paid", {"p_checkout_request_id": checkout_request_id,
                                               "p_receipt": receipt, "p_amount": amount}, admin=True)
    # already_paid too: if an earlier confirmation stopped before texting, this one finishes the job
    if result and result.get("result") in ("paid", "already_paid"):
        await deliver_tickets(result.get("order_id"))
    return result


async def deliver_tickets(order_id: str | None) -> None:
    """Texts and emails the buyer their tickets (each at most once per order), then checks for
    new fraud alerts. None of these ever raise."""
    await asyncio.gather(sms.send_ticket_sms(order_id), emailer.send_ticket_email(order_id))
    await emailer.check_alerts()


async def reconcile(order_id: str) -> None:
    """If Safaricom's callback is late or lost, ask for the result directly. Safe to repeat."""
    if settings.mode == "mock":
        return
    o = await db.select_one("orders", {
        "id": f"eq.{order_id}", "select": "status,total_kes,mpesa_checkout_request_id,created_at",
    }, admin=True)
    if not o or not o["mpesa_checkout_request_id"]:
        return
    age = time.time() - parse_dt(o["created_at"]).timestamp()
    # Pending orders, and orders that expired while the payment was on its way (callback lost).
    if not (o["status"] == "pending" or (o["status"] == "expired" and age < 2 * 3600)):
        return
    if age < 25:  # give the buyer time to type the PIN
        return
    if not await db.rpc("claim_stk_query", {"p_order_id": order_id}, admin=True):
        return  # asked Safaricom less than 10 seconds ago
    try:
        state, reason = await mpesa.stk_query(o["mpesa_checkout_request_id"])
    except Exception as e:  # network trouble: try again on the next poll
        log.warning("STK query failed for %s: %s", order_id, e)
        return
    if state == "paid":
        await mark_paid(o["mpesa_checkout_request_id"], None, o["total_kes"])
    elif state == "failed" and o["status"] == "pending":
        await db.rpc("mark_order_failed", {"p_checkout_request_id": o["mpesa_checkout_request_id"],
                                           "p_reason": reason or "Payment was not completed"}, admin=True)
