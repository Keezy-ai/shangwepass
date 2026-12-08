"""Starting and reconciling M-Pesa payments for orders."""
import logging
import time
import uuid
from datetime import datetime, timezone

from . import db, mpesa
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


async def reconcile(order_id: str) -> None:
    """If Safaricom's callback is late or lost, ask for the result directly. Safe to repeat."""
    if settings.mode == "mock":
        return
    o = await db.select_one("orders", {
        "id": f"eq.{order_id}", "select": "status,total_kes,mpesa_checkout_request_id,created_at",
    }, admin=True)
    if not o or o["status"] != "pending" or not o["mpesa_checkout_request_id"]:
        return
    if time.time() - parse_dt(o["created_at"]).timestamp() < 25:  # give the buyer time to type the PIN
        return
    try:
        state, reason = await mpesa.stk_query(o["mpesa_checkout_request_id"])
    except Exception as e:  # network trouble: try again on the next poll
        log.warning("STK query failed for %s: %s", order_id, e)
        return
    if state == "paid":
        await db.rpc("mark_order_paid", {"p_checkout_request_id": o["mpesa_checkout_request_id"],
                                         "p_receipt": None, "p_amount": o["total_kes"]}, admin=True)
    elif state == "failed":
        await db.rpc("mark_order_failed", {"p_checkout_request_id": o["mpesa_checkout_request_id"],
                                           "p_reason": reason or "Payment was not completed"}, admin=True)
