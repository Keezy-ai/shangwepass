"""Platform admin: every organizer, event and order across ShangwePass.

Access is checked in the database (public.platform_admins); the functions called
here refuse anyone who isn't listed there.
"""
import asyncio
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

import logging
import uuid

from .. import backups, db, fmt, mpesa, sms
from ..config import settings
from ..web import check_csrf, render, require_user
from .public import UUID

router = APIRouter()
log = logging.getLogger("shangwepass.admin")


async def require_admin(request: Request) -> tuple[dict, str]:
    user, token = require_user(request)
    if not await db.rpc("is_platform_admin", {}, token):
        raise HTTPException(403, "This account doesn't have admin access. Sign out, then sign in with the admin account.")
    return user, token


@router.get("/admin")
async def admin_home(request: Request, tab: str = "", q: str = "", msg: str = "", mcheck: str = ""):
    return await admin_page(request, tab, q, msg, mcheck)


async def admin_page(request: Request, tab: str = "", q: str = "", msg: str = "", mcheck: str = "",
                     status_code: int = 200, pay_error: str = "", pay_form: dict | None = None,
                     verify_error: str = "", verify_form: dict | None = None):
    _, token = await require_admin(request)
    async def fraud_flags():
        try:
            return await db.rpc("admin_fraud_flags", {}, token)
        except db.DBError:  # fraud.sql not applied yet
            return None

    async def backup_list():
        try:
            return await backups.list_files()
        except Exception as e:  # noqa: BLE001 - protect.sql not applied yet, or storage unreachable
            log.warning("Couldn't list backups: %s", e.message if isinstance(e, db.DBError) else type(e).__name__)
            return None

    # All at once: the page waits for the slowest call, not the sum of them.
    data, pay, ver, flags, backup_files = await asyncio.gather(
        db.rpc("admin_overview", {}, token), db.rpc("admin_payouts", {}, token),
        db.rpc("admin_verifications", {}, token), fraud_flags(), backup_list())
    alert_count = sum(len(v) for v in (flags or {}).values())
    q = q.strip().lower()
    if q:
        phone = fmt.normalize_phone(q)  # 0712… finds 254712… (how phones are stored)
        def hit(row: dict, *keys: str) -> bool:
            return any(q in str(row.get(k) or "").lower() or (phone and phone in str(row.get(k) or ""))
                       for k in keys)
        data["events"] = [e for e in data["events"] if hit(e, "title", "city", "organizer_email", "slug")]
        data["organizers"] = [o for o in data["organizers"] if hit(o, "email")]
        data["orders"] = [o for o in data["orders"] if hit(o, "buyer_name", "buyer_phone", "buyer_email",
                                                           "mpesa_receipt", "event_title", "id", "status")]
    till = settings.mpesa_transaction_type == "CustomerBuyGoodsOnline"
    setup = {
        "mode": settings.mode, "till": till,
        "checks": [
            ("Supabase secret key (SUPABASE_SECRET_KEY)", bool(settings.supabase_secret_key)),
            ("Daraja consumer key (MPESA_CONSUMER_KEY)", bool(settings.mpesa_consumer_key)),
            ("Daraja consumer secret (MPESA_CONSUMER_SECRET)", bool(settings.mpesa_consumer_secret)),
            ("Daraja passkey (MPESA_PASSKEY)", bool(settings.mpesa_passkey)),
            ("Payment result protection (MPESA_CALLBACK_SECRET)", bool(settings.mpesa_callback_secret)),
        ] + ([("Till number (MPESA_PARTY_B)", bool(settings.mpesa_party_b))] if till else []),
        "shortcode": settings.mpesa_shortcode, "party_b": settings.mpesa_party_b,
        "callback": f"{settings.app_url}/api/mpesa/callback",
        "sms": {"mode": settings.sms_mode, "api_key": bool(settings.at_api_key),
                "username": bool(settings.at_username)},
        "email": {"mode": settings.email_mode, "user": bool(settings.gmail_user),
                  "password": bool(settings.gmail_app_password)},
    }
    messages = {"hidden": "Event hidden from the public. If the organizer publishes it again, it comes back here for review.",
                "published": "Event is live again.",
                "approved": "Event approved: it's now on sale.", "rejected": "Event rejected. The organizer can see your note.",
                "paid": "Payout recorded. The organizer can see it on their Earnings page.",
                "unpaid": "Payout removed.",
                "email_confirmed": "Email confirmed. They can sign in now with the password they chose.", "sms_sent": "Ticket SMS sent to the buyer.",
                "verified": "Organizer verified. You can now record payouts to them.",
                "backup_done": "Backup saved. It's at the top of the Backups list.",
                "verification_rejected": "Verification rejected. The organizer can see your note and send new details."}
    errors = {"action_failed": "That didn't work: the event or payout may have changed. Reload and try again.",
              "sms_off": "SMS isn't set up: add AT_API_KEY and AT_USERNAME in Vercel (and SMS_MODE=live), then redeploy.",
              "sms_wait": "Not sent: this order got an SMS less than a minute ago, or isn't paid. Wait a minute and try again.",
              "sms_failed": "The SMS couldn't be sent. The reason is shown on the order.",
              "backup_wait": "A backup was taken less than a minute ago. Wait a minute and try again.",
              "backup_failed": "The backup couldn't be saved. Try again in a moment; if it keeps failing, check the Vercel logs."}
    data["review"] = [e for e in data["events"] if e["status"] == "published" and e["review_status"] == "pending"]
    if tab not in ("approvals", "events", "organizers", "orders", "payouts", "verify", "alerts"):
        tab = "approvals" if data["review"] else "events"
    checks = {
        "missing": ("bad", "The Daraja Consumer Key or Secret isn't saved in Vercel."),
        "sandbox": ("ok", "Your keys are SANDBOX (test) keys. Safaricom's test system accepts them."),
        "live": ("ok", "Your keys are LIVE keys. Safaricom's live system accepts them; the test system won't."),
        "both": ("ok", "Safaricom accepts your keys on both the test and live systems."),
        "none": ("bad", "Safaricom rejected your keys on both the test and live systems. "
                        "Re-copy the Consumer Key and Secret from the same app on Daraja."),
    }
    if q:
        pay["organizers"] = [o for o in pay["organizers"] if q in str(o.get("email") or "").lower()]
        pay["payouts"] = [p for p in pay["payouts"] if q in str(p.get("email") or "").lower()
                          or q in str(p.get("reference") or "").lower()]
        # ID numbers are deliberately not searchable, so they never need to go in a URL (and its logs).
        for key in ("pending", "reviewed"):
            ver[key] = [v for v in ver[key] if hit(v, "email", "legal_name", "org_name")]
    return render(request, "admin.html", status_code, d=data, tab=tab, q=q, message=messages.get(msg),
                  error=errors.get(msg), setup=setup, mcheck=checks.get(mcheck), pay=pay, pay_error=pay_error, pay_form=pay_form or {},
                  ver=ver, verify_error=verify_error, verify_form=verify_form or {}, flags=flags,
                  alert_count=alert_count, backup_files=backup_files)


@router.post("/admin/backups")
async def admin_backup_now(request: Request):
    await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    result = await backups.run(force=True)
    msg = {"done": "backup_done", "too_soon": "backup_wait"}.get(result, "backup_failed")
    return RedirectResponse(f"/admin?msg={msg}#backups", status_code=303)


@router.get("/admin/backups/{name}")
async def admin_backup_download(request: Request, name: str):
    await require_admin(request)
    data = await backups.download(name)
    if data is None:
        raise HTTPException(404)
    return Response(data, media_type="application/gzip", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "private, no-store"})


@router.post("/admin/payouts")
async def admin_record_payout(request: Request):
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    organizer = str(form.get("organizer_id", ""))
    method = form.get("method") if form.get("method") in ("mpesa", "bank", "other") else "mpesa"
    reference = str(form.get("reference", "")).strip()[:100]
    note = str(form.get("note", "")).strip()[:500]
    typed = {"organizer_id": organizer, "amount": str(form.get("amount", "")), "method": method,
             "reference": reference, "note": note}
    try:
        amount = int(str(form.get("amount", "")).replace(",", "").strip())
    except ValueError:
        amount = 0
    try:
        await db.rpc("admin_record_payout", {"p_organizer_id": organizer, "p_amount": amount, "p_method": method,
                                             "p_reference": reference, "p_note": note or None}, token)
    except db.DBError as e:
        error = fmt.friendly_error(e.message)
        if "payouts_reference_unique" in e.message or "duplicate key" in e.message:
            error = "A payout with this reference is already recorded. Check the Payouts list before recording it again."
        elif error.startswith("Something went wrong"):
            error = "Couldn't record that payout. Check the details and try again."
        return await admin_page(request, tab="payouts", status_code=400, pay_error=error, pay_form=typed)
    return RedirectResponse("/admin?tab=payouts&msg=paid", status_code=303)


@router.post("/admin/payouts/{payout_id}/delete")
async def admin_delete_payout(request: Request, payout_id: str):
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    try:
        if not UUID.match(payout_id):
            raise db.DBError("bad id")
        await db.rpc("admin_delete_payout", {"p_id": payout_id}, token)
    except db.DBError:
        return RedirectResponse("/admin?tab=payouts&msg=action_failed", status_code=303)
    return RedirectResponse("/admin?tab=payouts&msg=unpaid", status_code=303)


@router.post("/admin/mpesa/check")
async def admin_mpesa_check(request: Request):
    await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    result = await mpesa.which_environment()
    log.warning("Daraja key check: %s (site mode: %s)", result, settings.mode)
    return RedirectResponse(f"/admin?mcheck={result}", status_code=303)


@router.post("/admin/organizers/{user_id}/confirm")
async def admin_confirm_email(request: Request, user_id: str):
    """Confirm an organizer whose confirmation email never arrived or whose link didn't open."""
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    if UUID.match(user_id):
        await db.rpc("admin_confirm_email", {"p_user_id": user_id}, token)
    return RedirectResponse("/admin?tab=organizers&msg=email_confirmed", status_code=303)


@router.post("/admin/events/{event_id}/status")
async def admin_event_status(request: Request, event_id: str):
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    status = "published" if form.get("status") == "published" else "draft"
    try:
        if not UUID.match(event_id):
            raise db.DBError("bad id")
        await db.rpc("admin_set_event_status", {"p_event_id": event_id, "p_status": status}, token)
    except db.DBError:
        return RedirectResponse("/admin?tab=events&msg=action_failed", status_code=303)
    return RedirectResponse(f"/admin?tab=events&msg={'published' if status == 'published' else 'hidden'}",
                            status_code=303)


@router.post("/admin/events/{event_id}/review")
async def admin_review(request: Request, event_id: str):
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    decision = "approved" if form.get("decision") == "approved" else "rejected"
    try:
        if not UUID.match(event_id):
            raise db.DBError("bad id")
        await db.rpc("admin_review_event", {"p_event_id": event_id, "p_decision": decision,
                                            "p_note": str(form.get("note", ""))[:500]}, token)
    except db.DBError:
        return RedirectResponse("/admin?tab=approvals&msg=action_failed", status_code=303)
    return RedirectResponse(f"/admin?tab=approvals&msg={decision}", status_code=303)


@router.post("/admin/orders/{order_id}/sms")
async def admin_resend_sms(request: Request, order_id: str):
    """Texts the buyer their ticket link again (paid orders, at most once a minute per order)."""
    await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    if not UUID.match(order_id):
        raise HTTPException(404)
    if settings.sms_mode == "off":
        return RedirectResponse("/admin?tab=orders&msg=sms_off", status_code=303)
    result = await sms.send_ticket_sms(order_id, resend=True)
    msg = {"sent": "sms_sent", "rate_limited": "sms_wait"}.get(result, "sms_failed")
    return RedirectResponse(f"/admin?tab=orders&msg={msg}", status_code=303)


@router.post("/admin/verifications/{user_id}")
async def admin_review_verification(request: Request, user_id: str):
    """Approve or reject an organizer's identity details. Never log the ID number."""
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    try:
        user_id = str(uuid.UUID(user_id))
    except ValueError:
        raise HTTPException(404)
    decision = "verified" if form.get("decision") == "verified" else "rejected"
    note = str(form.get("note", "")).strip()[:500]
    submitted_at = str(form.get("submitted_at", "")).strip() or None
    if decision == "rejected" and not note:
        return await admin_page(request, tab="verify", status_code=400,
                                verify_error=fmt.friendly_error("VERIFICATION_NOTE_REQUIRED"),
                                verify_form={"user_id": user_id, "note": note})
    try:
        await db.rpc("admin_review_verification", {"p_user_id": user_id, "p_decision": decision,
                                                   "p_note": note or None, "p_submitted_at": submitted_at}, token)
    except db.DBError as e:
        error = fmt.friendly_error(e.message)
        if error.startswith("Something went wrong"):
            error = "Couldn't save that review. Refresh the page and try again."
        return await admin_page(request, tab="verify", status_code=400, verify_error=error,
                                verify_form={"user_id": user_id, "note": note})
    return RedirectResponse(f"/admin?tab=verify&msg={'verified' if decision == 'verified' else 'verification_rejected'}",
                            status_code=303)
