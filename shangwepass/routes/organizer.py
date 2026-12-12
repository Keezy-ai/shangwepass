"""Organizer pages: sign-in, dashboard, event and ticket management, check-in, exports."""
import asyncio
from datetime import datetime, timezone
import csv
import io
import random
import re
import logging
import string
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from .. import covers, db, emailer, fmt, otp, poster
from ..config import settings
from ..web import check_csrf, clear_session, render, require_user, set_session
from .public import client_ip

router = APIRouter()
log = logging.getLogger("shangwepass")


EMAIL_OK = re.compile(r"^[a-z0-9._%+'-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$")


def safe_next(value: str | None) -> str:
    ok = (value and value.startswith("/") and not value.startswith(("//", "/\\"))
          and "\\" not in value and not any(ord(c) < 32 for c in value))
    return value if ok else "/dashboard"


# ---------------- Sign in / sign up ----------------

@router.get("/login")
async def login_page(request: Request, next: str = "/dashboard", mode: str = "in"):
    if request.state.user:
        return RedirectResponse(safe_next(next), status_code=303)
    return render(request, "login.html", next=safe_next(next), mode="up" if mode == "up" else "in")


@router.post("/login")
async def login(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    nxt = safe_next(form.get("next"))
    mode = form.get("mode", "in")
    email = str(form.get("email", "")).strip()
    password = str(form.get("password", ""))

    if otp.enabled():
        return await login_with_code(request, nxt, mode, email, password)

    if mode == "up":
        if len(password) < 8:
            return render(request, "login.html", 400, next=nxt, mode="up", email=email,
                          error="Use at least 8 characters for your password.")
        try:
            result = await db.sign_up(email, password, f"{settings.app_url}/auth/callback")
        except db.DBError as e:
            return render(request, "login.html", 400, next=nxt, mode="up", email=email, error=e.message)
        if result.get("access_token"):  # email confirmation switched off in Supabase
            res = RedirectResponse(nxt, status_code=303)
            set_session(res, result)
            return res
        # For an email that already has an account Supabase answers "ok" but sends nothing; the only
        # sign is a user with no identities. Say so instead of promising an email that never comes.
        user = result.get("user") if isinstance(result.get("user"), dict) else result
        if user.get("identities") == []:
            return render(request, "login.html", 400, next=nxt, mode="in", email=email,
                          error="There's already an account with this email. Sign in below, or tap "
                                "“Forgot password?” to set a new password.")
        return render(request, "login.html", next=nxt, mode="in", email=email, unconfirmed=True,
                      message="Account created. We've emailed you a confirmation link from noreply@mail.app.supabase.io: check Spam and "
                              "Promotions too. Tap the link once and you'll be signed in.")

    try:
        session = await db.sign_in(email, password)
    except db.DBError as e:
        if "confirm" in e.message.lower():
            return render(request, "login.html", 400, next=nxt, mode="in", email=email, unconfirmed=True,
                          error="Your email isn't confirmed yet. Find the email from noreply@mail.app.supabase.io "
                                "(check Spam and Promotions) and tap the link once, or use Resend below.")
        return render(request, "login.html", 400, next=nxt, mode="in", email=email,
                      error="Wrong email or password. Forgot it? Tap “Forgot password?” below the password box.")
    res = RedirectResponse(nxt, status_code=303)
    set_session(res, session)
    return res


# ---------------- Email codes (supabase/otp.sql, shangwepass/otp.py) ----------------

TOO_MANY = "Too many wrong tries. Wait 15 minutes, then try again."
TOO_MANY_EMAILS = "Too many requests from this connection. Wait 15 minutes, then try again."
CODE_SENT_FAIL = "We couldn't send your code just now. Try again in a minute, or contact us."
CODE_LIMIT = "We've sent you 5 codes in the last hour. Use the newest one, or wait an hour."


def code_page(request: Request, pending: dict, status_code: int = 200, **ctx):
    return render(request, "login_code.html", status_code, email=pending["e"], purpose=pending["p"], **ctx)


async def start_code(request: Request, user_id: str, email: str, purpose: str, nxt: str, mode: str):
    """Emails a code and shows the box to type it in."""
    sent = await otp.send_code(user_id, email, purpose)
    if sent != "sent":
        return render(request, "login.html", 400 if sent == "failed" else 429, next=nxt, mode=mode, email=email,
                      error=CODE_LIMIT if sent == "limit" else CODE_SENT_FAIL)
    pending = {"u": user_id, "e": email, "p": purpose, "n": nxt}
    res = code_page(request, pending)
    otp.set_pending(res, user_id, email, purpose, nxt)
    return res


async def login_with_code(request: Request, nxt: str, mode: str, email: str, password: str):
    ip = client_ip(request)
    email = email.lower()
    if not EMAIL_OK.match(email) or len(email) > 200:
        return render(request, "login.html", 400, next=nxt, mode=mode, email=email, error="Enter a valid email address.")
    if await otp.blocked("password", ip, email):
        return render(request, "login.html", 429, next=nxt, mode=mode, email=email, error=TOO_MANY)

    if mode == "up":
        if len(password) < 8:
            return render(request, "login.html", 400, next=nxt, mode="up", email=email,
                          error="Use at least 8 characters for your password.")
        # Every sign-up sends an email: limit how many one connection can start.
        if await otp.blocked("signup", ip, email):
            return render(request, "login.html", 429, next=nxt, mode="up", email=email, error=TOO_MANY_EMAILS)
        await otp.failed("signup", ip, email)
        try:
            user = await db.admin_create_user(email, password)
        except db.DBError as e:
            if e.status == 422 or "already" in e.message.lower() or e.code == "email_exists":
                return render(request, "login.html", 400, next=nxt, mode="in", email=email,
                              error="There's already an account with this email. Sign in below, or tap "
                                    "“Forgot password?” to set a new password.")
            return render(request, "login.html", 400, next=nxt, mode="up", email=email, error=e.message)
        return await start_code(request, user["id"], email, "signup", nxt, "up")

    try:
        session = await db.sign_in(email, password)
    except db.DBError as e:
        if "confirm" in e.message.lower():  # never confirmed: a code confirms the account
            account = await db.rpc("find_account", {"p_email": email}, admin=True)
            if account and not account.get("confirmed"):
                return await start_code(request, account["id"], email, "signup", nxt, "in")
        await otp.failed("password", ip, email)
        return render(request, "login.html", 400, next=nxt, mode="in", email=email,
                      error="Wrong email or password. Forgot it? Tap “Forgot password?” below the password box.")
    # The password was right. This session isn't used: the real one is made after the code.
    await db.sign_out(session["access_token"])
    return await start_code(request, session["user"]["id"], email, "signin", nxt, "in")


@router.get("/login/code")
async def login_code_page(request: Request):
    pending = otp.get_pending(request)
    if not pending:
        return RedirectResponse("/login", status_code=303)
    return code_page(request, pending)


@router.post("/login/code")
async def login_code(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    pending = otp.get_pending(request)
    if not pending:
        return render(request, "login.html", 400, next="/dashboard", mode="in",
                      error="That code screen expired. Sign in again to get a new code.")
    ip, email = client_ip(request), pending["e"]
    if await otp.blocked("code", ip, email):
        return code_page(request, pending, 429, error=TOO_MANY)
    result = await otp.check_code(pending["u"], pending["p"], str(form.get("code", ""))[:20])
    if result != "ok":
        if result == "wrong":
            await otp.failed("code", ip, email)
        error = {"wrong": "That code isn't right. Check the newest email from ShangwePass and try again.",
                 "expired": "That code has expired or was already used. Tap “Send a new code”.",
                 "too_many": "Too many wrong tries for that code. Tap “Send a new code”.",
                 "locked": "Too many wrong codes today. For your safety, codes for this account are paused for 24 hours. "
                           "Contact us if you need help sooner."}.get(result, CODE_SENT_FAIL)
        return code_page(request, pending, 400, error=error)
    try:
        session = await otp.finish(pending["u"], email)
    except db.DBError as e:
        log.error("Code sign-in failed after a right code: %s", e.message)
        return code_page(request, pending, 500, error="Your code was right but we couldn't sign you in. Sign in again.")
    res = RedirectResponse(safe_next(pending.get("n")), status_code=303)
    set_session(res, session)
    otp.clear_pending(res)
    return res


@router.post("/login/code/resend")
async def login_code_resend(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    pending = otp.get_pending(request)
    if not pending:
        return RedirectResponse("/login", status_code=303)
    sent = await otp.send_code(pending["u"], pending["e"], pending["p"])
    if sent == "sent":
        return code_page(request, pending, message="We've sent a new code. Only the newest code works.")
    return code_page(request, pending, 429 if sent == "limit" else 500,
                     error=CODE_LIMIT if sent == "limit" else CODE_SENT_FAIL)


@router.post("/auth/resend")
async def resend_confirmation(request: Request):
    """Send the signup confirmation email again."""
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    email = str(form.get("email", "")).strip()[:200]
    ip = client_ip(request)
    if await otp.blocked("reset", ip, email):
        return render(request, "login.html", 429, mode="in", next="/dashboard", email=email, unconfirmed=True,
                      error=TOO_MANY_EMAILS)
    await otp.failed("reset", ip, email)
    try:
        if "@" in email:
            await db.resend_confirmation(email, f"{settings.app_url}/auth/callback")
        message = ("If that account is waiting for confirmation, we've sent a new email. It can take a few minutes: "
                   "check Spam and Promotions. Still nothing after 10 minutes? Contact us and we'll confirm you.")
        return render(request, "login.html", mode="in", next="/dashboard", email=email, unconfirmed=True, message=message)
    except db.DBError as e:
        error = ("Too many emails sent. Wait an hour and try again, or contact us and we'll confirm you."
                 if e.status == 429 or "rate" in e.message.lower() else
                 "We couldn't send the email. Contact us and we'll confirm you.")
        return render(request, "login.html", 400, mode="in", next="/dashboard", email=email, unconfirmed=True, error=error)


@router.post("/logout")
async def logout(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    if request.state.token:
        await db.sign_out(request.state.token)
    request.state.signed_out = True
    res = RedirectResponse("/", status_code=303)
    clear_session(res)
    # Saved copies of signed-in pages (e.g. the offline scanner) go too. Not "storage": a gate
    # phone may still hold scans waiting to upload; the page script removes the ticket list itself.
    res.headers["Clear-Site-Data"] = '"cache"'
    return res


@router.get("/auth/callback")
async def auth_callback(request: Request):
    """Email confirmation links land here with the session in the URL fragment."""
    return render(request, "auth_callback.html")


@router.post("/auth/session")
async def auth_session(request: Request):
    check_csrf(request, request.headers.get("x-csrf-token"))
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"ok": False}, status_code=400)
    access, refresh = body.get("access_token"), body.get("refresh_token")
    if not isinstance(access, str) or not isinstance(refresh, str):
        return JSONResponse({"ok": False}, status_code=400)
    user = await db.get_user(access) if access and refresh else None
    if not user:
        return JSONResponse({"ok": False}, status_code=400)
    if otp.enabled():  # an emailed link proves the email, like a code does
        if not otp.from_email_link(access):  # a password-only session must go through the code
            return JSONResponse({"ok": False}, status_code=400)
        await otp.mark_verified(access, user["id"])
    res = JSONResponse({"ok": True})
    try:
        expires_in = max(60, min(int(body.get("expires_in") or 3600), 3600))
    except (TypeError, ValueError):
        expires_in = 3600
    set_session(res, {"access_token": access, "refresh_token": refresh, "expires_in": expires_in})
    return res


# ---------------- Forgotten password ----------------

@router.get("/forgot")
async def forgot_page(request: Request):
    return render(request, "forgot.html")


@router.post("/forgot")
async def forgot(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    email = str(form.get("email", "")).strip()[:200]
    if "@" not in email:
        return render(request, "forgot.html", 400, email=email, error="Enter the email you signed up with.")
    ip = client_ip(request)
    if await otp.blocked("reset", ip, email):
        return render(request, "forgot.html", 429, email=email, error=TOO_MANY_EMAILS)
    await otp.failed("reset", ip, email)
    try:
        await db.send_password_reset(email, f"{settings.app_url}/auth/callback")
    except db.DBError as e:
        if "rate" in e.message.lower() or e.status == 429:
            return render(request, "forgot.html", 429, email=email,
                          error="A reset email was sent recently. Wait a minute, then try again.")
        # Don't reveal whether an account exists.
    return render(request, "forgot.html", sent=True, email=email)


@router.get("/dashboard/password")
async def new_password_page(request: Request):
    require_user(request)
    return render(request, "new_password.html")


@router.post("/dashboard/password")
async def new_password(request: Request):
    _, token = require_user(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    pw, pw2 = str(form.get("password", "")), str(form.get("password2", ""))
    if len(pw) < 8:
        return render(request, "new_password.html", 400, error="Use at least 8 characters.")
    if pw != pw2:
        return render(request, "new_password.html", 400, error="The two passwords don't match.")
    try:
        await db.set_password(token, pw)
    except db.DBError as e:
        msg = e.message.lower()
        error = ("That password is too weak or has appeared in a data leak. Choose a different one."
                 if "weak" in msg or "pwned" in msg or "leak" in msg
                 else "Use a password different from your old one." if "different" in msg
                 else "Couldn't change the password. Try again.")
        return render(request, "new_password.html", 400, error=error)
    return RedirectResponse("/dashboard?pw=changed", status_code=303)


# ---------------- Dashboard ----------------

@router.get("/dashboard")
async def dashboard(request: Request):
    user, token = require_user(request)
    (events, _), sales, is_admin, staff_events, verification = await asyncio.gather(
        db.select("events", {
            "select": "id,slug,title,starts_at,status,review_status,ticket_types(quantity)",
            "organizer_id": f"eq.{user['id']}", "order": "starts_at.desc",
        }, token),
        db.rpc("organizer_sales", {}, token), db.rpc("is_platform_admin", {}, token),
        db.rpc("my_staff_events", {}, token), db.rpc("my_verification", {}, token))
    for e in events:
        e["capacity"] = sum(t["quantity"] for t in e["ticket_types"])
        s = sales["events"].get(e["id"], {})
        e["sold"], e["revenue"], e["orders"] = s.get("tickets", 0), s.get("revenue", 0), s.get("orders", 0)
        e["link"], e["link_live"] = event_link(e), link_live(e)
    verification = verification if events else None
    return render(request, "dashboard/index.html", events=events, totals=sales["totals"], is_admin=is_admin,
                  staff_events=staff_events, verification=verification)


def event_fields(form) -> tuple[dict | None, str | None]:
    title = str(form.get("title", "")).strip()
    starts = fmt.from_local_input(form.get("starts_at"))
    ends = fmt.from_local_input(form.get("ends_at"))
    cover = str(form.get("cover_url", "")).strip()
    category = str(form.get("category", "")).strip()
    if len(title) < 2:
        return None, "Give the event a title."
    if not starts:
        return None, "Choose when the event starts."
    if ends and ends < starts:
        return None, "The end time must be after the start."
    if category not in fmt.CATEGORIES:
        return None, "Choose a category."
    if cover and not cover.startswith("https://"):
        return None, "The cover image link must start with https://"
    try:
        limit = int(str(form.get("max_tickets_per_buyer", "") or "10").strip())
    except ValueError:
        limit = 0
    if not 1 <= limit <= 500:
        return None, "Tickets per buyer must be a number from 1 to 500."
    return {
        "title": title[:140],
        "description": str(form.get("description", "")).strip()[:5000],
        "venue": str(form.get("venue", "")).strip()[:200],
        "city": str(form.get("city", "")).strip()[:100],
        "starts_at": starts, "ends_at": ends, "cover_url": cover or None, "category": category,
        "max_tickets_per_buyer": limit,
    }, None


async def read_cover(form) -> bytes | None:
    """Bytes of the uploaded cover file, or None if no file was chosen."""
    file = form.get("cover_file")
    if file is None or isinstance(file, str) or not file.filename:
        return None
    data = await file.read(covers.MAX_BYTES + 1)
    return data


def prepare_cover(data: bytes | None) -> tuple[bytes | None, str | None]:
    """(re-encoded JPEG, None) or (None, error message)."""
    if data is None:
        return None, None
    try:
        return covers.process(data), None
    except covers.CoverError as e:
        return None, str(e)


async def store_cover(event_id: str, jpeg: bytes) -> str | None:
    try:
        return await covers.upload(event_id, jpeg)
    except db.DBError as e:
        log.error("Cover upload failed for %s: %s", event_id, e.message)
        return None


def form_as_event(form) -> dict:
    """Keeps what the organizer typed when a form has to be shown again with an error."""
    ev = {k: str(form.get(k, "")) for k in ("title", "description", "venue", "city", "cover_url", "category",
                                            "max_tickets_per_buyer")}
    ev["starts_at"] = fmt.from_local_input(form.get("starts_at"))
    ev["ends_at"] = fmt.from_local_input(form.get("ends_at"))
    return ev


@router.get("/dashboard/events/new")
async def new_event_page(request: Request):
    require_user(request)
    return render(request, "dashboard/new_event.html", ev={})


@router.post("/dashboard/events/new")
async def create_event(request: Request):
    _, token = require_user(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    fields, error = event_fields(form)
    jpeg, cover_error = prepare_cover(await read_cover(form))
    if error or cover_error:
        return render(request, "dashboard/new_event.html", 400, ev=form_as_event(form), error=error or cover_error)
    base = fmt.slugify(fields["title"]) or "event"
    if len(base) < 3:
        base = f"{base}-event"
    for attempt in range(5):
        slug = base if attempt == 0 else f"{base}-{''.join(random.choices(string.ascii_lowercase + string.digits, k=4))}"
        try:
            ev = await db.insert("events", {**fields, "slug": slug}, token)
        except db.DBError as e:
            if e.code != "23505":  # anything but "link already taken"
                return render(request, "dashboard/new_event.html", 400, ev=form_as_event(form),
                              error=f"Could not create the event: {e.message}")
            continue
        extra = ""
        if jpeg:  # the event needs an id before its cover can be stored
            url = await store_cover(ev["id"], jpeg)
            if url:
                await db.update("events", {"id": f"eq.{ev['id']}"}, {"cover_url": url}, token)
            else:
                extra = "&cover=failed"
        return RedirectResponse(f"/dashboard/events/{ev['id']}?created=1{extra}", status_code=303)
    return render(request, "dashboard/new_event.html", 400, ev=form_as_event(form),
                  error="Could not find a free link for this event. Try another title.")


async def own_event(request: Request, event_id: str) -> tuple[dict, str]:
    user, token = require_user(request)
    try:
        ev = await db.select_one("events", {
            "id": f"eq.{event_id}",
            "select": "id,slug,title,description,venue,city,starts_at,ends_at,cover_url,category,status,organizer_id,"
                      "review_status,review_note,max_tickets_per_buyer",
        }, token)
    except db.DBError:
        ev = None
    if not ev or ev["organizer_id"] != user["id"]:
        raise HTTPException(404)
    return ev, token


def event_link(ev: dict) -> str:
    """The event's public page: the link organizers send so people can buy tickets."""
    return f"{settings.app_url}/e/{quote(ev['slug'])}"


def link_live(ev: dict) -> bool:
    """Buyers can open the link and pay only once the event is published and approved."""
    return ev.get("status") == "published" and ev.get("review_status") == "approved"


async def manage_page(request: Request, event_id: str, status_code: int = 200, typed: dict | None = None, **extra):
    ev, token = await own_event(request, event_id)
    if typed:  # a save failed: show what the organizer typed, not the saved values
        ev = {**ev, **{k: v for k, v in typed.items() if v is not None}}
    async def optional(fn: str):
        try:
            return await db.rpc(fn, {"p_event_id": event_id}, token)
        except db.DBError:  # promo.sql / fraud.sql not applied yet: the rest of the page still works
            return None

    # All at once: the page waits for the slowest call, not the sum of them.
    (types, _), (orders, _), sales, staff, promos, gate = await asyncio.gather(
        db.select("ticket_types", {
            "event_id": f"eq.{event_id}", "order": "sort_order",
            "select": "id,name,description,price_kes,quantity,sold,max_per_order,sales_end_at",
        }, token),
        db.select("orders", {
            "event_id": f"eq.{event_id}", "order": "created_at.desc", "limit": "300",
            "select": "id,buyer_name,buyer_email,buyer_phone,total_kes,status,mpesa_receipt,created_at,"
                      "failure_reason,order_items(quantity,ticket_types(name))",
        }, token),
        db.rpc("organizer_sales", {"p_event_id": event_id}, token),
        db.rpc("list_event_staff", {"p_event_id": event_id}, token),
        optional("list_promo_codes"), optional("event_gate_log"))
    stats = dict(sales["totals"], pending=sum(1 for o in orders if o["status"] == "pending"))
    for t in types:
        s = sales["types"].get(t["id"], {})
        t["paid"], t["earned"] = s.get("tickets", 0), s.get("revenue", 0)
        t["held"] = max(0, t["sold"] - t["paid"])
    refunds = [o for o in orders if o["status"] == "needs_refund"]
    return render(request, "dashboard/event.html", status_code, ev=ev, types=types, orders=orders, staff=staff,
                  promos=promos, gate=gate, share_url=event_link(ev), link_live=link_live(ev),
                  stats=stats, refunds=refunds, created=request.query_params.get("created"),
                  saved=request.query_params.get("saved"), cover_failed=request.query_params.get("cover") == "failed",
                  **extra)


@router.get("/dashboard/events/{event_id}")
async def manage_event(request: Request, event_id: str):
    return await manage_page(request, event_id)


@router.get("/dashboard/events/{event_id}/poster.png")
async def event_poster(request: Request, event_id: str):
    """A printable QR code of the ticket link, for flyers and the venue."""
    ev, _ = await own_event(request, event_id)
    if not link_live(ev):
        raise HTTPException(404)
    png = poster.make(event_link(ev), ev["title"], fmt.event_date(ev["starts_at"]), fmt.place_of_event(ev))
    return Response(png, media_type="image/png", headers={
        "Content-Disposition": f'attachment; filename="{ev["slug"][:60]}-tickets-qr.png"',
        "Cache-Control": "private, no-store"})


@router.post("/dashboard/events/{event_id}")
async def save_event(request: Request, event_id: str):
    ev, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    fields, error = event_fields(form)
    jpeg, cover_error = prepare_cover(await read_cover(form))
    if error or cover_error:
        return await manage_page(request, event_id, 400, typed=form_as_event(form),
                                 details_error=error or cover_error)
    if jpeg:
        url = await store_cover(event_id, jpeg)
        if not url:
            return await manage_page(request, event_id, 400,
                                     details_error="The cover image couldn't be saved. Try again in a moment.")
        fields["cover_url"] = url
    await db.update("events", {"id": f"eq.{event_id}"}, fields, token)
    if ev["cover_url"] and ev["cover_url"] != fields["cover_url"]:
        await covers.delete(event_id, ev["cover_url"])
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=details#details", status_code=303)


@router.post("/dashboard/events/{event_id}/cover/remove")
async def remove_cover(request: Request, event_id: str):
    ev, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    await db.update("events", {"id": f"eq.{event_id}"}, {"cover_url": None}, token)
    await covers.delete(event_id, ev["cover_url"])
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=cover_removed#details", status_code=303)


@router.post("/dashboard/events/{event_id}/status")
async def set_status(request: Request, event_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    status = form.get("status")
    if status not in ("draft", "published", "cancelled"):
        raise HTTPException(400)
    if status == "published" and not await db.count("ticket_types", {"event_id": f"eq.{event_id}"}, token):
        return await manage_page(request, event_id, 400, status_error="Add at least one ticket type before publishing.")
    await db.update("events", {"id": f"eq.{event_id}"}, {"status": status}, token)
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=status", status_code=303)


@router.post("/dashboard/events/{event_id}/ticket-types")
async def save_ticket_type(request: Request, event_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    tt_id = str(form.get("id", "")).strip()

    def fail(msg: str):
        return manage_page(request, event_id, 400, tt_error=msg, tt_editing=tt_id or "new",
                           tt_form={k: form.get(k, "") for k in ("name", "description", "price_kes", "quantity", "max_per_order")})

    name = str(form.get("name", "")).strip()
    try:
        price = int(str(form.get("price_kes", "")).strip())
        quantity = int(str(form.get("quantity", "")).strip())
        max_per = int(str(form.get("max_per_order", "") or "10").strip())
    except ValueError:
        return await fail("Price, quantity and max per order must be whole numbers.")
    if not name:
        return await fail("Name the ticket type, e.g. Regular or VIP.")
    if not 0 <= price <= 250_000:
        return await fail("Price must be between KES 0 (free) and KES 250,000.")
    if not 1 <= quantity <= 100_000:
        return await fail("How many tickets are available? (1 to 100,000)")
    if not 1 <= max_per <= 50:
        return await fail("Max per order must be between 1 and 50.")
    fields = {"name": name[:80], "description": str(form.get("description", "")).strip()[:500],
              "price_kes": price, "quantity": quantity, "max_per_order": max_per,
              "sales_end_at": fmt.from_local_input(form.get("sales_end_at"))}
    try:
        if tt_id:
            await db.update("ticket_types", {"id": f"eq.{tt_id}", "event_id": f"eq.{event_id}"}, fields, token)
        else:
            existing = await db.count("ticket_types", {"event_id": f"eq.{event_id}"}, token)
            await db.insert("ticket_types", {**fields, "event_id": event_id, "sort_order": existing + 1}, token)
    except db.DBError as e:
        if "check" in e.message:
            return await fail("You can't set the quantity below the number already sold or reserved.")
        return await fail(f"Could not save: {e.message}")
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=tickets#tickets", status_code=303)


@router.post("/dashboard/events/{event_id}/ticket-types/{tt_id}/delete")
async def delete_ticket_type(request: Request, event_id: str, tt_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    try:
        deleted = await db.delete("ticket_types", {"id": f"eq.{tt_id}", "event_id": f"eq.{event_id}"}, token)
    except db.DBError:
        deleted = []
    if not deleted:
        return await manage_page(request, event_id, 400,
                                 tt_error="This ticket type has orders (paid, unpaid or expired attempts), so it can't be deleted. "
                                          "To stop selling it, lower its quantity to the number already sold.")
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=tickets#tickets", status_code=303)


# ---------------- Check-in ----------------

async def scanner_event(request: Request, event_id: str) -> tuple[dict, str]:
    """The event, if the signed-in user is its organizer or one of its gate staff."""
    _, token = require_user(request)
    try:
        ev = await db.rpc("scanner_event", {"p_event_id": event_id}, token)
    except db.DBError:
        ev = None
    if not ev:
        raise HTTPException(404)
    return ev, token


@router.get("/dashboard/events/{event_id}/scan")
async def scan_page(request: Request, event_id: str):
    ev, _ = await scanner_event(request, event_id)
    return render(request, "dashboard/scan.html", ev=ev)


@router.get("/dashboard/events/{event_id}/offline-pack")
async def offline_pack(request: Request, event_id: str):
    """The event's tickets, so the scanner can keep checking them in with no signal."""
    _, token = require_user(request)
    try:
        pack = await db.rpc("scanner_offline_pack", {"p_event_id": event_id}, token)
    except db.DBError:
        raise HTTPException(404)
    return JSONResponse(pack, headers={"Cache-Control": "no-store"})


@router.post("/dashboard/events/{event_id}/checkin")
async def check_in(request: Request, event_id: str):
    _, token = require_user(request)
    check_csrf(request, request.headers.get("x-csrf-token"))
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return JSONResponse({"result": "error", "message": "Bad request."}, status_code=400)
    code = str(body.get("code", ""))[:64]  # a moving QR is "<code>.<counter>.<signature>"
    scanned_at = body.get("scanned_at")  # set for scans made offline and sent now: when they happened (ms)
    try:
        if scanned_at is not None:
            when = datetime.fromtimestamp(float(scanned_at) / 1000, timezone.utc).isoformat()
            result = await db.rpc("check_in_ticket_offline",
                                  {"p_event_id": event_id, "p_code": code, "p_scanned_at": when}, token)
        else:
            result = await db.rpc("check_in_ticket", {"p_event_id": event_id, "p_code": code}, token)
    except (ValueError, TypeError, OverflowError, OSError):
        return JSONResponse({"result": "bad_time", "message": "Bad scan time."})
    except db.DBError as e:
        # Definite answers the scanner can file; anything else is temporary and the scan is kept for later.
        if "BAD_SCAN_TIME" in e.message:
            return JSONResponse({"result": "bad_time", "message": fmt.friendly_error(e.message)})
        if "NOT_YOUR_EVENT" in e.message:
            return JSONResponse({"result": "not_allowed", "message": fmt.friendly_error(e.message)})
        log.error("Check-in failed for %s: %s", event_id, e.message)
        return JSONResponse({"result": "error", "message": "Couldn't reach the ticket list. Try again."},
                            status_code=503)
    if result.get("checked_in_at"):
        result["checked_in_time"] = fmt.time_only(result["checked_in_at"])
    if result.get("result") != "ok":  # only refused tickets can start a gate alert; keeps good scans fast
        await emailer.check_alerts()
    return result


# ---------------- Earnings & payouts ----------------

async def payouts_page(request: Request, status_code: int = 200, **extra):
    _, token = require_user(request)
    earnings = await db.rpc("my_earnings", {}, token)
    verification = await db.rpc("my_verification", {}, token)
    return render(request, "dashboard/payouts.html", status_code, m=earnings, v=verification, **extra)


@router.get("/dashboard/payouts")
async def payouts(request: Request, saved: str = "", verify: str = ""):
    return await payouts_page(request, saved=saved == "1",
                              vsaved=verify if verify in ("pending", "verified") else "")


ID_NUMBER = re.compile(r"[A-Z0-9]{6,12}")


@router.post("/dashboard/verification")
async def submit_verification(request: Request):
    """Organizer identity check. The ID number is sensitive: never log it."""
    _, token = require_user(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    legal_name = " ".join(str(form.get("legal_name", "")).split())[:120]
    id_number = re.sub(r"[\s-]", "", str(form.get("id_number", ""))).upper()[:20]
    raw_phone = str(form.get("phone", "")).strip()[:30]
    org_name = " ".join(str(form.get("org_name", "")).split())[:120]
    typed = {"legal_name": legal_name, "id_number": id_number, "phone": raw_phone, "org_name": org_name}

    def fail(code: str):
        return payouts_page(request, 400, verror=fmt.friendly_error(code), vtyped=typed)

    if len(legal_name) < 3:
        return await fail("BAD_LEGAL_NAME")
    if not ID_NUMBER.fullmatch(id_number):
        return await fail("BAD_ID_NUMBER")
    phone = fmt.normalize_phone(raw_phone)
    if phone is None:
        return await fail("BAD_VERIFICATION_PHONE")
    try:
        status = await db.rpc("submit_verification", {"p_legal_name": legal_name, "p_id_number": id_number,
                                                      "p_phone": phone, "p_org_name": org_name or None}, token)
    except db.DBError as e:
        return await fail(e.message)
    return RedirectResponse(f"/dashboard/payouts?verify={'verified' if status == 'verified' else 'pending'}#verify",
                            status_code=303)


@router.post("/dashboard/payouts/details")
async def payout_details(request: Request):
    _, token = require_user(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    raw_phone = str(form.get("mpesa_phone", "")).strip()
    name = str(form.get("account_name", "")).strip()[:120]
    notes = str(form.get("notes", "")).strip()[:500]
    phone = fmt.normalize_phone(raw_phone) if raw_phone else ""
    typed = {"mpesa_phone": raw_phone, "account_name": name, "notes": notes}
    if phone is None:
        return await payouts_page(request, 400, error=fmt.friendly_error("BAD_PAYOUT_PHONE"), typed=typed)
    try:
        await db.rpc("set_payout_details", {"p_mpesa_phone": phone, "p_account_name": name, "p_notes": notes}, token)
    except db.DBError as e:
        return await payouts_page(request, 400, error=fmt.friendly_error(e.message), typed=typed)
    return RedirectResponse("/dashboard/payouts?saved=1#details", status_code=303)


# ---------------- Gate staff ----------------

@router.post("/dashboard/events/{event_id}/staff")
async def add_staff(request: Request, event_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    email = str(form.get("email", "")).strip()[:200]
    if "@" not in email:
        return await manage_page(request, event_id, 400, staff_error="Enter the email they signed up with.")
    try:
        await db.rpc("add_event_staff", {"p_event_id": event_id, "p_email": email}, token)
    except db.DBError as e:
        return await manage_page(request, event_id, 400, staff_error=fmt.friendly_error(e.message), staff_email=email)
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=staff#staff", status_code=303)


@router.post("/dashboard/events/{event_id}/staff/{user_id}/remove")
async def remove_staff(request: Request, event_id: str, user_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    await db.rpc("remove_event_staff", {"p_event_id": event_id, "p_user_id": user_id}, token)
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=staff_removed#staff", status_code=303)


# ---------------- Promo codes ----------------

PROMO_CODE = re.compile(r"[A-Z0-9]{2,20}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def promo_fields(form) -> tuple[dict | None, str | None]:
    """Checks the new-promo form. Returns the create_promo_code arguments or an error code."""
    code = re.sub(r"\s+", "", str(form.get("code", ""))).upper()
    kind = form.get("kind")
    value_raw = str(form.get("value", "")).strip()
    max_raw = str(form.get("max_uses", "")).strip()
    expires_raw = str(form.get("expires_at", "")).strip()
    if not PROMO_CODE.fullmatch(code):
        return None, "PROMO_BAD_CODE"
    try:
        value = int(value_raw)
    except ValueError:
        return None, "PROMO_BAD_DISCOUNT"
    if kind not in ("percent", "amount") or value < 1 or (kind == "percent" and value > 100) or value > 12_500_000:
        return None, "PROMO_BAD_DISCOUNT"
    max_uses = None
    if max_raw:
        try:
            max_uses = int(max_raw)
        except ValueError:
            return None, "PROMO_BAD_MAX_USES"
        if max_uses < 1:
            return None, "PROMO_BAD_MAX_USES"
    expires_at = fmt.from_local_input(expires_raw) if expires_raw else None
    if expires_raw and not expires_at:
        return None, "PROMO_BAD_EXPIRY"
    return {"p_code": code, "p_percent_off": value if kind == "percent" else None,
            "p_amount_off_kes": value if kind == "amount" else None,
            "p_max_uses": max_uses, "p_expires_at": expires_at}, None


@router.post("/dashboard/events/{event_id}/promos")
async def create_promo(request: Request, event_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    typed = {k: str(form.get(k, ""))[:40] for k in ("code", "kind", "value", "max_uses", "expires_at")}
    fields, error = promo_fields(form)
    if error:
        return await manage_page(request, event_id, 400, promo_error=fmt.friendly_error(error), promo_form=typed)
    try:
        await db.rpc("create_promo_code", {"p_event_id": event_id, **fields}, token)
    except db.DBError as e:
        return await manage_page(request, event_id, 400, promo_error=fmt.friendly_error(e.message), promo_form=typed)
    return RedirectResponse(f"/dashboard/events/{event_id}?saved=promo#promos", status_code=303)


@router.post("/dashboard/events/{event_id}/promos/{promo_id}/active")
async def set_promo_active(request: Request, event_id: str, promo_id: str):
    _, token = await own_event(request, event_id)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    active = form.get("active") == "1"
    if not UUID.fullmatch(promo_id):
        raise HTTPException(404)
    try:
        await db.rpc("set_promo_active", {"p_id": promo_id, "p_active": active}, token)
    except db.DBError as e:
        return await manage_page(request, event_id, 400, promo_error=fmt.friendly_error(e.message))
    return RedirectResponse(f"/dashboard/events/{event_id}?saved={'promo_on' if active else 'promo_off'}#promos",
                            status_code=303)


# ---------------- Export ----------------

def _cell(value) -> str:
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # block spreadsheet formulas


@router.get("/dashboard/events/{event_id}/attendees.csv")
async def attendees_csv(request: Request, event_id: str):
    ev, token = await own_event(request, event_id)
    tickets, _ = await db.select("tickets", {
        "event_id": f"eq.{event_id}", "order": "created_at", "transferred_at": "is.null",  # sent-on copies don't count
        "select": "code,holder_name,holder_phone,transferred_from,checked_in_at,ticket_types(name),"
                  "orders(buyer_email,buyer_phone,mpesa_receipt,paid_at)",
    }, token)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Ticket code", "Ticket type", "Name", "Email", "Phone", "M-Pesa receipt", "Paid at", "Checked in at",
                "Received from buyer"])
    for t in tickets:
        o = t["orders"]
        sent_on = bool(t.get("transferred_from"))  # the holder got it from the buyer: their own phone, no email
        w.writerow([_cell(x) for x in (t["code"], t["ticket_types"]["name"], t["holder_name"],
                                       "" if sent_on else o["buyer_email"],
                                       t.get("holder_phone") if sent_on else o["buyer_phone"],
                                       o["mpesa_receipt"], fmt.event_date(o["paid_at"]),
                                       fmt.event_date(t["checked_in_at"]), "Yes" if sent_on else "")])
    return Response("﻿" + out.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f"attachment; filename=\"{quote(ev['slug'])}-attendees.csv\"",
        "Cache-Control": "no-store",
    })
