"""Pages and APIs for ticket buyers, plus the M-Pesa callback."""
import asyncio
import hmac
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode
from xml.sax.saxutils import escape as xml_escape

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response

from .. import backups, db, emailer, fmt, sms
from ..config import settings
from ..mpesa import MpesaError
from ..payments import deliver_tickets, mark_paid, reconcile, request_payment
from ..web import cdn_cache, check_csrf, render, templates

router = APIRouter()
log = logging.getLogger("shangwepass")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PROMO_CODE = re.compile(r"[A-Z0-9]{2,20}")

EVENT_FIELDS = ("id,slug,title,description,venue,city,starts_at,ends_at,cover_url,category,status,review_status,"
                "ticket_types(id,name,description,price_kes,quantity,sold,max_per_order,sales_end_at,sort_order)")


def cover_hue(title: str) -> int:
    """Colour for a generated cover, picked from the title so each event looks distinct."""
    hues = [12, 35, 160, 265, 330, 200]
    return hues[sum(map(ord, title)) % len(hues)]


def summarize(ev: dict) -> dict:
    tts = ev.get("ticket_types") or []
    prices = [t["price_kes"] for t in tts]
    ev["from_price"] = min(prices) if prices else None
    ev["left"] = sum(t["quantity"] - t["sold"] for t in tts)
    ev["hue"] = cover_hue(ev["title"])
    return ev


WHEN_OPTIONS = {"": "Any date", "today": "Today", "weekend": "This weekend", "month": "Next 30 days"}


def date_window(when: str) -> tuple[datetime, datetime | None]:
    """Start/end of the chosen period, in Nairobi time. Past events (over 12h ago) never show."""
    now = datetime.now(fmt.NAIROBI)
    floor = now - timedelta(hours=12)
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if when == "today":
        return max(floor, day), day + timedelta(days=1)
    if when == "weekend":  # Friday 00:00 to Monday 00:00; during the weekend, the current one
        friday = day + timedelta(days=(4 - day.weekday()) % 7) if day.weekday() < 4 else day - timedelta(days=day.weekday() - 4)
        return max(floor, friday), friday + timedelta(days=3)
    if when == "month":
        return floor, now + timedelta(days=30)
    return floor, None


def clean_query(q: str) -> str:
    """Letters, digits, spaces and a few safe marks only: keeps the database filter well-formed."""
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s'&.-]", " ", q)).strip()[:60]


@router.get("/")
async def home(request: Request, q: str = "", city: str = "", when: str = "", cat: str = ""):
    q, city = clean_query(q), clean_query(city)
    when = when if when in WHEN_OPTIONS else ""
    cat = cat if cat in fmt.CATEGORIES else ""
    start, end = date_window(when)
    params = {
        "select": "slug,title,venue,city,starts_at,cover_url,category,status,ticket_types(price_kes,quantity,sold)",
        "status": "eq.published", "order": "starts_at", "limit": "60",
        "and": f"(starts_at.gte.{start.isoformat()}" + (f",starts_at.lt.{end.isoformat()}" if end else "") + ")",
    }
    if q:
        like = f"*{q}*"
        params["or"] = f"(title.ilike.{like},venue.ilike.{like},city.ilike.{like},description.ilike.{like})"
    if city:
        params["city"] = f"ilike.{city}"
    if cat:
        params["category"] = f"eq.{cat}"
    # The events, and the cities and categories with upcoming events (for the filters), fetched together
    (events, _), (all_upcoming, _) = await asyncio.gather(db.select("events", params), db.select("events", {
        "select": "city,category", "status": "eq.published", "starts_at": f"gte.{date_window('')[0].isoformat()}", "limit": "500"}))
    cities = sorted({(e["city"] or "").strip().title() for e in all_upcoming if (e["city"] or "").strip()})
    present = {e.get("category") for e in all_upcoming} | {cat}

    def chip_url(slug: str) -> str:
        keep = {k: v for k, v in (("q", q), ("city", city), ("when", when), ("cat", slug)) if v}
        return "/?" + urlencode(keep) + "#events" if keep else "/#events"

    chips = [("", "All", chip_url(""))] + [(slug, label, chip_url(slug))
                                           for slug, label in fmt.CATEGORIES.items() if slug in present]
    searching = bool(q or city or when or cat)
    response = render(request, "home.html", events=[summarize(e) for e in events], q=q, city=city, when=when,
                      cat=cat, cities=cities, chips=chips, when_options=WHEN_OPTIONS, searching=searching)
    return response if searching else cdn_cache(response)


async def load_event(slug: str, token: str | None = None) -> dict | None:
    params = {"slug": f"eq.{slug}", "select": EVENT_FIELDS}
    try:
        ev = await db.select_one("events", params, token)
    except db.DBError:  # expired organizer token: fall back to the public view
        ev = await db.select_one("events", params)
    if not ev:
        return None
    now = datetime.now(timezone.utc)
    ends = fmt.parse_dt(ev["ends_at"]) or fmt.parse_dt(ev["starts_at"]) + timedelta(hours=12)
    ev["ended"] = ends < now
    for t in ev["ticket_types"]:
        t["left"] = t["quantity"] - t["sold"]
        t["sales_over"] = bool(t["sales_end_at"]) and fmt.parse_dt(t["sales_end_at"]) < now
        t["max_pick"] = max(0, min(t["left"], t["max_per_order"]))
    ev["ticket_types"].sort(key=lambda t: (t["sort_order"], t["price_kes"]))
    ev["public"] = ev["status"] != "draft" and ev["review_status"] == "approved"  # else an organizer preview
    return summarize(ev)


@router.get("/e/{slug}")
async def event_page(request: Request, slug: str):
    if slug != slug.lower():  # links typed or auto-capitalised on a phone still open
        return RedirectResponse(f"/e/{quote(slug.lower())}", status_code=301)
    ev = await load_event(slug, request.cookies.get("sp_access"))
    if not ev:
        raise HTTPException(404)
    response = render(request, "event.html", ev=ev, form={}, picked={}, page_url=event_url(slug))
    if not ev["public"]:  # organizer preview: keep it out of caches and search results
        response.headers["Cache-Control"] = "private, no-store"
        return response
    return cdn_cache(response)


@router.post("/e/{slug}/checkout")
async def checkout(request: Request, slug: str):
    form = await request.form()
    ev = await load_event(slug)
    if not ev:
        raise HTTPException(404)
    picked = {}
    for t in ev["ticket_types"]:
        try:
            q = int(form.get(f"qty_{t['id']}", 0) or 0)
        except ValueError:
            q = 0
        if q > 0:
            picked[t["id"]] = q
    values = {k: str(form.get(k, "")).strip() for k in ("name", "email", "phone")}
    values["promo"] = str(form.get("promo", "")).strip().upper()[:40]

    def fail(message: str):
        return render(request, "event.html", status_code=400, ev=ev, form=values, picked=picked, error=message,
                      page_url=event_url(slug))

    if not picked:
        return fail("Choose at least one ticket.")
    phone = fmt.normalize_phone(values["phone"])
    if not phone:
        return fail("Enter a Safaricom number like 0712 345 678.")
    if values["promo"] and not PROMO_CODE.fullmatch(values["promo"]):
        return fail(fmt.friendly_error("PROMO_INVALID"))
    args = {
        "p_client_ip": client_ip(request),
        "p_event_id": ev["id"],
        "p_items": [{"ticket_type_id": k, "quantity": v} for k, v in picked.items()],
        "p_buyer_name": values["name"][:120],
        "p_buyer_email": values["email"][:200],
        "p_buyer_phone": phone,
    }
    if values["promo"]:  # only sent when given, so checkout without a code works with or without promo.sql
        args["p_promo_code"] = values["promo"]
    try:
        order = await db.rpc("create_order_limited", args, admin=True)
    except db.DBError as e:
        if e.status >= 500 and not e.code:
            log.error("Checkout unavailable: %s", e.message)
            return fail("Ticket sales are temporarily unavailable. Please try again shortly.")
        return fail(fmt.friendly_error(e.message))
    if order.get("error"):  # wrong promo code: returned, not raised, so the attempt counts toward the limit
        return fail(fmt.friendly_error(order["error"]))

    if order["status"] == "paid":  # free tickets: paid straight away
        await deliver_tickets(order["order_id"])
    elif order["status"] == "pending":
        try:
            await request_payment(order["order_id"])
        except Exception as e:  # noqa: BLE001 - never lose the order page: its link is the buyer's only key
            # Tickets stay held; the buyer can resend the prompt from the order page.
            log.error("STK push failed for %s: %s", order["order_id"], e)
    return RedirectResponse(f"/orders/{order['order_id']}?t={order['access_token']}", status_code=303)


def client_ip(request: Request) -> str:
    """Vercel puts the visitor's real address in x-real-ip; locally fall back to the socket."""
    ip = request.headers.get("x-real-ip") or (request.headers.get("x-forwarded-for") or "").split(",")[0]
    return (ip.strip() or (request.client.host if request.client else ""))[:64]


async def fetch_order(order_id: str, token: str) -> dict | None:
    if not UUID.match(order_id) or not UUID.match(token or ""):
        return None
    return await db.rpc("get_order", {"p_order_id": order_id, "p_access_token": token})


# ---------------- Find my tickets ----------------

@router.get("/tickets")
async def find_tickets_page(request: Request):
    return render(request, "find.html", values={})


@router.post("/tickets")
async def find_tickets(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    values = {"phone": str(form.get("phone", ""))[:20], "receipt": str(form.get("receipt", ""))[:20]}
    phone = fmt.normalize_phone(values["phone"])
    receipt = re.sub(r"[^A-Za-z0-9]", "", values["receipt"]).upper()
    if not phone:
        return render(request, "find.html", 400, values=values, error="Enter the Safaricom number you paid with, like 0712 345 678.")
    if not 8 <= len(receipt) <= 12:
        return render(request, "find.html", 400, values=values,
                      error="Enter the M-Pesa code from your payment SMS. It looks like TLK4AB12CD.")
    try:
        found = await db.rpc("find_order", {"p_client_ip": client_ip(request), "p_phone": phone,
                                            "p_receipt": receipt}, admin=True)
    except db.DBError as e:
        return render(request, "find.html", 429, values=values, error=fmt.friendly_error(e.message))
    if not found:
        return render(request, "find.html", 404, values=values,
                      error="We couldn't find tickets for that phone number and M-Pesa code. Check both and try again.")
    return RedirectResponse(f"/orders/{found['order_id']}?t={found['access_token']}", status_code=303)


# ---------------- Short ticket links (in the ticket SMS) ----------------

SHORT_CODE = re.compile(r"^[a-hjkmnp-z2-9]{10}$")  # same alphabet as supabase/shortlinks.sql
PRIVATE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def short_link_missing(request: Request, status_code: int = 404, detail: str | None = None):
    title = "Too many tries" if status_code == 429 else "Ticket link not found"
    response = render(request, "error.html", status_code, title=title,
                      detail=detail or "This ticket link is wrong or incomplete. Check the link in your SMS, "
                                       "or find your tickets with your phone number and M-Pesa code.",
                      link_href="/tickets", link_text="Find my tickets")
    response.headers.update(PRIVATE)
    return response


@router.get("/t/{code}")
async def short_link(request: Request, code: str):
    """The short link from the ticket SMS: a secret code that opens the order page."""
    code = code.strip().lower()  # some phones capitalise links typed by hand
    if not SHORT_CODE.match(code):
        return short_link_missing(request)
    try:
        found = await db.rpc("resolve_short_code", {"p_client_ip": client_ip(request), "p_code": code}, admin=True)
    except db.DBError as e:
        if "TOO_MANY_LOOKUPS" not in e.message:
            raise
        return short_link_missing(request, 429, fmt.friendly_error(e.message))
    if not found:
        return short_link_missing(request)
    return RedirectResponse(f"/orders/{found['order_id']}?t={found['access_token']}", status_code=303,
                            headers=PRIVATE)


# ---------------- Information pages ----------------

@router.get("/terms")
async def terms(request: Request):
    return render(request, "terms.html")


@router.get("/privacy")
async def privacy(request: Request):
    return render(request, "privacy.html")


@router.get("/contact")
async def contact(request: Request):
    return render(request, "contact.html")


# ---------------- Search engines and the installable app ----------------

@router.get("/robots.txt")
async def robots_txt():
    lines = ["User-agent: *", "Disallow: /dashboard", "Disallow: /admin", "Disallow: /orders", "Disallow: /api",
             "Disallow: /tickets", "Disallow: /t/", "Disallow: /login", "Disallow: /auth", "", f"Sitemap: {settings.app_url}/sitemap.xml"]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.get("/sitemap.xml")
async def sitemap_xml():
    """Home, the information pages and every published, approved event that hasn't ended."""
    events, _ = await db.select("events", {
        "select": "slug,updated_at", "status": "eq.published", "review_status": "eq.approved",
        "starts_at": f"gte.{date_window('')[0].isoformat()}", "order": "starts_at", "limit": "5000"})
    urls = [f"<url><loc>{xml_escape(settings.app_url)}/</loc></url>"]
    urls += [f"<url><loc>{xml_escape(settings.app_url)}/{p}</loc></url>" for p in ("contact", "terms", "privacy")]
    for e in events:
        lastmod = f"<lastmod>{xml_escape(e['updated_at'][:10])}</lastmod>" if e.get("updated_at") else ""
        urls.append(f"<url><loc>{xml_escape(event_url(e['slug']))}</loc>{lastmod}</url>")
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            + "\n".join(urls) + "\n</urlset>\n")
    return Response(body, media_type="application/xml")


def event_url(slug: str) -> str:
    return f"{settings.app_url}/e/{quote(slug)}"


@router.get("/manifest.webmanifest")
async def manifest():
    return JSONResponse({
        "name": "ShangwePass", "short_name": "ShangwePass",
        "description": "Event tickets with M-Pesa, and a ticket scanner for organizers.",
        "start_url": "/dashboard", "scope": "/", "display": "standalone",
        "theme_color": "#f2542d", "background_color": "#fbf7f0",
        "icons": [
            {"src": "/static/icons/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/static/icons/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/static/icons/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
            {"src": "/static/icons/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
        ],
    }, media_type="application/manifest+json")


@router.get("/sw.js")
async def service_worker():
    js = templates.get_template("sw.js").render(version=templates.env.globals["asset_v"])
    # no-cache: browsers check for a new worker on every visit, so updates reach phones quickly.
    return Response(js, media_type="application/javascript",
                    headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"})


@router.get("/api/keepalive")
async def keepalive(request: Request):
    """Hit once a day by the Vercel cron in vercel.json. A real database read keeps the free
    Supabase project from pausing after a quiet week, which would break every shared link."""
    await db.select("events", {"select": "id", "limit": "1"})
    # The same daily visit takes the nightly backup and emails any fraud alerts nobody was told about.
    # With CRON_SECRET set, only Vercel's cron can start them (so outsiders can't move the backup time).
    sent = request.headers.get("authorization", "")
    if settings.cron_secret and not hmac.compare_digest(sent, f"Bearer {settings.cron_secret}"):
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
    await backups.run()
    await emailer.check_alerts()
    return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})


@router.get("/offline")
async def offline(request: Request):
    """Shown by the service worker when a page can't load."""
    return render(request, "offline.html")


@router.get("/orders/{order_id}")
async def order_page(request: Request, order_id: str, t: str = "", msg: str = ""):
    order = await fetch_order(order_id, t)
    if not order:
        raise HTTPException(404)
    if order["status"] == "pending":
        await reconcile(order_id)
        order = await fetch_order(order_id, t)
    messages = {"resent": "We sent a new M-Pesa prompt to your phone.",
                "resend_failed": "We couldn't reach M-Pesa. Wait a moment and try again.",
                "too_soon": "We just sent a prompt. Check your phone, or wait a minute before asking for another.",
                "resend_limit": "We've sent the most prompts we can for this order. Please start a new order."}
    ticket_url = f"{settings.app_url}/orders/{quote(str(order['id']))}?t={quote(str(t))}"
    response = render(request, "order.html", order=order, token=t, message=messages.get(msg), ticket_url=ticket_url,
                      place=place_of(order["event"]), now_ms=now_ms(), can_send=can_send(order["event"]))
    response.headers.update(PRIVATE)
    return response


# ---------------- Moving QR tickets and transfers (supabase/transfer.sql) ----------------

def now_ms() -> int:
    """Server clock for the moving QR: phones' clocks are often off by minutes."""
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def place_of(event: dict) -> str:
    return ", ".join(x for x in (event.get("venue"), event.get("city")) if x)


def can_send(event: dict) -> bool:
    """Tickets can be sent on until the event ends, unless it was cancelled."""
    ends = fmt.parse_dt(event.get("ends_at")) or (fmt.parse_dt(event.get("starts_at")) + timedelta(hours=12))
    return event.get("status") != "cancelled" and ends > datetime.now(timezone.utc)


def ticket_page_url(ticket_id: str, token: str) -> str:
    return f"{settings.app_url}/ticket/{quote(str(ticket_id))}?t={quote(str(token))}"


@router.get("/ticket/{ticket_id}")
async def ticket_page(request: Request, ticket_id: str, t: str = ""):
    """A ticket someone received by transfer: its own private link."""
    ticket = None
    if UUID.match(ticket_id) and UUID.match(t or ""):
        ticket = await db.rpc("get_ticket", {"p_ticket_id": ticket_id, "p_access_token": t})
    if not ticket:
        response = render(request, "error.html", 404, title="Ticket link not found",
                          detail="This ticket link is wrong, or the ticket was sent on to someone else. "
                                 "Ask the person who sent it to you for the latest link.")
        response.headers.update(PRIVATE)
        return response
    response = render(request, "ticket.html", ticket=ticket, token=t, place=place_of(ticket["event"]),
                      now_ms=now_ms(), can_send=can_send(ticket["event"]), ticket_url=ticket_page_url(ticket_id, t))
    response.headers.update(PRIVATE)
    return response


SAFE_BACK = re.compile(r"^/(orders|ticket)/[0-9a-f-]{36}\?t=[0-9a-f-]{36}$", re.I)


@router.post("/tickets/send")
async def send_ticket(request: Request):
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    back = str(form.get("back", ""))
    if not SAFE_BACK.match(back):
        back = "/tickets"
    name = " ".join(str(form.get("name", "")).split())[:120]
    phone = fmt.normalize_phone(str(form.get("phone", "")))
    try:
        if not phone:
            raise db.DBError("TRANSFER_PHONE")
        new = await db.rpc("transfer_ticket", {"p_code": str(form.get("code", ""))[:20], "p_token": str(form.get("t", "")),
                                               "p_name": name, "p_phone": phone})
    except db.DBError as e:
        response = render(request, "error.html", 400, title="Ticket not sent", detail=fmt.friendly_error(e.message),
                          link_href=back, link_text="Back to my ticket")
        response.headers.update(PRIVATE)
        return response
    link = ticket_page_url(new["id"], new["token"])
    if form.get("self"):  # "Lock to me": go straight to the fresh link
        return RedirectResponse(f"/ticket/{new['id']}?t={new['token']}", status_code=303, headers=PRIVATE)
    ev = await db.rpc("get_ticket", {"p_ticket_id": new["id"], "p_access_token": new["token"]}) or {}
    title = (ev.get("event") or {}).get("title", "the event")
    sms_result = await sms.send_transfer_sms(phone, new.get("from_name") or "", title,
                                            (ev.get("event") or {}).get("starts_at"), link)
    response = render(request, "ticket_sent.html", to_name=name, phone=phone, phone_display="0" + phone[3:],
                      link=link, event_title=title, back=back, sms=sms_result)
    response.headers.update(PRIVATE)
    return response


@router.get("/api/orders/{order_id}")
async def order_status(order_id: str, t: str = ""):
    """Polled by the order page while the buyer approves the payment on their phone."""
    order = await fetch_order(order_id, t)
    if not order:
        return JSONResponse({"error": "Not found"}, status_code=404)
    if order["status"] == "pending":
        await reconcile(order_id)
        order = await fetch_order(order_id, t)
    return JSONResponse({"status": order["status"]}, headers={"Cache-Control": "no-store"})


@router.post("/orders/{order_id}/retry")
async def retry_payment(order_id: str, t: str = Form("")):
    if not await fetch_order(order_id, t):
        raise HTTPException(404)
    try:
        await request_payment(order_id)
        msg = "resent"
    except MpesaError as e:
        if str(e) in ("RESEND_TOO_SOON", "RESEND_LIMIT"):
            msg = "too_soon" if str(e) == "RESEND_TOO_SOON" else "resend_limit"
        else:
            log.error("Resend failed for %s: %s", order_id, e)
            msg = "resend_failed"
    except Exception as e:  # noqa: BLE001
        log.error("Resend failed for %s: %s", order_id, e)
        msg = "resend_failed"
    return RedirectResponse(f"/orders/{order_id}?t={t}&msg={msg}", status_code=303)


@router.post("/orders/{order_id}/simulate")
async def simulate_payment(order_id: str, t: str = Form(""), outcome: str = Form("paid")):
    """Test mode only: pretend M-Pesa confirmed or declined the payment."""
    if settings.mode != "mock" or not settings.allow_test_payments:
        raise HTTPException(404)
    if not await fetch_order(order_id, t):
        raise HTTPException(404)
    o = await db.select_one("orders", {"id": f"eq.{order_id}", "select": "mpesa_checkout_request_id,total_kes"}, admin=True)
    if o and o["mpesa_checkout_request_id"]:
        if outcome == "failed":
            await db.rpc("mark_order_failed", {"p_checkout_request_id": o["mpesa_checkout_request_id"],
                                               "p_reason": "Request cancelled by user"}, admin=True)
        else:
            await mark_paid(o["mpesa_checkout_request_id"], "TEST" + secrets.token_hex(3).upper(), o["total_kes"])
    return RedirectResponse(f"/orders/{order_id}?t={t}", status_code=303)


@router.post("/api/mpesa/callback")
async def mpesa_callback(request: Request, secret: str = ""):
    """Safaricom calls this when the buyer approves or cancels the M-Pesa prompt."""
    expected = settings.mpesa_callback_secret
    if not expected or not hmac.compare_digest(secret.encode(), expected.encode()):
        return JSONResponse({"ResultCode": 1, "ResultDesc": "Rejected"}, status_code=401)
    try:
        cb = (await request.json())["Body"]["stkCallback"]
        checkout_id = cb["CheckoutRequestID"]
    except (ValueError, KeyError, TypeError):
        return JSONResponse({"ResultCode": 1, "ResultDesc": "Bad payload"}, status_code=400)

    if cb.get("ResultCode") == 0:
        meta = {i["Name"]: i.get("Value") for i in cb.get("CallbackMetadata", {}).get("Item", [])}
        try:
            result = await mark_paid(
                checkout_id,
                str(meta["MpesaReceiptNumber"]) if meta.get("MpesaReceiptNumber") else None,
                int(float(meta.get("Amount") or 0)),
            )
        except db.DBError as e:
            log.error("mark_order_paid failed for %s: %s", checkout_id, e.message)
            return JSONResponse({"ResultCode": 1, "ResultDesc": "Retry"}, status_code=500)
        log.info("M-Pesa payment %s: %s", checkout_id, result)
    else:
        await db.rpc("mark_order_failed", {"p_checkout_request_id": checkout_id,
                                           "p_reason": cb.get("ResultDesc", "Payment failed")}, admin=True)
        await emailer.check_alerts()
    return {"ResultCode": 0, "ResultDesc": "Accepted"}
