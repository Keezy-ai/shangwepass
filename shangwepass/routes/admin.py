"""Platform admin: every organizer, event and order across ShangwePass.

Access is checked in the database (public.platform_admins); the functions called
here refuse anyone who isn't listed there.
"""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import db
from ..web import check_csrf, render, require_user

router = APIRouter()


async def require_admin(request: Request) -> tuple[dict, str]:
    user, token = require_user(request)
    if not await db.rpc("is_platform_admin", {}, token):
        raise HTTPException(404)
    return user, token


@router.get("/admin")
async def admin_home(request: Request, tab: str = "events", q: str = "", msg: str = ""):
    _, token = await require_admin(request)
    data = await db.rpc("admin_overview", {}, token)
    q = q.strip().lower()
    if q:
        def hit(row: dict, *keys: str) -> bool:
            return any(q in str(row.get(k) or "").lower() for k in keys)
        data["events"] = [e for e in data["events"] if hit(e, "title", "city", "organizer_email", "slug")]
        data["organizers"] = [o for o in data["organizers"] if hit(o, "email")]
        data["orders"] = [o for o in data["orders"] if hit(o, "buyer_name", "buyer_phone", "buyer_email",
                                                           "mpesa_receipt", "event_title", "id", "status")]
    messages = {"hidden": "Event hidden from the public.", "published": "Event is live again."}
    return render(request, "admin.html", d=data, tab=tab if tab in ("events", "organizers", "orders") else "events",
                  q=q, message=messages.get(msg))


@router.post("/admin/events/{event_id}/status")
async def admin_event_status(request: Request, event_id: str):
    _, token = await require_admin(request)
    form = await request.form()
    check_csrf(request, form.get("csrf"))
    status = "published" if form.get("status") == "published" else "draft"
    await db.rpc("admin_set_event_status", {"p_event_id": event_id, "p_status": status}, token)
    return RedirectResponse(f"/admin?tab=events&msg={'published' if status == 'published' else 'hidden'}",
                            status_code=303)
