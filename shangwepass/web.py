"""Templates, organizer sessions (Supabase tokens in cookies) and CSRF protection."""
import base64
import hashlib
import os
import json
import secrets
import time
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware

from . import db, fmt
from .config import settings

ACCESS = "sp_access"
REFRESH = "sp_refresh"
CSRF = "sp_csrf"

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.filters.update(
    kes=fmt.kes, money=fmt.money, pct=fmt.pct, event_date=fmt.event_date, time_only=fmt.time_only,
    local_input=fmt.to_local_input, category=fmt.category_label,
    mask_receipt=fmt.mask_receipt, mask_phone=fmt.mask_phone,
)
templates.env.globals["categories"] = fmt.CATEGORIES
templates.env.globals["payments_mode"] = settings.mode
templates.env.globals["test_payments"] = settings.allow_test_payments


def _asset_version() -> str:
    css = Path(__file__).parent.parent / "public" / "static" / "style.css"
    if css.exists():
        return hashlib.md5(css.read_bytes()).hexdigest()[:8]
    # On Vercel the static folder isn't in the function bundle: use the deployed commit instead,
    # so every deploy refreshes cached CSS and the service worker on phones.
    return (os.environ.get("VERCEL_GIT_COMMIT_SHA") or os.environ.get("VERCEL_DEPLOYMENT_ID") or "1")[:8]


templates.env.globals["asset_v"] = _asset_version()
templates.env.globals["support"] = {"email": settings.support_email, "phone": settings.support_phone,
                                    "whatsapp": fmt.normalize_phone(settings.support_whatsapp or settings.support_phone),
                                    "whatsapp_display": settings.support_whatsapp or settings.support_phone,
                                    "commission": settings.commission_percent}


def cdn_cache(response, seconds: int = 30):
    """Let Vercel's CDN serve this public page for a few seconds, so a link going viral doesn't send
    every visitor to the server and database. Browsers still check for a fresh copy each time.
    Only for pages with nothing personal on them: no user, no CSRF token, no order data."""
    response.headers["Cache-Control"] = "public, max-age=0, must-revalidate"
    # After the first 30s the CDN still answers at once with the copy it has and refreshes it in the
    # background, so visitors don't wait for a sleeping server. Checkout always uses fresh data.
    response.headers["Vercel-CDN-Cache-Control"] = f"max-age={seconds}, stale-while-revalidate=86400"
    return response


def render(request: Request, name: str, status_code: int = 200, **ctx):
    return templates.TemplateResponse(
        request, name,
        {"user": getattr(request.state, "user", None), "csrf": request.state.csrf, **ctx},
        status_code=status_code,
    )


def _jwt_exp(token: str) -> int:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return int(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except (IndexError, ValueError, KeyError):
        return 0


class SessionMiddleware(BaseHTTPMiddleware):
    """Loads the organizer from cookies, refreshing the Supabase session when it expires."""

    async def dispatch(self, request: Request, call_next):
        request.state.csrf = request.cookies.get(CSRF) or secrets.token_urlsafe(24)
        request.state.user = None
        request.state.token = None
        new_session = None
        clear = False

        access = request.cookies.get(ACCESS)
        refresh = request.cookies.get(REFRESH)
        needs_user = request.url.path.startswith(("/dashboard", "/admin", "/login", "/auth", "/logout"))
        if needs_user and (access or refresh):
            try:
                if refresh and (not access or _jwt_exp(access) < time.time() + 60):
                    try:
                        new_session = await db.refresh(refresh)
                        access = new_session["access_token"]
                    except db.DBError as e:
                        if e.status >= 500:
                            raise
                        access, clear = None, True
                user = await db.get_user(access) if access else None
                if user:
                    request.state.user = user
                    request.state.token = access
                elif access:
                    clear = True
            except db.DBError:  # Supabase unreachable: carry on signed out, keep the cookies for next time
                new_session, clear = None, False
                request.state.user = request.state.token = None

        response = await call_next(request)

        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        # Order links carry a private token: never send the full URL to other sites.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
        # Signed-in and order pages carry personal data and CSRF tokens: never store them in any cache.
        if needs_user or request.url.path.startswith(("/orders", "/tickets", "/forgot")):
            response.headers.setdefault("Cache-Control", "no-store")
        # A shared (CDN-cached) page must not carry anyone's cookie.
        if CSRF not in request.cookies and "Vercel-CDN-Cache-Control" not in response.headers:
            response.set_cookie(CSRF, request.state.csrf, httponly=True, samesite="lax",
                                secure=settings.secure_cookies, max_age=60 * 60 * 24 * 30)
        # A route that just signed someone in has set its own cookies: don't put the old ones back.
        route_set = any(h.startswith(f"{ACCESS}=") or h.startswith(f"{REFRESH}=")
                        for h in response.headers.getlist("set-cookie"))
        if new_session and not route_set and not getattr(request.state, "signed_out", False):
            set_session(response, new_session)
        elif clear:
            clear_session(response)
        return response


def set_session(response, session: dict) -> None:
    opts = dict(httponly=True, samesite="lax", secure=settings.secure_cookies, path="/")
    response.set_cookie(ACCESS, session["access_token"], max_age=int(session.get("expires_in", 3600)), **opts)
    response.set_cookie(REFRESH, session["refresh_token"], max_age=60 * 60 * 24 * 30, **opts)


def clear_session(response) -> None:
    response.delete_cookie(ACCESS, path="/")
    response.delete_cookie(REFRESH, path="/")


def check_csrf(request: Request, token: str | None) -> None:
    expected = request.cookies.get(CSRF)
    if not expected or not token or not secrets.compare_digest(expected, token):
        raise HTTPException(403, "Your session expired. Go back, refresh the page and try again.")


class LoginRequired(Exception):
    def __init__(self, next_path: str):
        self.next_path = next_path


def require_user(request: Request) -> tuple[dict, str]:
    """Returns (user, access_token) or sends the visitor to the login page."""
    if not request.state.user:
        raise LoginRequired(request.url.path)
    return request.state.user, request.state.token
