"""Email codes: every sign-in (after the password) and every new account needs a 6-digit code
sent to the account's email. The database (supabase/otp.sql) makes the codes, checks them and
limits guessing; this module sends them and finishes the sign-in.

While someone is between the password and the code, a short-lived signed cookie remembers
who they are. It holds no session: the session is only created after the right code.
"""
import base64
import hashlib
import hmac
import json
import logging
import time

from fastapi import Request

from . import db, emailer
from .config import settings

log = logging.getLogger("shangwepass.otp")

PENDING = "sp_pending"
PENDING_SECONDS = 15 * 60


def enabled() -> bool:
    """Codes need a working email sender. Without one, sign-in works as before."""
    return settings.email_mode in ("live", "mock") and bool(settings.supabase_secret_key)


# ---------- pending cookie ----------

def _key() -> bytes:
    return hashlib.sha256(("shangwepass-otp:" + settings.supabase_secret_key).encode()).digest()


def _sign(data: str) -> str:
    return hmac.new(_key(), data.encode(), hashlib.sha256).hexdigest()[:32]


def set_pending(response, user_id: str, email: str, purpose: str, next_path: str) -> None:
    data = base64.urlsafe_b64encode(json.dumps(
        {"u": user_id, "e": email, "p": purpose, "n": next_path, "x": int(time.time()) + PENDING_SECONDS},
        separators=(",", ":")).encode()).decode()
    response.set_cookie(PENDING, f"{data}.{_sign(data)}", max_age=PENDING_SECONDS, httponly=True, samesite="lax",
                        secure=settings.secure_cookies, path="/")


def get_pending(request: Request) -> dict | None:
    raw = request.cookies.get(PENDING) or ""
    data, _, sig = raw.rpartition(".")
    if not data or not hmac.compare_digest(sig, _sign(data)):
        return None
    try:
        p = json.loads(base64.urlsafe_b64decode(data))
    except ValueError:
        return None
    if not isinstance(p, dict) or p.get("x", 0) < time.time() or p.get("p") not in ("signin", "signup"):
        return None
    return p


def clear_pending(response) -> None:
    response.delete_cookie(PENDING, path="/")


# ---------- codes ----------

def code_email(code: str, purpose: str) -> tuple[str, str, str]:
    action = "confirm your new ShangwePass account" if purpose == "signup" else "sign in to ShangwePass"
    subject = f"{code} is your ShangwePass code"
    text = (f"Your code to {action} is:\n\n{code}\n\nIt works once, for 10 minutes.\n\n"
            "Didn't try to sign in? Someone may know your password: change it on the site "
            "(Forgot password?). Never share this code, not even with ShangwePass staff.\n")
    html = f"""<!doctype html><html><body style="margin:0;background:#f6f3ee;font-family:Arial,Helvetica,sans-serif;color:#1d1d1d">
<div style="max-width:480px;margin:0 auto;padding:24px">
  <p style="font-size:20px;font-weight:bold;margin:0 0 16px"><span style="color:#f2542d">Shangwe</span>Pass</p>
  <div style="background:#fff;border-radius:12px;padding:24px">
    <p style="margin:0 0 12px">Your code to {action}:</p>
    <p style="font-size:34px;font-weight:bold;letter-spacing:8px;margin:0 0 12px;font-family:Menlo,Consolas,monospace">{code}</p>
    <p style="margin:0 0 16px;color:#6b6b6b;font-size:14px">It works once, for 10 minutes.</p>
    <p style="margin:0;color:#6b6b6b;font-size:13px">Didn't try to sign in? Someone may know your password: change it on the site
      (Forgot password?). Never share this code, not even with ShangwePass staff.</p>
  </div>
</div></body></html>"""
    return subject, text, html


async def send_code(user_id: str, email: str, purpose: str) -> str:
    """Returns "sent", "limit" (5 codes in the last hour) or "failed"."""
    try:
        code = await db.rpc("issue_login_code", {"p_user_id": user_id, "p_purpose": purpose}, admin=True)
    except db.DBError as e:
        if "CODE_LIMIT" in e.message:
            return "limit"
        log.error("Couldn't make a code: %s", e.message)
        return "failed"
    if settings.email_mode == "mock":  # local development only: there's no inbox to read
        log.info("Email code (mock) for %s: %s", purpose, code)
    try:
        await emailer.deliver([email], *code_email(code, purpose))
    except Exception as e:  # noqa: BLE001
        log.error("Couldn't email a code: %s", e if isinstance(e, emailer.EmailError) else type(e).__name__)
        return "failed"
    return "sent"


async def blocked(kind: str, ip: str, email: str) -> bool:
    return bool(await db.rpc("auth_blocked", {"p_kind": kind, "p_ip": ip, "p_email": email}, admin=True))


async def failed(kind: str, ip: str, email: str) -> None:
    await db.rpc("auth_failed", {"p_kind": kind, "p_ip": ip, "p_email": email}, admin=True)


async def check_code(user_id: str, purpose: str, code: str) -> str:
    return await db.rpc("verify_login_code", {"p_user_id": user_id, "p_purpose": purpose, "p_code": code}, admin=True)


def session_id(access_token: str) -> str | None:
    try:
        payload = access_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("session_id")
    except (IndexError, ValueError, AttributeError):
        return None


LINK_METHODS = {"otp", "magiclink", "recovery", "email/signup", "email_change", "invite"}
LINK_MAX_AGE = 60 * 60  # an emailed link must have been opened within the last hour


def _claims(access_token: str) -> dict:
    try:
        payload = access_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if isinstance(data, dict) else {}
    except (IndexError, ValueError, AttributeError):
        return {}


def from_email_link(access_token: str) -> bool:
    """True only for a session made by opening an emailed link (confirm, reset, magic link).
    A session made with just a password (e.g. straight from the Supabase API) is refused:
    otherwise a stolen password could skip the emailed code."""
    amr = _claims(access_token).get("amr")
    if not isinstance(amr, list) or not amr:
        return False
    methods = {a.get("method") for a in amr if isinstance(a, dict)}
    if "password" in methods or not methods & LINK_METHODS:
        return False
    newest = max((a.get("timestamp") or 0) for a in amr if isinstance(a, dict) and a.get("method") in LINK_METHODS)
    return isinstance(newest, (int, float)) and time.time() - newest < LINK_MAX_AGE


async def mark_verified(access_token: str, user_id: str) -> None:
    """This session passed a code or an emailed link: the database lets it in."""
    sid = session_id(access_token)
    if sid:
        await db.rpc("mark_session_verified", {"p_session_id": sid, "p_user_id": user_id}, admin=True)


async def finish(user_id: str, email: str) -> dict:
    """The right code was typed: a new signed-in session, marked verified."""
    session = await db.admin_session_for(email)
    await mark_verified(session["access_token"], user_id)
    return session
