"""Safaricom Daraja: STK push (the "enter your M-Pesa PIN" prompt) and status queries."""
import base64
import time
from datetime import datetime
from urllib.parse import quote

import httpx

from .config import settings
from .fmt import NAIROBI


class MpesaError(Exception):
    pass


def _base() -> str:
    return "https://api.safaricom.co.ke" if settings.mode == "production" else "https://sandbox.safaricom.co.ke"


def _require(name: str, value: str) -> str:
    if not value:
        raise MpesaError(f"{name} is not set")
    return value


def _timestamp() -> str:
    return datetime.now(NAIROBI).strftime("%Y%m%d%H%M%S")


def _password(ts: str) -> str:
    raw = _require("MPESA_SHORTCODE", settings.stk_shortcode) + _require("MPESA_PASSKEY", settings.mpesa_passkey) + ts
    return base64.b64encode(raw.encode()).decode()


_token: tuple[str, float] | None = None


async def _access_token(client: httpx.AsyncClient) -> str:
    global _token
    if _token and _token[1] > time.time():
        return _token[0]
    res = await client.get(
        f"{_base()}/oauth/v1/generate",
        params={"grant_type": "client_credentials"},
        auth=(_require("MPESA_CONSUMER_KEY", settings.mpesa_consumer_key),
              _require("MPESA_CONSUMER_SECRET", settings.mpesa_consumer_secret)),
    )
    if not res.is_success:
        try:
            detail = res.json().get("errorMessage") or res.text[:200]
        except ValueError:
            detail = res.text[:200]
        def shape(v: str) -> str:  # length and character kinds only, never the value
            return f"{len(v)} chars, {'letters/digits only' if v.isalnum() else 'has other characters'}"
        # (the slower sandbox-vs-live diagnosis runs only from the admin "Check M-Pesa keys" button)
        raise MpesaError(f"M-Pesa sign-in failed ({res.status_code}): {detail or 'no details'} "
                         f"[key: {shape(settings.mpesa_consumer_key)}; secret: {shape(settings.mpesa_consumer_secret)}; "
                         f"site mode: {settings.mode}]")
    body = res.json()
    _token = (body["access_token"], time.time() + int(body.get("expires_in", 3599)) - 60)
    return _token[0]


async def which_environment() -> str:
    """Tries the saved consumer key/secret on Safaricom's test and live systems.
    Returns "missing", "sandbox", "live", "both" or "none". Never exposes the keys."""
    key, secret = settings.mpesa_consumer_key, settings.mpesa_consumer_secret
    if not key or not secret:
        return "missing"
    ok = {}
    async with httpx.AsyncClient(timeout=20) as client:
        for name, base in (("sandbox", "https://sandbox.safaricom.co.ke"), ("live", "https://api.safaricom.co.ke")):
            try:
                res = await client.get(f"{base}/oauth/v1/generate", params={"grant_type": "client_credentials"},
                                       auth=(key, secret))
                ok[name] = res.is_success and "access_token" in res.text
            except httpx.HTTPError:
                ok[name] = False
    if ok["sandbox"] and ok["live"]:
        return "both"
    return "sandbox" if ok["sandbox"] else "live" if ok["live"] else "none"


def callback_url() -> str:
    secret = _require("MPESA_CALLBACK_SECRET", settings.mpesa_callback_secret)
    return f"{settings.app_url}/api/mpesa/callback?secret={quote(secret)}"


async def stk_push(phone: str, amount: int, reference: str, description: str) -> str:
    """Sends the payment prompt to the buyer's phone. Returns the CheckoutRequestID.
    Network trouble or an odd reply always comes back as MpesaError, never as a crash."""
    try:
        return await _stk_push(phone, amount, reference, description)
    except MpesaError:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
        raise MpesaError(f"M-Pesa unreachable or gave an odd reply: {type(e).__name__}") from None


async def _stk_push(phone: str, amount: int, reference: str, description: str) -> str:
    ts = _timestamp()
    async with httpx.AsyncClient(timeout=30) as client:
        res = await client.post(
            f"{_base()}/mpesa/stkpush/v1/processrequest",
            headers={"Authorization": f"Bearer {await _access_token(client)}"},
            json={
                "BusinessShortCode": settings.stk_shortcode,
                "Password": _password(ts),
                "Timestamp": ts,
                "TransactionType": settings.stk_transaction_type,
                "Amount": int(amount),
                "PartyA": phone,
                "PartyB": settings.stk_party_b,
                "PhoneNumber": phone,
                "CallBackURL": callback_url(),
                "AccountReference": reference[:12],
                "TransactionDesc": description[:13],
            },
        )
    try:
        body = res.json()
    except ValueError:
        body = {}
    if not res.is_success or body.get("ResponseCode") != "0" or not body.get("CheckoutRequestID"):
        raise MpesaError(body.get("errorMessage") or body.get("CustomerMessage") or f"M-Pesa request failed ({res.status_code})")
    return body["CheckoutRequestID"]


async def stk_query(checkout_request_id: str) -> tuple[str, str | None]:
    """Asks Safaricom for the result. Returns ("paid" | "failed" | "pending", reason)."""
    ts = _timestamp()
    async with httpx.AsyncClient(timeout=30) as client:
        res = await client.post(
            f"{_base()}/mpesa/stkpushquery/v1/query",
            headers={"Authorization": f"Bearer {await _access_token(client)}"},
            json={"BusinessShortCode": settings.stk_shortcode, "Password": _password(ts),
                  "Timestamp": ts, "CheckoutRequestID": checkout_request_id},
        )
    try:
        body = res.json()
    except ValueError:
        return "pending", None
    code = body.get("ResultCode")
    if code is None or str(code) == "4999":  # still waiting for the customer
        return "pending", None
    if str(code) == "0":
        return "paid", None
    return "failed", body.get("ResultDesc")
