"""Thin async client for Supabase's REST (PostgREST) and Auth APIs.

Requests made with a user's access token run under that user's row-level security
policies; requests without one run as the anonymous role. Only payment confirmation
uses the secret key.
"""
from typing import Any

import httpx

from .config import settings


class DBError(Exception):
    def __init__(self, message: str, code: str | None = None, status: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


_client: httpx.AsyncClient | None = None


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(base_url=settings.supabase_url, timeout=20)
    return _client


def _headers(token: str | None = None, admin: bool = False) -> dict[str, str]:
    if admin:
        if not settings.supabase_secret_key:
            raise DBError("SUPABASE_SECRET_KEY is not set", status=500)
        key = settings.supabase_secret_key
        h = {"apikey": key}
        # Legacy service_role keys are JWTs and go in Authorization too.
        if key.startswith("eyJ"):
            h["Authorization"] = f"Bearer {key}"
        return h
    h = {"apikey": settings.supabase_publishable_key}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _raise(res: httpx.Response) -> None:
    if res.is_success:
        return
    try:
        body = res.json()
    except ValueError:
        body = {}
    raise DBError(
        body.get("message") or body.get("msg") or body.get("error_description") or res.text or "Request failed",
        code=body.get("code") or body.get("error_code"),
        status=res.status_code,
    )


async def rpc(fn: str, args: dict[str, Any], token: str | None = None, admin: bool = False) -> Any:
    res = await client().post(f"/rest/v1/rpc/{fn}", json=args, headers=_headers(token, admin))
    _raise(res)
    return res.json() if res.content else None


async def select(table: str, params: dict[str, str], token: str | None = None,
                 admin: bool = False, count: bool = False) -> tuple[list[dict], int | None]:
    h = _headers(token, admin)
    if count:
        h["Prefer"] = "count=exact"
    res = await client().get(f"/rest/v1/{table}", params=params, headers=h)
    _raise(res)
    total = None
    if count and "content-range" in res.headers:
        total = int(res.headers["content-range"].split("/")[-1] or 0)
    return res.json(), total


async def select_one(table: str, params: dict[str, str], token: str | None = None,
                     admin: bool = False) -> dict | None:
    rows, _ = await select(table, {**params, "limit": "1"}, token, admin)
    return rows[0] if rows else None


async def count(table: str, params: dict[str, str], token: str | None = None) -> int:
    rows, total = await select(table, {**params, "select": "id", "limit": "1"}, token, count=True)
    return total or 0


async def insert(table: str, row: dict, token: str) -> dict:
    h = {**_headers(token), "Prefer": "return=representation"}
    res = await client().post(f"/rest/v1/{table}", json=row, headers=h)
    _raise(res)
    return res.json()[0]


async def update(table: str, match: dict[str, str], values: dict, token: str) -> list[dict]:
    h = {**_headers(token), "Prefer": "return=representation"}
    res = await client().patch(f"/rest/v1/{table}", params=match, json=values, headers=h)
    _raise(res)
    return res.json()


async def delete(table: str, match: dict[str, str], token: str) -> list[dict]:
    h = {**_headers(token), "Prefer": "return=representation"}
    res = await client().delete(f"/rest/v1/{table}", params=match, headers=h)
    _raise(res)
    return res.json()


# ---------- Auth ----------

async def sign_in(email: str, password: str) -> dict:
    res = await client().post("/auth/v1/token", params={"grant_type": "password"},
                              json={"email": email, "password": password}, headers=_headers())
    _raise(res)
    return res.json()


async def sign_up(email: str, password: str, redirect_to: str) -> dict:
    res = await client().post("/auth/v1/signup", params={"redirect_to": redirect_to},
                              json={"email": email, "password": password}, headers=_headers())
    _raise(res)
    return res.json()


async def resend_confirmation(email: str, redirect_to: str) -> None:
    res = await client().post("/auth/v1/resend", params={"redirect_to": redirect_to},
                              json={"type": "signup", "email": email}, headers=_headers())
    _raise(res)


async def send_password_reset(email: str, redirect_to: str) -> None:
    res = await client().post("/auth/v1/recover", params={"redirect_to": redirect_to},
                              json={"email": email}, headers=_headers())
    _raise(res)


async def set_password(access_token: str, password: str) -> None:
    res = await client().put("/auth/v1/user", json={"password": password}, headers=_headers(access_token))
    _raise(res)


async def refresh(refresh_token: str) -> dict:
    res = await client().post("/auth/v1/token", params={"grant_type": "refresh_token"},
                              json={"refresh_token": refresh_token}, headers=_headers())
    _raise(res)
    return res.json()


async def get_user(access_token: str) -> dict | None:
    res = await client().get("/auth/v1/user", headers=_headers(access_token))
    return res.json() if res.is_success else None


async def sign_out(access_token: str) -> None:
    await client().post("/auth/v1/logout", headers=_headers(access_token))
