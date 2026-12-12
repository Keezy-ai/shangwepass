"""ShangwePass: event ticketing with M-Pesa."""
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from urllib.parse import quote

from . import db
from .routes import admin, organizer, public
from .web import LoginRequired, SessionMiddleware, render

logging.basicConfig(level=logging.INFO)

app = FastAPI(title="ShangwePass", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware)
app.include_router(public.router)
app.include_router(organizer.router)
app.include_router(admin.router)

# Locally, serve /static from public/static. On Vercel that folder is served by the CDN
# and isn't bundled with the function, so it may not exist here.
static_dir = Path(__file__).parent.parent / "public" / "static"
if static_dir.is_dir():
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.exception_handler(LoginRequired)
async def to_login(request: Request, exc: LoginRequired):
    return RedirectResponse(f"/login?next={quote(exc.next_path)}", status_code=303)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/") or request.headers.get("content-type") == "application/json":
        from fastapi.responses import JSONResponse
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
    if not hasattr(request.state, "csrf"):
        request.state.csrf = ""
    title = {404: "Page not found", 403: "No access"}.get(exc.status_code, "Something went wrong")
    detail = "That page doesn't exist or the link is wrong." if exc.status_code == 404 else exc.detail
    return render(request, "error.html", exc.status_code, title=title, detail=detail)


@app.exception_handler(db.DBError)
async def db_error(request: Request, exc: db.DBError):
    if "SESSION_NOT_VERIFIED" in exc.message:  # signed in before email codes started: sign in again
        from .web import clear_session
        res = RedirectResponse(f"/login?next={quote(request.url.path)}", status_code=303)
        clear_session(res)
        return res
    logging.getLogger("shangwepass").error("Database error on %s: %s", request.url.path, exc.message)
    if not hasattr(request.state, "csrf"):
        request.state.csrf = ""
    return render(request, "error.html", 500, title="Something went wrong",
                  detail="We couldn't load this page. Please try again in a moment.")


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    """Anything unplanned: log it and show the normal error page, never a bare server error."""
    logging.getLogger("shangwepass").exception("Unexpected error on %s", request.url.path)
    if request.url.path.startswith("/api/"):
        from fastapi.responses import JSONResponse
        return JSONResponse({"error": "Something went wrong"}, status_code=500)
    if not hasattr(request.state, "csrf"):
        request.state.csrf = ""
    return render(request, "error.html", 500, title="Something went wrong",
                  detail="We couldn't load this page. Please try again in a moment.")
