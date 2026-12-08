"""Entry point: `uvicorn main:app` locally, or deploy as-is to Vercel / Render."""
from shangwepass.main import app

__all__ = ["app"]
