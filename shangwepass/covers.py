"""Event cover images: check the upload, strip metadata, resize, store in Supabase Storage.

Uploads go to the public 'covers' bucket (supabase/covers.sql) from the server with the secret
key, so the bucket needs no storage policies for browsers.
"""
import io
import secrets
import warnings

from PIL import Image, ImageOps, UnidentifiedImageError

from . import db
from .config import settings

BUCKET = "covers"
MAX_BYTES = 4 * 1024 * 1024      # Vercel rejects request bodies over 4.5 MB
MAX_WIDTH = 1600
MAX_PIXELS = 40_000_000           # refuse "decompression bombs" before decoding them
Image.MAX_IMAGE_PIXELS = MAX_PIXELS


class CoverError(Exception):
    """A problem with the uploaded file, worded for the organizer."""


def sniff(data: bytes) -> str | None:
    """The real image type from the file's first bytes: 'JPEG', 'PNG', 'WEBP' or None."""
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def process(data: bytes) -> bytes:
    """Validated, re-encoded JPEG: no EXIF/GPS, at most MAX_WIDTH pixels wide."""
    if not data:
        raise CoverError("Choose an image file.")
    if len(data) > MAX_BYTES:
        raise CoverError("The image is too big. Use one under 4 MB.")
    kind = sniff(data)
    if not kind:
        raise CoverError("Upload a JPEG, PNG or WebP image.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(data))
            if img.format != kind:
                raise CoverError("Upload a JPEG, PNG or WebP image.")
            w, h = img.size
            if w < 200 or h < 100:
                raise CoverError("The image is too small. Use one at least 200 pixels wide.")
            if w * h > MAX_PIXELS:
                raise CoverError("The image has too many pixels. Use one under 40 megapixels.")
            if kind == "JPEG":
                img.draft("RGB", (MAX_WIDTH, MAX_WIDTH))  # decode big JPEGs at a smaller size
            img = ImageOps.exif_transpose(img)            # keep the photo the right way up
            img.load()
    except CoverError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, Image.DecompressionBombWarning, OSError,
            ValueError, SyntaxError):
        raise CoverError("That image couldn't be read. Try another JPEG, PNG or WebP file.")
    if img.mode in ("RGBA", "LA", "PA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.getchannel("A"))
        img = bg
    else:
        img = img.convert("RGB")
    if img.width > MAX_WIDTH:
        img = img.resize((MAX_WIDTH, max(1, round(img.height * MAX_WIDTH / img.width))), Image.LANCZOS)
    out = io.BytesIO()
    img.save(out, "JPEG", quality=82, optimize=True, progressive=True)  # writes no EXIF
    return out.getvalue()


def _storage_headers() -> dict[str, str]:
    h = db._headers(admin=True)
    h["Authorization"] = f"Bearer {settings.supabase_secret_key}"  # same value as apikey: accepted by Supabase
    return h


def public_prefix(event_id: str) -> str:
    return f"{settings.supabase_url}/storage/v1/object/public/{BUCKET}/{event_id}/"


async def upload(event_id: str, jpeg: bytes) -> str:
    """Stores the image and returns its public URL."""
    path = f"{event_id}/{secrets.token_urlsafe(12)}.jpg"
    res = await db.client().post(
        f"/storage/v1/object/{BUCKET}/{path}", content=jpeg,
        headers={**_storage_headers(), "Content-Type": "image/jpeg",
                 "cache-control": "max-age=31536000", "x-upsert": "false"})
    db._raise(res)
    return public_prefix(event_id) + path.split("/", 1)[1]


async def delete(event_id: str, url: str | None) -> None:
    """Best effort: removes a cover this site stored for the event. Other links are left alone."""
    prefix = public_prefix(event_id)
    if not url or not url.startswith(prefix):
        return
    name = url[len(prefix):]
    if not name or "/" in name or ".." in name:
        return
    try:
        await db.client().delete(f"/storage/v1/object/{BUCKET}/{event_id}/{name}", headers=_storage_headers())
    except Exception:  # noqa: BLE001 - a leftover file is harmless
        pass
