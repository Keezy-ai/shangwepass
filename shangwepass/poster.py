"""A printable QR poster for an event's ticket link: organizers put it on flyers and at the venue."""
import io
import textwrap

import qrcode
from PIL import Image, ImageDraw, ImageFont

FLAME = (242, 84, 45)
INK = (29, 29, 29)
MUTED = (107, 107, 107)
W, H = 1200, 1600


def _font(size: int):
    try:
        return ImageFont.load_default(size=size)
    except (TypeError, OSError):  # very old Pillow or no FreeType: small bitmap font
        return ImageFont.load_default()


def _center(draw: ImageDraw.ImageDraw, y: int, text: str, font, fill) -> int:
    box = draw.textbbox((0, 0), text, font=font)
    draw.text(((W - (box[2] - box[0])) // 2, y), text, font=font, fill=fill)
    return y + (box[3] - box[1])


def qr_image(url: str, size: int) -> Image.Image:
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=2, box_size=10)
    qr.add_data(url)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB").resize((size, size), Image.NEAREST)


def make(url: str, title: str, when: str, place: str) -> bytes:
    """PNG: event title, date and place, a big QR code and the link written out."""
    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, 24), fill=FLAME)

    y = 90
    y = _center(d, y, "SCAN TO GET TICKETS", _font(40), FLAME) + 40
    title_font = _font(76 if len(title) <= 22 else 60)
    for line in textwrap.wrap(title, 24 if len(title) <= 22 else 30)[:3]:
        y = _center(d, y, line, title_font, INK) + 18
    y += 12
    for line in (when, place):
        if line:
            y = _center(d, y, line[:60], _font(38), MUTED) + 14

    size = min(820, H - y - 260)
    img.paste(qr_image(url, size), ((W - size) // 2, y + 30))
    y += 30 + size + 40

    link = url.removeprefix("https://")
    _center(d, y, link, _font(36 if len(link) <= 48 else 28), INK)
    _center(d, H - 110, "Pay with M-Pesa · ShangwePass", _font(34), MUTED)
    d.rectangle((0, H - 24, W, H), fill=FLAME)

    out = io.BytesIO()
    img.save(out, "PNG", optimize=True)
    return out.getvalue()
