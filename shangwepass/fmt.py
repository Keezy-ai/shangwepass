"""Formatting and parsing helpers (money, Nairobi dates, phone numbers, errors)."""
import re
import unicodedata
from datetime import datetime, timedelta, timezone

# Kenya is UTC+3 all year (no daylight saving).
NAIROBI = timezone(timedelta(hours=3), "EAT")

# Event categories: slug -> label. The slugs must match the check in supabase/categories.sql.
CATEGORIES = {
    "music": "Music",
    "nightlife": "Parties & Nightlife",
    "comedy": "Comedy",
    "arts": "Arts & Culture",
    "sports": "Sports",
    "festival": "Festivals",
    "faith": "Church & Gospel",
    "business": "Business & Conferences",
    "food": "Food & Drink",
    "family": "Kids & Family",
    "other": "Other",
}


def category_label(slug: str | None) -> str:
    return CATEGORIES.get(slug or "", "")


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def kes(amount: int | None) -> str:
    if not amount:
        return "Free"
    return f"KES {amount:,}"


def money(amount: int | None) -> str:
    return f"KES {amount or 0:,}"


def pct(value) -> str:
    """5 / 5.0 / "5.00" -> "5"; 2.5 -> "2.5"."""
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return str(value or "")


def event_date(value: str | None, with_time: bool = True) -> str:
    d = parse_dt(value)
    if not d:
        return ""
    d = d.astimezone(NAIROBI)
    s = f"{d:%a} {d.day} {d:%b %Y}"
    if with_time:
        hour = d.hour % 12 or 12
        s += f", {hour}:{d:%M} {'pm' if d.hour >= 12 else 'am'}"
    return s


def time_only(value: str | None) -> str:
    d = parse_dt(value)
    if not d:
        return ""
    d = d.astimezone(NAIROBI)
    return f"{d.hour % 12 or 12}:{d:%M} {'pm' if d.hour >= 12 else 'am'}"


def to_local_input(value: str | None) -> str:
    """ISO timestamp -> value for <input type=datetime-local> in Nairobi time."""
    d = parse_dt(value)
    return d.astimezone(NAIROBI).strftime("%Y-%m-%dT%H:%M") if d else ""


def from_local_input(value: str | None) -> str | None:
    """<input type=datetime-local> value (Nairobi time) -> ISO UTC timestamp."""
    if not value:
        return None
    try:
        d = datetime.strptime(value[:16], "%Y-%m-%dT%H:%M").replace(tzinfo=NAIROBI)
    except ValueError:
        return None
    return d.astimezone(timezone.utc).isoformat()


def normalize_phone(value: str) -> str | None:
    """0712 345 678 / +254712345678 / 712345678 -> 254712345678, or None if invalid."""
    p = re.sub(r"\D", "", value or "")
    if p.startswith("0") and len(p) == 10:
        p = "254" + p[1:]
    elif p[:1] in ("7", "1") and len(p) == 9:
        p = "254" + p
    return p if re.fullmatch(r"254[17]\d{8}", p) else None


def slugify(value: str) -> str:
    s = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", s).strip("-")[:60]


_ERRORS = {
    "SESSION_NOT_VERIFIED": "For security, sign in again: we'll email you a code.",
    "PAYMENT_PAUSED": "Too many M-Pesa payments from this number failed or were cancelled in the last hour. "
                      "Please wait an hour, then try again.",
    "TRANSFER_NAME": "Enter the full name of the person you're sending the ticket to.",
    "TRANSFER_PHONE": "Enter a valid Kenyan phone number, like 0712 345 678.",
    "TICKET_NOT_FOUND": "We couldn't find that ticket. Open your ticket page again and retry.",
    "TICKET_ALREADY_SENT": "This ticket has already been sent to someone else.",
    "TICKET_USED": "This ticket was already used at the entrance, so it can't be sent.",
    "TRANSFER_CLOSED": "Tickets for this event can no longer be sent on.",
    "TRANSFER_LIMIT": "This ticket has been sent on too many times. Contact the organizer for help.",
    "EVENT_NOT_ON_SALE": "Tickets for this event are not on sale.",
    "EVENT_OVER": "This event has already ended.",
    "NO_TICKETS_SELECTED": "Choose at least one ticket.",
    "TOO_MANY_PENDING_ORDERS": "This phone number has unpaid orders waiting. "
    "Complete them or wait 15 minutes for them to expire.",
    "BAD_QUANTITY": "Invalid ticket quantity.",
    "UNKNOWN_TICKET_TYPE": "One of the ticket types no longer exists. Refresh the page.",
    "TOO_MANY_TICKETS": "You can buy at most 50 tickets in one order.",
    "STAFF_NO_ACCOUNT": "No ShangwePass account uses that email. Ask them to create one (Sell tickets → Create account), then add them again.",
    "STAFF_IS_YOU": "That's your own account. You can already scan this event.",
    "NOT_YOUR_EVENT": "You don't have access to scan this event.",
    "BAD_SCAN_TIME": "This saved scan has a wrong time (check the phone's clock) or is more than 4 days old.",
    "TOO_MANY_LOOKUPS": "Too many tries. Wait 10 minutes and try again.",
    "BAD_PAYOUT_PHONE": "Enter a Safaricom number like 0712 345 678.",
    "BAD_PAYOUT_AMOUNT": "Enter an amount above zero.",
    "PAYOUT_REFERENCE_REQUIRED": "Enter the M-Pesa or bank reference for this payout.",
    "NO_SUCH_ORGANIZER": "That organizer doesn't exist.",
    "NOT_ADMIN": "Only ShangwePass admins can do that.",
    "TOO_MANY_ATTEMPTS": "Too many orders from your connection. Wait 10 minutes and try again.",
    "NOT_SIGNED_IN": "Your session expired. Sign in again and try once more.",
    "BAD_LEGAL_NAME": "Enter your full legal name as it appears on your ID or passport.",
    "BAD_ID_NUMBER": "Enter your national ID or passport number: 6 to 12 letters and numbers.",
    "BAD_VERIFICATION_PHONE": "Enter a Kenyan mobile number like 0712 345 678.",
    "ORGANIZER_NOT_VERIFIED": "This organizer isn't verified yet. Verify their identity under Verify before recording a payout.",
    "BAD_DECISION": "Choose Approve or Reject.",
    "VERIFICATION_NOTE_REQUIRED": "Add a note telling the organizer why their details were rejected.",
    "NO_SUCH_VERIFICATION": "That organizer hasn't sent their verification details.",
    "VERIFICATION_CHANGED": "The organizer changed their details while you were reviewing. Check the new details and try again.",
    "PROMO_INVALID": "That promo code isn't valid for this event. Check it, or leave it empty.",
    "PROMO_EXPIRED": "That promo code has expired.",
    "PROMO_USED_UP": "That promo code has been used the maximum number of times.",
    "PROMO_BAD_CODE": "Promo codes are 2 to 20 letters and numbers, with no spaces.",
    "PROMO_BAD_DISCOUNT": "Enter a discount: 1 to 100 percent, or a KES amount above zero.",
    "PROMO_BAD_MAX_USES": "Max uses must be a whole number of at least 1, or empty for unlimited.",
    "PROMO_BAD_EXPIRY": "The expiry must be in the future, or empty for no expiry.",
    "PROMO_CODE_TAKEN": "This event already has a promo code with that name.",
    "PROMO_NOT_FOUND": "That promo code doesn't exist or isn't yours.",
}


def friendly_error(message: str) -> str:
    """Turn a database error code (raised by create_order) into a message for buyers."""
    parts = message.split(":")
    code = parts[0]
    if code == "SOLD_OUT":
        return f"Sorry, {parts[1]} is sold out or has fewer tickets left than you chose."
    if code == "SALES_ENDED":
        return f"Sales for {parts[1]} have ended."
    if code == "BUYER_LIMIT" and len(parts) >= 3:
        left = int(parts[2]) if parts[2].isdigit() else 0
        return (f"Each phone number can get at most {parts[1]} tickets for this event."
                + (f" You can get {left} more." if left else " This number already has that many."))
    if code == "MAX_PER_ORDER":
        return f"You can buy at most {parts[2]} {parts[1]} tickets per order."
    if code in _ERRORS:
        return _ERRORS[code]
    if "buyer_email" in message:
        return "Enter a valid email address."
    if "buyer_name" in message:
        return "Enter your full name."
    return "Something went wrong. Please try again."


def place_of_event(event: dict) -> str:
    """ "Venue, City" with whichever parts are set."""
    return ", ".join(x for x in (event.get("venue"), event.get("city")) if x)


def mask_receipt(receipt: str | None) -> str:
    """Only the last 4 characters: a screenshot of the order page shouldn't be enough for
    "Find my tickets" (the buyer has the full code in their M-Pesa SMS)."""
    r = (receipt or "").strip()
    return ("•" * max(len(r) - 4, 0) + r[-4:]) if r else "—"


def mask_phone(phone: str | None) -> str:
    """0712345678 or 254712345678 -> 07•• ••• 678."""
    digits = "".join(c for c in (phone or "") if c.isdigit() or c == "*")
    if digits.startswith("254"):
        digits = "0" + digits[3:]
    return (digits[:2] + "•• ••• " + digits[-3:]) if len(digits) >= 6 else digits
