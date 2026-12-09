# ShangwePass

Event ticketing for Kenya: organizers sell tickets, buyers pay with M-Pesa and get QR-code tickets,
and staff scan them at the door. Built with FastAPI + Jinja2 on Supabase (Postgres + Auth).

## Run it locally

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # Windows: copy .env.example .env
# edit .env: paste your Supabase secret key after SUPABASE_SECRET_KEY=
uvicorn main:app --reload
```

Open http://localhost:8000. With `PAYMENTS_MODE=mock`, the order page shows a "Simulate payment"
button, so you can test everything before you have M-Pesa keys.

## How it fits together

| Path | What it does |
|---|---|
| `main.py` | Entry point (`uvicorn main:app`, Vercel, Render) |
| `shangwepass/routes/public.py` | Event list, event page, checkout, order/ticket page, M-Pesa callback |
| `shangwepass/routes/organizer.py` | Sign in, dashboard, events, ticket types, check-in, CSV export |
| `shangwepass/payments.py`, `mpesa.py` | M-Pesa STK push, status queries, test mode |
| `shangwepass/db.py` | Small async client for Supabase REST and Auth |
| `shangwepass/templates/` | HTML pages |
| `public/static/` | CSS, app icons and the QR scanner library (jsQR) |
| `shangwepass/templates/sw.js` | Service worker (served at `/sw.js`): installable app, offline page, never caches private pages |
| `supabase/schema.sql` | Database tables, access rules and order functions |
| `supabase/sales.sql` | Organizer sales numbers (paid tickets and money, today and this week) |
| `supabase/approval.sql` | Event approval: new events go on sale only after an admin approves them |
| `supabase/admin.sql` | Platform admin page (`/admin`): who is an admin, and the admin-only functions |
| `shangwepass/sms.py`, `supabase/sms.sql` | Ticket SMS (Africa's Talking): the ticket link, at most once per paid order |
| `supabase/shortlinks.sql` | Short ticket links (`/t/<code>`) so the ticket SMS fits in one 160-character message. Run after `sms.sql` |
| `supabase/categories.sql` | Event categories (music, comedy, sports…): the list lives in `shangwepass/fmt.py` (`CATEGORIES`) |
| `shangwepass/covers.py`, `supabase/covers.sql` | Cover image uploads: checked, stripped of photo metadata, resized and stored in the public `covers` Storage bucket |
| `supabase/verification.sql` | Organizer identity check (name, ID/passport, phone): payouts only go to verified organizers. Run after `payouts.sql` |

The money logic lives in the database (`supabase/schema.sql`). Ticket prices are always read from the
database, stock is reserved so tickets can't be oversold, unpaid orders release their seats after
15 minutes, and only the server (with the secret key) can mark an order as paid.

## Payments

| `PAYMENTS_MODE` | Behaviour |
|---|---|
| `mock` | No M-Pesa. "Simulate payment" button on the order page. Testing only. |
| `sandbox` | Safaricom Daraja sandbox (shortcode 174379). |
| `production` | Live M-Pesa. Needs your Paybill/Till and live Daraja keys. |

### Till number (Buy Goods)

Daraja's sandbox only has the test paybill `174379`, so test there with `CustomerPayBillOnline`.
For live payments to a Till, set `MPESA_TRANSACTION_TYPE=CustomerBuyGoodsOnline`,
`MPESA_SHORTCODE` to the Store (head office) number, `MPESA_PARTY_B` to the Till number, and the live
consumer key, secret and passkey Safaricom issues for that store. The admin page shows which are missing.

Safaricom sends results to `APP_URL/api/mpesa/callback?secret=MPESA_CALLBACK_SECRET`, so `APP_URL`
must be your public https address. If a callback is lost, the order page asks Safaricom directly.

## Ticket SMS

When an order is paid, the buyer gets one SMS with the event, the number of tickets and a link to
their tickets. Set `AT_USERNAME`, `AT_API_KEY` (and optionally `AT_SENDER_ID`) from Africa's Talking,
and `SMS_MODE` (`off`, `mock`, `sandbox` or `live`). Without an API key, SMS is off (logged only when
running locally). The link is a short `APP_URL/t/<code>` address (`supabase/shortlinks.sql`), so the
message always fits in one SMS (160 characters). The database records each send, so a payment confirmed twice still sends one SMS;
admins can resend from the Orders tab (at most once a minute per order).

## Setting up a new Supabase project

1. SQL Editor: paste and run `supabase/schema.sql`, then `supabase/admin.sql`, `supabase/sales.sql`, `supabase/security.sql`, `supabase/approval.sql`, `supabase/sms.sql`, `supabase/lookup.sql`, `supabase/shortlinks.sql`, `supabase/promo.sql`, `supabase/categories.sql` and `supabase/covers.sql`.
   To make an account an admin, run the `insert into public.platform_admins` line at the top of `admin.sql`.
2. Project Settings → Data API: expose the `public` schema.
3. Authentication → URL Configuration: set Site URL to your `APP_URL`.

## Deploy (Vercel)

Import this repo in Vercel, add the variables from `.env.example` with your real values, and deploy.

Never commit `.env` or the Supabase secret key.
