-- Moving QR codes and ticket transfers. Run after schema.sql, staff.sql and promo.sql.
--
-- Moving QR: every ticket has a secret key. The ticket page draws a new QR every 30 seconds:
--   <code>.<counter>.<sig>   counter = floor(unix time / 30), sig = first 10 hex of HMAC-SHA256(key, "<code>.<counter>")
-- check_in_ticket only accepts a QR from the last ~2 minutes, so screenshots and forwarded
-- photos of a ticket stop working. A typed ticket code is still accepted (for printed tickets
-- or a broken phone) but the scanner then asks staff to check the holder's ID.
--
-- Transfer: the holder sends a ticket to someone else. The old ticket stops working at once and
-- a new one (new code, new key, its own private link) is made for the new holder.

alter table public.tickets
  add column if not exists qr_secret bytea not null default extensions.gen_random_bytes(16),
  add column if not exists access_token uuid,        -- set only on tickets received by transfer
  add column if not exists holder_phone text,
  add column if not exists transferred_at timestamptz, -- set on the old ticket when it is sent on
  add column if not exists transferred_from uuid references public.tickets(id),
  add column if not exists transfer_count integer not null default 0;
create unique index if not exists tickets_access_token_key on public.tickets (access_token) where access_token is not null;
create index if not exists tickets_transferred_from_idx on public.tickets (transferred_from);

-- Keys and private links are never readable through the API, only through the functions below.
revoke select on public.tickets from anon, authenticated;
grant select (id, code, order_id, event_id, ticket_type_id, holder_name, holder_phone, checked_in_at,
              checked_in_by, created_at, transferred_at, transferred_from)
  on public.tickets to authenticated;

create or replace function public.new_ticket_code() returns text
language sql volatile security definer set search_path = '' as $$
  select 'SP-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 6)) || '-'
               || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 6));
$$;
revoke execute on function public.new_ticket_code() from public, anon, authenticated;

-- The buyer's order page: tickets they still hold carry their QR key; sent-on tickets say who has them.
create or replace function public.get_order(p_order_id uuid, p_access_token uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'id', o.id, 'status', o.status, 'total_kes', o.total_kes,
    'discount_kes', o.discount_kes,
    'promo_code', (select p.code from public.promo_codes p where p.id = o.promo_code_id),
    'buyer_name', o.buyer_name, 'buyer_email', o.buyer_email,
    'buyer_phone', '+' || left(o.buyer_phone, 6) || '***' || right(o.buyer_phone, 3),
    'created_at', o.created_at, 'expires_at', o.expires_at, 'paid_at', o.paid_at,
    'mpesa_receipt', o.mpesa_receipt, 'failure_reason', o.failure_reason,
    'sms_sent_at', case when o.sms_error is null then o.sms_sent_at end,
    'event', jsonb_build_object('title', e.title, 'slug', e.slug, 'venue', e.venue, 'city', e.city,
                                'starts_at', e.starts_at, 'ends_at', e.ends_at, 'status', e.status),
    'items', (select coalesce(jsonb_agg(jsonb_build_object('name', tt.name, 'quantity', oi.quantity,
                       'unit_price_kes', oi.unit_price_kes) order by tt.sort_order), '[]')
              from public.order_items oi join public.ticket_types tt on tt.id = oi.ticket_type_id
              where oi.order_id = o.id),
    'tickets', (select coalesce(jsonb_agg(jsonb_build_object('code', t.code, 'type', tt.name,
                       'holder_name', t.holder_name, 'checked_in_at', t.checked_in_at,
                       'transferred_at', t.transferred_at,
                       'transferred_to', (select c.holder_name from public.tickets c where c.transferred_from = t.id),
                       'qr_key', case when t.transferred_at is null and t.checked_in_at is null
                                      then encode(t.qr_secret, 'hex') end)
                       order by tt.sort_order, t.created_at, t.code), '[]')
                from public.tickets t join public.ticket_types tt on tt.id = t.ticket_type_id
                where t.order_id = o.id and t.transferred_from is null and o.status = 'paid'))
  from public.orders o join public.events e on e.id = o.event_id
  where o.id = p_order_id and o.access_token = p_access_token;
$$;

-- The page of a ticket received by transfer (its link is /ticket/<id>?t=<access_token>).
create or replace function public.get_ticket(p_ticket_id uuid, p_access_token uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'id', t.id, 'code', t.code, 'type', tt.name, 'holder_name', t.holder_name,
    'checked_in_at', t.checked_in_at, 'transferred_at', t.transferred_at,
    'transferred_to', (select c.holder_name from public.tickets c where c.transferred_from = t.id),
    'qr_key', case when t.transferred_at is null and t.checked_in_at is null then encode(t.qr_secret, 'hex') end,
    'event', jsonb_build_object('title', e.title, 'slug', e.slug, 'venue', e.venue, 'city', e.city,
                                'starts_at', e.starts_at, 'ends_at', e.ends_at, 'status', e.status))
  from public.tickets t
  join public.ticket_types tt on tt.id = t.ticket_type_id
  join public.orders o on o.id = t.order_id and o.status = 'paid'
  join public.events e on e.id = t.event_id
  where t.id = p_ticket_id and t.access_token = p_access_token;
$$;

-- Send a ticket on. p_token is the order's link token (for tickets the buyer still holds) or the
-- ticket's own token (for a ticket received by transfer). Sending to yourself gives a fresh
-- link only you know, so someone who sold you a ticket can't keep a working copy.
create or replace function public.transfer_ticket(p_code text, p_token uuid, p_name text, p_phone text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare t record; v_id uuid; v_code text; v_token uuid := gen_random_uuid(); v_name text := btrim(coalesce(p_name, ''));
begin
  if length(v_name) < 2 or length(v_name) > 120 then raise exception 'TRANSFER_NAME'; end if;
  if coalesce(p_phone, '') !~ '^254[17][0-9]{8}$' then raise exception 'TRANSFER_PHONE'; end if;
  select tk.id, tk.order_id, tk.event_id, tk.ticket_type_id, tk.access_token, tk.transferred_from,
         tk.transferred_at, tk.checked_in_at, tk.transfer_count, tk.holder_name,
         o.access_token as order_token, o.status as order_status, e.status as event_status,
         coalesce(e.ends_at, e.starts_at + interval '12 hours') as ends_at
    into t
    from public.tickets tk
    join public.orders o on o.id = tk.order_id
    join public.events e on e.id = tk.event_id
    where tk.code = upper(btrim(coalesce(p_code, ''))) for update of tk;
  -- coalesce: original tickets have no access_token (NULL), and NULL must never count as a match.
  if p_token is null or not found or t.order_status <> 'paid'
     or not coalesce((t.transferred_from is null and t.order_token = p_token) or t.access_token = p_token, false) then
    raise exception 'TICKET_NOT_FOUND';
  end if;
  if t.transferred_at is not null then raise exception 'TICKET_ALREADY_SENT'; end if;
  if t.checked_in_at is not null then raise exception 'TICKET_USED'; end if;
  if t.event_status = 'cancelled' or t.ends_at < now() then raise exception 'TRANSFER_CLOSED'; end if;
  if t.transfer_count >= 5 then raise exception 'TRANSFER_LIMIT'; end if;
  loop
    v_code := public.new_ticket_code();
    exit when not exists (select 1 from public.tickets where code = v_code);
  end loop;
  insert into public.tickets (code, order_id, event_id, ticket_type_id, holder_name, holder_phone,
                              access_token, transferred_from, transfer_count)
    values (v_code, t.order_id, t.event_id, t.ticket_type_id, v_name, p_phone, v_token, t.id, t.transfer_count + 1)
    returning id into v_id;
  update public.tickets set transferred_at = now() where id = t.id;
  return jsonb_build_object('id', v_id, 'token', v_token, 'code', v_code, 'from_name', t.holder_name);
end $$;

-- Gate check-in: a live QR (code.counter.sig) or a typed code.
create or replace function public.check_in_ticket(p_event_id uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare rec record; v_in text := upper(btrim(coalesce(p_code, ''))); v_code text := v_in;
        v_parts text[]; v_live boolean := false; v_counter bigint;
        v_now bigint := floor(extract(epoch from now()) / 30);
begin
  if not exists (select 1 from public.events e where e.id = p_event_id
                 and (e.organizer_id = auth.uid()
                      or exists (select 1 from public.event_staff s where s.event_id = e.id and s.user_id = auth.uid()))) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  if v_in ~ '^SP-[0-9A-F]{6}-[0-9A-F]{6}\.[0-9]{1,12}\.[0-9A-F]{10}$' then
    v_parts := string_to_array(v_in, '.');
    v_code := v_parts[1]; v_counter := v_parts[2]::bigint; v_live := true;
  end if;
  select tk.id, tk.code, tk.event_id, tk.holder_name, tk.checked_in_at, tk.transferred_at, tk.qr_secret,
         tt.name as type_name into rec
    from public.tickets tk
    join public.ticket_types tt on tt.id = tk.ticket_type_id
    join public.orders o on o.id = tk.order_id
    where tk.code = v_code and o.status = 'paid' for update of tk;
  if not found then return jsonb_build_object('result', 'not_found', 'code', v_code); end if;
  if v_live and upper(left(encode(extensions.hmac(convert_to(v_code || '.' || v_counter, 'UTF8'),
                                                  rec.qr_secret, 'sha256'), 'hex'), 10)) <> v_parts[3] then
    return jsonb_build_object('result', 'not_found', 'code', v_code);
  end if;
  if rec.event_id <> p_event_id then return jsonb_build_object('result', 'wrong_event', 'code', v_code); end if;
  if rec.transferred_at is not null then
    return jsonb_build_object('result', 'transferred', 'code', rec.code, 'type', rec.type_name);
  end if;
  if v_live and (v_counter < v_now - 4 or v_counter > v_now + 2) then
    return jsonb_build_object('result', 'old_qr', 'code', rec.code, 'type', rec.type_name);
  end if;
  if rec.checked_in_at is not null then
    return jsonb_build_object('result', 'already_checked_in', 'code', rec.code, 'holder_name', rec.holder_name,
                              'type', rec.type_name, 'checked_in_at', rec.checked_in_at, 'typed', not v_live);
  end if;
  update public.tickets set checked_in_at = now(), checked_in_by = auth.uid() where id = rec.id;
  return jsonb_build_object('result', 'ok', 'code', rec.code, 'holder_name', rec.holder_name,
                            'type', rec.type_name, 'typed', not v_live);
end $$;

revoke execute on function public.get_ticket(uuid, uuid), public.transfer_ticket(text, uuid, text, text) from public;
grant execute on function public.get_ticket(uuid, uuid), public.transfer_ticket(text, uuid, text, text) to anon, authenticated;

-- Admin totals: a sent-on ticket and its replacement are one ticket, not two.
do $$
declare def text := pg_get_functiondef('public.admin_overview()'::regprocedure);
begin
  if position('from public.tickets where transferred_at is null)' in def) = 0 then
    execute replace(def, '(select count(*) from public.tickets)',
                         '(select count(*) from public.tickets where transferred_at is null)');
  end if;
end $$;
