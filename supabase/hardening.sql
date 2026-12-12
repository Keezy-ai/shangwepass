-- ============ Security review fixes (December 2026) ============
-- Run after offline.sql. Safe to re-run.

-- ---------- 1. Organizers can't read buyers' private order links ----------
-- The dashboard only needs these columns; access_token, short_code and the M-Pesa request id stay private.
revoke select on public.orders from anon, authenticated;
grant select (id, event_id, buyer_name, buyer_email, buyer_phone, total_kes, status, mpesa_receipt,
              failure_reason, created_at, expires_at, paid_at, discount_kes, promo_code_id)
  on public.orders to authenticated;
-- No API role ever needs these on any table.
do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('revoke truncate, references, trigger on public.%I from anon, authenticated', r.tablename);
  end loop;
end $$;
-- New functions are not callable by everyone unless granted (the per-schema version didn't cover PUBLIC).
alter default privileges revoke execute on functions from public;

-- ---------- 2. Changing an approved event sends it back for review ----------
create or replace function public.rereview_changed_event() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if old.review_status = 'approved'
     and not exists (select 1 from public.platform_admins where user_id = new.organizer_id)
     and (new.title is distinct from old.title or new.description is distinct from old.description
          or new.cover_url is distinct from old.cover_url or new.venue is distinct from old.venue
          or new.city is distinct from old.city or new.starts_at is distinct from old.starts_at
          or new.ends_at is distinct from old.ends_at) then
    new.review_status := 'pending';
    new.review_note := null;
    new.reviewed_at := null;
  end if;
  return new;
end $$;
drop trigger if exists events_rereview on public.events;
create trigger events_rereview before update on public.events
  for each row execute function public.rereview_changed_event();
revoke execute on function public.rereview_changed_event() from public, anon, authenticated;

-- ---------- 3. An admin's "Hide" sticks: republishing needs a new review ----------
create or replace function public.admin_set_event_status(p_event_id uuid, p_status text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if p_status not in ('draft', 'published') then
    raise exception 'Status must be draft or published';
  end if;
  update public.events
     set status = p_status,
         review_status = case when p_status = 'draft' then 'pending' else 'approved' end,
         reviewed_at = now()
   where id = p_event_id and status <> 'cancelled';
  if not found then
    raise exception 'Event not found or cancelled';
  end if;
end $$;

-- ---------- 4. Payouts: cancelled events never become due; "ended" needs an approved event ----------
create or replace function public.event_money(p_organizer uuid default null)
returns table(event_id uuid, organizer_id uuid, title text, starts_at timestamptz, ended boolean,
              gross integer, fee integer, net integer)
language sql stable security definer set search_path = '' as $$
  with rate as (select public.commission_percent() as pct)
  select e.id, e.organizer_id, e.title, e.starts_at,
         e.review_status = 'approved' and coalesce(e.ends_at, e.starts_at + interval '12 hours') < now(),
         g.gross, round(g.gross * rate.pct / 100)::int, g.gross - round(g.gross * rate.pct / 100)::int
  from public.events e
  cross join rate
  cross join lateral (select coalesce(sum(o.total_kes), 0)::int as gross from public.orders o
                      where o.event_id = e.id and o.status = 'paid') g
  where (p_organizer is null or e.organizer_id = p_organizer) and g.gross > 0 and e.status <> 'cancelled';
$$;
-- The same M-Pesa reference can't be recorded twice.
create unique index if not exists payouts_reference_unique on public.payouts (lower(reference))
  where reference is not null and reference <> '';

-- ---------- 5. Payments: every prompt is remembered, resends are limited ----------
create table if not exists public.order_checkouts (
  checkout_request_id text primary key,
  order_id uuid not null references public.orders(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.order_checkouts enable row level security;
revoke all on public.order_checkouts from anon, authenticated;
insert into public.order_checkouts (checkout_request_id, order_id)
  select mpesa_checkout_request_id, id from public.orders where mpesa_checkout_request_id is not null
  on conflict do nothing;

alter table public.orders add column if not exists stk_count integer not null default 0,
                          add column if not exists stk_last_at timestamptz,
                          add column if not exists query_last_at timestamptz;

-- Before each M-Pesa prompt: at most 4 per order, 60 seconds apart (stops prompt spam to a phone).
create or replace function public.claim_payment_prompt(p_order_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare o record;
begin
  select status, stk_count, stk_last_at into o from public.orders where id = p_order_id for update;
  if not found or o.status <> 'pending' then raise exception 'ORDER_NOT_PENDING'; end if;
  if o.stk_count >= 4 then raise exception 'RESEND_LIMIT'; end if;
  if o.stk_last_at > now() - interval '60 seconds' then raise exception 'RESEND_TOO_SOON'; end if;
  update public.orders set stk_count = stk_count + 1, stk_last_at = now() where id = p_order_id;
end $$;

-- Asking Safaricom for a result: at most once every 10 seconds per order.
create or replace function public.claim_stk_query(p_order_id uuid) returns boolean
language sql security definer set search_path = '' as $$
  with u as (update public.orders set query_last_at = now()
             where id = p_order_id and (query_last_at is null or query_last_at < now() - interval '10 seconds')
             returning 1)
  select exists (select 1 from u);
$$;

create or replace function public.attach_checkout_request(p_order_id uuid, p_checkout_request_id text)
returns void language sql security definer set search_path = '' as $$
  insert into public.order_checkouts (checkout_request_id, order_id) values (p_checkout_request_id, p_order_id)
    on conflict do nothing;
  update public.orders set mpesa_checkout_request_id = p_checkout_request_id, failure_reason = null
  where id = p_order_id and status = 'pending';
$$;

-- A payment to an earlier prompt of the same order still counts.
create or replace function public.mark_order_paid(p_checkout_request_id text, p_receipt text, p_amount integer)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare o record; short integer;
begin
  select * into o from public.orders where id = coalesce(
    (select order_id from public.order_checkouts where checkout_request_id = p_checkout_request_id),
    (select id from public.orders where mpesa_checkout_request_id = p_checkout_request_id limit 1))
    for update;
  if not found then return jsonb_build_object('result', 'unknown_request'); end if;
  if o.status = 'paid' then
    if o.mpesa_receipt is null and p_receipt is not null then
      update public.orders set mpesa_receipt = p_receipt where id = o.id;
    end if;
    return jsonb_build_object('result', 'already_paid', 'order_id', o.id);
  end if;
  if o.status not in ('pending', 'expired', 'failed') then
    return jsonb_build_object('result', 'ignored_' || o.status, 'order_id', o.id);
  end if;

  if p_amount < o.total_kes then
    if o.status = 'pending' then
      update public.ticket_types tt set sold = tt.sold - oi.quantity
        from public.order_items oi where oi.order_id = o.id and oi.ticket_type_id = tt.id;
    end if;
    update public.orders set status = 'needs_refund', mpesa_receipt = p_receipt,
      failure_reason = 'Paid KES ' || p_amount || ' but order total is KES ' || o.total_kes where id = o.id;
    return jsonb_build_object('result', 'underpaid', 'order_id', o.id);
  end if;

  if o.status in ('expired', 'failed') then
    select count(*) into short from public.order_items oi join public.ticket_types tt on tt.id = oi.ticket_type_id
      where oi.order_id = o.id and tt.sold + oi.quantity > tt.quantity;
    if short > 0 then
      update public.orders set status = 'needs_refund', mpesa_receipt = p_receipt, paid_at = now(),
        failure_reason = 'Paid after reservation expired and tickets sold out' where id = o.id;
      return jsonb_build_object('result', 'needs_refund', 'order_id', o.id);
    end if;
    update public.ticket_types tt set sold = tt.sold + oi.quantity
      from public.order_items oi where oi.order_id = o.id and oi.ticket_type_id = tt.id;
  end if;

  update public.orders set status = 'paid', paid_at = now(), mpesa_receipt = p_receipt, failure_reason = null
    where id = o.id;
  perform public.issue_tickets(o.id);
  return jsonb_build_object('result', 'paid', 'order_id', o.id);
end $$;

revoke execute on function public.claim_payment_prompt(uuid), public.claim_stk_query(uuid)
  from public, anon, authenticated;
grant execute on function public.claim_payment_prompt(uuid), public.claim_stk_query(uuid) to service_role;

-- ---------- 6. Per-buyer limits can't be beaten with parallel requests ----------
create or replace function public.create_order_limited(
  p_client_ip text, p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text,
  p_promo_code text default null
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare ip text := coalesce(nullif(trim(p_client_ip), ''), 'unknown');
begin
  -- one checkout at a time per IP and per buyer phone, so the counts below can't be raced
  perform pg_advisory_xact_lock(hashtext('order-ip:' || ip));
  perform pg_advisory_xact_lock(hashtext('order-buyer:' || p_event_id::text || ':' || coalesce(p_buyer_phone, '')));
  delete from public.order_attempts where created_at < now() - interval '1 day';
  if (select count(*) from public.order_attempts
      where client_ip = ip and created_at > now() - interval '10 minutes') >= 10 then
    raise exception 'TOO_MANY_ATTEMPTS';
  end if;
  insert into public.order_attempts (client_ip) values (ip);
  begin
    return public.create_order(p_event_id, p_items, p_buyer_name, p_buyer_email, p_buyer_phone, p_promo_code);
  exception when raise_exception then
    if sqlerrm in ('PROMO_INVALID', 'PROMO_EXPIRED', 'PROMO_USED_UP') then
      return jsonb_build_object('error', sqlerrm);
    end if;
    raise;
  end;
end $$;

-- ---------- 7. Gate: a wrong-event scan never shows another event's ticket ----------
create or replace function public.check_in_ticket(p_event_id uuid, p_code text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r jsonb; v_ticket record; v_typed boolean := position('.' in coalesce(p_code, '')) = 0;
begin
  r := public.check_in_ticket_core(p_event_id, p_code);
  select t.id, t.checked_in_at, u.email as checked_in_by into v_ticket
    from public.tickets t left join auth.users u on u.id = t.checked_in_by
    where t.code = r->>'code' and t.event_id = p_event_id;
  insert into public.checkin_attempts (event_id, ticket_id, code, result, typed, staff_id)
    values (p_event_id, v_ticket.id, left(coalesce(r->>'code', ''), 40), r->>'result', v_typed, auth.uid());
  if r->>'result' = 'already_checked_in' then
    r := r || jsonb_build_object(
      'checked_in_by', v_ticket.checked_in_by,
      'repeat_tries', (select count(*) from public.checkin_attempts
                       where ticket_id = v_ticket.id and result = 'already_checked_in'));
  end if;
  return r;
end $$;

-- The offline ticket list (which can verify live QR codes) is only handed out from 24 hours
-- before the event until it ends, so it can't be collected weeks early.
create or replace function public.scanner_offline_pack(p_event_id uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare e record;
begin
  select ev.starts_at, coalesce(ev.ends_at, ev.starts_at + interval '12 hours') as ends_at into e
    from public.events ev where ev.id = p_event_id
     and (ev.organizer_id = auth.uid()
          or exists (select 1 from public.event_staff s where s.event_id = ev.id and s.user_id = auth.uid()));
  if not found then raise exception 'NOT_YOUR_EVENT'; end if;
  if now() < e.starts_at - interval '24 hours' or now() > e.ends_at + interval '6 hours' then
    return jsonb_build_object('server_now', floor(extract(epoch from clock_timestamp()) * 1000)::bigint,
                              't', '[]'::jsonb, 'closed', true);
  end if;
  return jsonb_build_object(
    'server_now', floor(extract(epoch from clock_timestamp()) * 1000)::bigint,
    't', coalesce((
      select jsonb_agg(jsonb_build_array(tk.code, encode(tk.qr_secret, 'hex'), tk.holder_name, tt.name,
                                         tk.checked_in_at is not null, tk.transferred_at is not null))
        from public.tickets tk
        join public.ticket_types tt on tt.id = tk.ticket_type_id
        join public.orders o on o.id = tk.order_id
        where tk.event_id = p_event_id and o.status = 'paid'), '[]'::jsonb));
end $$;

-- ---------- 8. Sign-in: no lock-outs by strangers, no mass code emails ----------
-- An email is blocked after 10 wrong passwords from the same IP (or 50 from anywhere),
-- so a stranger can't lock the real owner out; IPs are still limited to 30.
create or replace function public.auth_blocked(p_kind text, p_ip text, p_email text) returns boolean
language sql stable security definer set search_path = '' as $$
  select (select count(*) from public.auth_failures where kind = p_kind and email = lower(trim(p_email))
            and client_ip = coalesce(nullif(p_ip, ''), 'unknown')
            and created_at > now() - interval '15 minutes') >= 10
      or (select count(*) from public.auth_failures where kind = p_kind and email = lower(trim(p_email))
            and created_at > now() - interval '15 minutes') >= 50
      or (select count(*) from public.auth_failures where kind = p_kind and client_ip = coalesce(nullif(p_ip, ''), 'unknown')
            and created_at > now() - interval '15 minutes') >= 30;
$$;

-- At most 5 codes an hour per person and 300 an hour in total, so the site can't be used to flood inboxes
-- or burn through the email quota.
create or replace function public.issue_login_code(p_user_id uuid, p_purpose text) returns text
language plpgsql security definer set search_path = '' as $$
declare v_code text;
begin
  if (select count(*) from public.login_codes where user_id = p_user_id
        and created_at > now() - interval '1 hour') >= 5
     or (select count(*) from public.login_codes where created_at > now() - interval '1 hour') >= 300 then
    raise exception 'CODE_LIMIT';
  end if;
  update public.login_codes set used_at = now()
    where user_id = p_user_id and purpose = p_purpose and used_at is null;
  v_code := lpad((('x' || encode(extensions.gen_random_bytes(4), 'hex'))::bit(32)::bigint % 1000000)::text, 6, '0');
  insert into public.login_codes (user_id, purpose, code_hash)
    values (p_user_id, p_purpose, encode(extensions.digest(p_user_id::text || ':' || v_code, 'sha256'), 'hex'));
  delete from public.login_codes where created_at < now() - interval '2 days';
  return v_code;
end $$;

-- Sign-ups and reset emails are counted too (limits on how often one IP or email can trigger emails).
alter table public.auth_failures drop constraint if exists auth_failures_kind_check;
alter table public.auth_failures add constraint auth_failures_kind_check
  check (kind in ('password', 'code', 'signup', 'reset'));
