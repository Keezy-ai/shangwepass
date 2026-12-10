-- ============ Automatic protection, emailed tickets and backups ============
-- Run after fraud.sql. Adds:
--   * a per-event cap on how many tickets one phone number can hold (default 10, organizer can change it)
--   * a one-hour checkout pause for a phone number after 5 failed or cancelled M-Pesa payments
--   * tracking of which fraud alerts were already emailed to the platform admins
--   * a once-per-order claim for the ticket email
--   * nightly backup bookkeeping and the private "backups" storage bucket

-- ---------- Ticket limit per buyer ----------
alter table public.events
  add column if not exists max_tickets_per_buyer integer not null default 10
    check (max_tickets_per_buyer between 1 and 500);
grant insert (max_tickets_per_buyer), update (max_tickets_per_buyer) on public.events to authenticated;

-- Same as promo.sql, plus the two checks marked NEW.
create or replace function public.create_order(p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text,
                                               p_buyer_phone text, p_promo_code text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  ev record; tt record; item jsonb; qty integer; total integer := 0; seats integer := 0;
  v_order_id uuid; v_token uuid; v_status text;
  pc record; v_code text := nullif(upper(trim(coalesce(p_promo_code, ''))), ''); v_discount integer := 0;
  v_promo_id uuid; v_held integer;
begin
  perform public.release_expired_orders();

  select * into ev from public.events where id = p_event_id;
  if ev is null or ev.status <> 'published' or ev.review_status <> 'approved' then raise exception 'EVENT_NOT_ON_SALE'; end if;
  if coalesce(ev.ends_at, ev.starts_at + interval '12 hours') < now() then raise exception 'EVENT_OVER'; end if;

  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) = 0 or jsonb_array_length(p_items) > 20 then
    raise exception 'NO_TICKETS_SELECTED';
  end if;

  if (select count(*) from public.orders where buyer_phone = p_buyer_phone and status = 'pending') >= 3 then
    raise exception 'TOO_MANY_PENDING_ORDERS';
  end if;

  -- NEW: 5 failed or cancelled M-Pesa payments in the last hour pause this number for an hour.
  if (select count(*) from public.orders where buyer_phone = p_buyer_phone and status = 'failed'
        and created_at > now() - interval '1 hour') >= 5 then
    raise exception 'PAYMENT_PAUSED';
  end if;

  if v_code is not null then
    select * into pc from public.promo_codes where event_id = p_event_id and code = v_code for update;
    if not found or not pc.active then raise exception 'PROMO_INVALID'; end if;
    if pc.expires_at is not null and pc.expires_at <= now() then raise exception 'PROMO_EXPIRED'; end if;
    if pc.max_uses is not null and (select count(*) from public.orders o where o.promo_code_id = pc.id
        and (o.status = 'paid' or (o.status = 'pending' and o.expires_at > now()))) >= pc.max_uses then
      raise exception 'PROMO_USED_UP';
    end if;
    v_promo_id := pc.id;
  end if;

  insert into public.orders (event_id, buyer_name, buyer_email, buyer_phone, total_kes)
  values (p_event_id, trim(p_buyer_name), lower(trim(p_buyer_email)), p_buyer_phone, 0)
  returning id, access_token into v_order_id, v_token;

  for item in select * from jsonb_array_elements(p_items) loop
    qty := (item->>'quantity')::integer;
    if qty is null or qty < 1 then raise exception 'BAD_QUANTITY'; end if;

    select * into tt from public.ticket_types
      where id = (item->>'ticket_type_id')::uuid and event_id = p_event_id
      for update;
    if tt is null then raise exception 'UNKNOWN_TICKET_TYPE'; end if;
    if tt.sales_end_at is not null and tt.sales_end_at < now() then raise exception 'SALES_ENDED:%', tt.name; end if;
    if qty > tt.max_per_order then raise exception 'MAX_PER_ORDER:%:%', tt.name, tt.max_per_order; end if;
    if tt.sold + qty > tt.quantity then raise exception 'SOLD_OUT:%', tt.name; end if;

    update public.ticket_types set sold = sold + qty where id = tt.id;
    insert into public.order_items (order_id, ticket_type_id, quantity, unit_price_kes)
      values (v_order_id, tt.id, qty, tt.price_kes);
    total := total + qty * tt.price_kes;
    seats := seats + qty;
  end loop;

  if seats > 50 then raise exception 'TOO_MANY_TICKETS'; end if;

  -- NEW: tickets this phone number already holds or is paying for at this event.
  select coalesce(sum(i.quantity), 0) into v_held
    from public.orders o join public.order_items i on i.order_id = o.id
    where o.event_id = p_event_id and o.buyer_phone = p_buyer_phone and o.id <> v_order_id
      and (o.status = 'paid' or (o.status = 'pending' and o.expires_at > now()));
  if v_held + seats > ev.max_tickets_per_buyer then
    raise exception 'BUYER_LIMIT:%:%', ev.max_tickets_per_buyer, greatest(ev.max_tickets_per_buyer - v_held, 0);
  end if;

  if v_promo_id is not null then
    v_discount := case when pc.percent_off is not null then round(total * pc.percent_off / 100.0)::integer
                       else least(pc.amount_off_kes, total) end;
    v_discount := greatest(0, least(v_discount, total));
    total := total - v_discount;
    update public.orders set discount_kes = v_discount, promo_code_id = v_promo_id where id = v_order_id;
  end if;

  if total = 0 then
    update public.orders set total_kes = 0, status = 'paid', paid_at = now() where id = v_order_id;
    perform public.issue_tickets(v_order_id);
    v_status := 'paid';
  else
    update public.orders set total_kes = total where id = v_order_id;
    v_status := 'pending';
  end if;

  return jsonb_build_object('order_id', v_order_id, 'access_token', v_token,
                            'total_kes', total, 'discount_kes', v_discount, 'status', v_status);
end $$;

-- ---------- Ticket email ----------
alter table public.orders
  add column if not exists email_sent_at timestamptz,
  add column if not exists email_error text check (email_error is null or length(email_error) <= 300);

-- Server only: claim the ticket email for a paid order. True for exactly one caller.
create or replace function public.claim_order_email(p_order_id uuid) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update public.orders set email_sent_at = now(), email_error = null
    where id = p_order_id and status = 'paid' and email_sent_at is null;
  return found;
end $$;

create or replace function public.record_order_email_error(p_order_id uuid, p_error text) returns void
language sql security definer set search_path = '' as $$
  update public.orders set email_error = left(coalesce(nullif(trim(p_error), ''), 'Unknown error'), 300)
  where id = p_order_id;
$$;

revoke execute on function public.claim_order_email(uuid), public.record_order_email_error(uuid, text)
  from public, anon, authenticated;
grant execute on function public.claim_order_email(uuid), public.record_order_email_error(uuid, text) to service_role;

-- ---------- Alert emails ----------
-- The checks behind the admin Alerts tab, callable by the server too.
create or replace function public.fraud_flags_core() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  return jsonb_build_object(
    'bulk_buyers', coalesce((select jsonb_agg(b order by b.tickets desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, e.title as event, e.slug,
               sum(i.quantity) as tickets, count(distinct o.id) as orders
        from public.orders o join public.order_items i on i.order_id = o.id join public.events e on e.id = o.event_id
        where o.status = 'paid' and o.paid_at > now() - interval '90 days'
        group by o.buyer_phone, e.title, e.slug having sum(i.quantity) >= 10 limit 50) b), '[]'),
    'many_events', coalesce((select jsonb_agg(m order by m.events desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, count(distinct o.event_id) as events,
               count(*) as orders
        from public.orders o where o.status = 'paid' and o.paid_at > now() - interval '30 days'
        group by o.buyer_phone having count(distinct o.event_id) >= 4 limit 50) m), '[]'),
    'failed_payments', coalesce((select jsonb_agg(f order by f.failed desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, count(*) as failed, max(o.created_at) as last_at
        from public.orders o where o.status in ('failed', 'expired') and o.created_at > now() - interval '24 hours'
        group by o.buyer_phone having count(*) >= 5 limit 50) f), '[]'),
    'resold', coalesce((select jsonb_agg(r order by r.times desc) from (
        select t.code, t.holder_name, t.holder_phone as phone, t.transfer_count as times, e.title as event, e.slug
        from public.tickets t join public.events e on e.id = t.event_id
        where t.transferred_at is null and t.transfer_count >= 3
          and coalesce(e.ends_at, e.starts_at + interval '12 hours') > now() - interval '7 days' limit 50) r), '[]'),
    'typed_entries', coalesce((select jsonb_agg(g order by g.typed desc) from (
        select coalesce(u.email, 'removed account') as email, e.title as event, e.slug,
               count(*) filter (where a.typed) as typed, count(*) as admitted
        from public.checkin_attempts a join public.events e on e.id = a.event_id
        left join auth.users u on u.id = a.staff_id
        where a.result = 'ok' and a.created_at > now() - interval '30 days'
        group by u.email, e.title, e.slug
        having count(*) filter (where a.typed) >= 10
           and count(*) filter (where a.typed) * 100 >= count(*) * 30 limit 50) g), '[]'),
    'repeat_scans', coalesce((select jsonb_agg(r order by r.tries desc) from (
        select t.code, t.holder_name, e.title as event, e.slug, count(*) as tries, max(a.created_at) as last_at
        from public.checkin_attempts a join public.tickets t on t.id = a.ticket_id join public.events e on e.id = a.event_id
        where a.result = 'already_checked_in' and a.created_at > now() - interval '30 days'
        group by t.code, t.holder_name, e.title, e.slug having count(*) >= 2 limit 50) r), '[]'),
    'fake_tickets', coalesce((select jsonb_agg(x order by x.attempts desc) from (
        select e.title as event, e.slug, count(*) as attempts,
               count(*) filter (where a.result = 'not_found') as invalid,
               count(*) filter (where a.result = 'old_qr') as screenshots,
               count(*) filter (where a.result = 'transferred') as sent_on
        from public.checkin_attempts a join public.events e on e.id = a.event_id
        where a.result in ('not_found', 'old_qr', 'transferred') and a.created_at > now() - interval '30 days'
        group by e.title, e.slug having count(*) >= 5 limit 50) x), '[]'));
end $$;
revoke execute on function public.fraud_flags_core() from public, anon, authenticated;

create or replace function public.admin_fraud_flags() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  return public.fraud_flags_core();
end $$;
revoke execute on function public.admin_fraud_flags() from public, anon;
grant execute on function public.admin_fraud_flags() to authenticated;

create table if not exists public.alerts_emailed (
  key text primary key,
  first_seen timestamptz not null default now()
);
create table if not exists public.server_jobs (
  name text primary key,
  last_run timestamptz not null default '-infinity'
);
alter table public.alerts_emailed enable row level security;
alter table public.server_jobs enable row level security;
revoke all on public.alerts_emailed, public.server_jobs from public, anon, authenticated;

-- Server only: true at most once per p_every for each job name (backups, alert checks).
create or replace function public.claim_job(p_name text, p_every interval) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.server_jobs (name) values (p_name) on conflict (name) do nothing;
  update public.server_jobs set last_run = now() where name = p_name and last_run < now() - p_every;
  return found;
end $$;

-- Server only: alerts not emailed before, and the platform admins' addresses to send them to.
-- Checks at most once every 10 minutes; returns null when it's too soon.
create or replace function public.claim_new_alerts() returns jsonb
language plpgsql security definer set search_path = '' as $$
declare flags jsonb; fresh jsonb := '[]'; cat text; item jsonb; k text;
begin
  if not public.claim_job('alert_check', interval '10 minutes') then
    return null;
  end if;
  flags := public.fraud_flags_core();
  for cat, item in select f.key, i.value from jsonb_each(flags) f, jsonb_array_elements(f.value) i loop
    -- An alert is the same alert while its counts grow: only the names and places make up its key.
    k := cat || ':' || md5(coalesce((select jsonb_object_agg(e.key, e.value) from jsonb_each(item) e
                                    where jsonb_typeof(e.value) <> 'number' and e.key <> 'last_at'), '{}')::text);
    insert into public.alerts_emailed (key) values (k) on conflict (key) do nothing;
    if found then
      fresh := fresh || jsonb_build_object('category', cat, 'item', item);
    end if;
  end loop;
  delete from public.alerts_emailed where first_seen < now() - interval '120 days';
  return jsonb_build_object('alerts', fresh,
    'admins', coalesce((select jsonb_agg(u.email) from public.platform_admins a
                        join auth.users u on u.id = a.user_id where u.email is not null), '[]'));
end $$;

-- ---------- Backups ----------
-- Server only: every row of every table in the public schema, plus the organizer accounts.
create or replace function public.backup_snapshot() returns jsonb
language plpgsql security definer set search_path = '' as $$
declare t record; v_rows jsonb; result jsonb := jsonb_build_object('taken_at', now());
begin
  for t in select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
           where n.nspname = 'public' and c.relkind = 'r' order by c.relname loop
    execute format('select coalesce(jsonb_agg(to_jsonb(x)), ''[]'') from public.%I x', t.relname) into v_rows;
    result := result || jsonb_build_object(t.relname, v_rows);
  end loop;
  return result || jsonb_build_object('auth_users', coalesce((select jsonb_agg(jsonb_build_object(
      'id', u.id, 'email', u.email, 'phone', u.phone, 'created_at', u.created_at,
      'email_confirmed_at', u.email_confirmed_at, 'last_sign_in_at', u.last_sign_in_at)) from auth.users u), '[]'));
end $$;

revoke execute on function public.claim_job(text, interval), public.claim_new_alerts(), public.backup_snapshot()
  from public, anon, authenticated;
grant execute on function public.claim_job(text, interval), public.claim_new_alerts(), public.backup_snapshot()
  to service_role;

-- Private bucket: only the server (secret key) can read or write it. No policies on purpose.
insert into storage.buckets (id, name, public, file_size_limit)
values ('backups', 'backups', false, 52428800)
on conflict (id) do update set public = false;
