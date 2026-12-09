-- ============ Promo (discount) codes ============
-- Run after schema.sql, security.sql, approval.sql, sms.sql and staff.sql.
-- An organizer creates codes for one event: a percentage off, or a fixed KES amount off the order.
-- The discount is taken off orders.total_kes, so the M-Pesa prompt, the paid-amount check in
-- mark_order_paid and the organizer's gross (payouts.sql) all use what the buyer actually pays.
--
-- create_order and create_order_limited get a new last parameter (p_promo_code), so the old
-- versions are dropped and the new ones granted exactly as before (service_role only, see security.sql).
-- Everything runs in one transaction so checkout never sees a missing function.

begin;

create table if not exists public.promo_codes (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete cascade,
  code text not null check (code ~ '^[A-Z0-9]{2,20}$'),
  percent_off integer check (percent_off between 1 and 100),
  amount_off_kes integer check (amount_off_kes > 0 and amount_off_kes <= 12500000),
  max_uses integer check (max_uses is null or max_uses >= 1),
  expires_at timestamptz,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  check (num_nonnulls(percent_off, amount_off_kes) = 1),
  unique (event_id, code)
);
alter table public.promo_codes enable row level security;  -- no policies: only the functions below touch it
revoke all on public.promo_codes from anon, authenticated;

alter table public.orders
  add column if not exists discount_kes integer not null default 0 check (discount_kes >= 0),
  add column if not exists promo_code_id uuid references public.promo_codes(id) on delete set null;
create index if not exists orders_promo_code_idx on public.orders(promo_code_id) where promo_code_id is not null;

-- ---------- Organizer functions (event owner only; gate staff have no access) ----------

create or replace function public.create_promo_code(
  p_event_id uuid, p_code text, p_percent_off integer, p_amount_off_kes integer,
  p_max_uses integer, p_expires_at timestamptz
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_code text := upper(trim(coalesce(p_code, ''))); v_id uuid;
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  if v_code !~ '^[A-Z0-9]{2,20}$' then raise exception 'PROMO_BAD_CODE'; end if;
  if num_nonnulls(p_percent_off, p_amount_off_kes) <> 1
     or (p_percent_off is not null and p_percent_off not between 1 and 100)
     or (p_amount_off_kes is not null and p_amount_off_kes not between 1 and 12500000) then
    raise exception 'PROMO_BAD_DISCOUNT';
  end if;
  if p_max_uses is not null and p_max_uses < 1 then raise exception 'PROMO_BAD_MAX_USES'; end if;
  if p_expires_at is not null and p_expires_at <= now() then raise exception 'PROMO_BAD_EXPIRY'; end if;
  if exists (select 1 from public.promo_codes where event_id = p_event_id and code = v_code) then
    raise exception 'PROMO_CODE_TAKEN';
  end if;
  begin
    insert into public.promo_codes (event_id, code, percent_off, amount_off_kes, max_uses, expires_at)
    values (p_event_id, v_code, p_percent_off, p_amount_off_kes, p_max_uses, p_expires_at)
    returning id into v_id;
  exception when unique_violation then
    raise exception 'PROMO_CODE_TAKEN';
  end;
  return jsonb_build_object('id', v_id, 'code', v_code);
end $$;

create or replace function public.set_promo_active(p_id uuid, p_active boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.promo_codes p set active = coalesce(p_active, false)
    where p.id = p_id
      and exists (select 1 from public.events e where e.id = p.event_id and e.organizer_id = auth.uid());
  if not found then raise exception 'PROMO_NOT_FOUND'; end if;
end $$;

-- Uses = paid orders plus pending orders still holding their tickets (same rule as create_order).
create or replace function public.list_promo_codes(p_event_id uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
             'id', p.id, 'code', p.code, 'percent_off', p.percent_off, 'amount_off_kes', p.amount_off_kes,
             'max_uses', p.max_uses, 'expires_at', p.expires_at, 'active', p.active,
             'expired', p.expires_at is not null and p.expires_at <= now(),
             'created_at', p.created_at,
             'uses', (select count(*) from public.orders o
                      where o.promo_code_id = p.id
                        and (o.status = 'paid' or (o.status = 'pending' and o.expires_at > now()))))
           order by p.created_at desc)
    from public.promo_codes p where p.event_id = p_event_id), '[]'::jsonb);
end $$;

revoke execute on function public.create_promo_code(uuid, text, integer, integer, integer, timestamptz),
  public.set_promo_active(uuid, boolean), public.list_promo_codes(uuid) from public, anon;
grant execute on function public.create_promo_code(uuid, text, integer, integer, integer, timestamptz),
  public.set_promo_active(uuid, boolean), public.list_promo_codes(uuid) to authenticated;

-- ---------- create_order: same as in approval.sql, plus the optional promo code ----------

drop function if exists public.create_order(uuid, jsonb, text, text, text);
create or replace function public.create_order(
  p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text,
  p_promo_code text default null
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  ev record; tt record; item jsonb; qty integer; total integer := 0; seats integer := 0;
  v_order_id uuid; v_token uuid; v_status text;
  pc record; v_code text := nullif(upper(trim(coalesce(p_promo_code, ''))), ''); v_discount integer := 0;
  v_promo_id uuid;
begin
  perform public.release_expired_orders();

  select * into ev from public.events where id = p_event_id;
  if ev is null or ev.status <> 'published' or ev.review_status <> 'approved' then raise exception 'EVENT_NOT_ON_SALE'; end if;
  if coalesce(ev.ends_at, ev.starts_at + interval '12 hours') < now() then raise exception 'EVENT_OVER'; end if;

  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) = 0 or jsonb_array_length(p_items) > 20 then
    raise exception 'NO_TICKETS_SELECTED';
  end if;

  -- anti-abuse: at most 3 unpaid orders per phone at a time
  if (select count(*) from public.orders where buyer_phone = p_buyer_phone and status = 'pending') >= 3 then
    raise exception 'TOO_MANY_PENDING_ORDERS';
  end if;

  -- promo code: the row lock makes buyers racing for the last use wait for each other;
  -- the count below runs after the lock, so it sees orders committed by whoever went first.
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

-- ---------- create_order_limited: same as in security.sql, plus the promo code ----------
-- A wrong promo code is returned as {"error": "PROMO_..."} instead of raised, so the transaction
-- commits and the attempt still counts toward the 10-per-10-minutes limit: codes can't be guessed
-- by trying thousands of them. (A raised error would roll the attempt back.)

drop function if exists public.create_order_limited(text, uuid, jsonb, text, text, text);
create or replace function public.create_order_limited(
  p_client_ip text, p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text,
  p_promo_code text default null
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare ip text := coalesce(nullif(trim(p_client_ip), ''), 'unknown');
begin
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

revoke execute on function public.create_order(uuid, jsonb, text, text, text, text) from public, anon, authenticated;
revoke execute on function public.create_order_limited(text, uuid, jsonb, text, text, text, text) from public, anon, authenticated;
grant execute on function public.create_order_limited(text, uuid, jsonb, text, text, text, text) to service_role;
grant execute on function public.create_order(uuid, jsonb, text, text, text, text) to service_role;

-- ---------- Order page: same as in sms.sql, plus discount_kes and the promo code ----------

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
    'event', jsonb_build_object('title', e.title, 'slug', e.slug, 'venue', e.venue,
                                'city', e.city, 'starts_at', e.starts_at, 'status', e.status),
    'items', (select coalesce(jsonb_agg(jsonb_build_object('name', tt.name, 'quantity', oi.quantity,
                       'unit_price_kes', oi.unit_price_kes) order by tt.sort_order), '[]')
              from public.order_items oi join public.ticket_types tt on tt.id = oi.ticket_type_id
              where oi.order_id = o.id),
    'tickets', (select coalesce(jsonb_agg(jsonb_build_object('code', t.code, 'type', tt.name,
                       'holder_name', t.holder_name, 'checked_in_at', t.checked_in_at)
                       order by tt.sort_order, t.code), '[]')
                from public.tickets t join public.ticket_types tt on tt.id = t.ticket_type_id
                where t.order_id = o.id and o.status = 'paid'))
  from public.orders o join public.events e on e.id = o.event_id
  where o.id = p_order_id and o.access_token = p_access_token;
$$;
-- (create or replace keeps get_order's existing grants: anon, authenticated.)

commit;

-- Tell the Data API about the new function signatures.
notify pgrst, 'reload schema';
