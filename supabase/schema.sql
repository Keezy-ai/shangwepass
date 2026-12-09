-- ShangwePass database: run once in a new Supabase project (SQL Editor -> paste -> Run).
-- Then in Project Settings -> Data API, make sure "public" is an exposed schema.

-- ============ Tables ============

create table public.events (
  id uuid primary key default gen_random_uuid(),
  organizer_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  slug text not null unique check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' and length(slug) between 3 and 80),
  title text not null check (length(title) between 2 and 140),
  description text not null default '' check (length(description) <= 5000),
  venue text not null default '' check (length(venue) <= 200),
  city text not null default '' check (length(city) <= 100),
  starts_at timestamptz not null,
  ends_at timestamptz,
  cover_url text check (cover_url is null or cover_url ~ '^https://'),
  status text not null default 'draft' check (status in ('draft','published','cancelled')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (ends_at is null or ends_at >= starts_at)
);
create index events_organizer_idx on public.events(organizer_id);
create index events_status_starts_idx on public.events(status, starts_at);

create table public.ticket_types (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete cascade,
  name text not null check (length(name) between 1 and 80),
  description text not null default '' check (length(description) <= 500),
  price_kes integer not null check (price_kes >= 0 and price_kes <= 250000),
  quantity integer not null check (quantity >= 0 and quantity <= 100000),
  sold integer not null default 0 check (sold >= 0),
  max_per_order integer not null default 10 check (max_per_order between 1 and 50),
  sales_end_at timestamptz,
  sort_order integer not null default 0,
  created_at timestamptz not null default now(),
  check (sold <= quantity)
);
create index ticket_types_event_idx on public.ticket_types(event_id);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete restrict,
  access_token uuid not null default gen_random_uuid(),
  buyer_name text not null check (length(buyer_name) between 2 and 120),
  buyer_email text not null check (buyer_email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and length(buyer_email) <= 200),
  buyer_phone text not null check (buyer_phone ~ '^254[17][0-9]{8}$'),
  total_kes integer not null check (total_kes >= 0),
  status text not null default 'pending'
    check (status in ('pending','paid','failed','expired','needs_refund','refunded')),
  mpesa_checkout_request_id text unique,
  mpesa_receipt text unique,
  failure_reason text,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '15 minutes',
  paid_at timestamptz
);
create index orders_event_idx on public.orders(event_id, status);
create index orders_pending_idx on public.orders(expires_at) where status = 'pending';
create index orders_phone_idx on public.orders(buyer_phone, created_at);

create table public.order_items (
  order_id uuid not null references public.orders(id) on delete cascade,
  ticket_type_id uuid not null references public.ticket_types(id) on delete restrict,
  quantity integer not null check (quantity > 0),
  unit_price_kes integer not null check (unit_price_kes >= 0),
  primary key (order_id, ticket_type_id)
);
create index order_items_ticket_type_idx on public.order_items(ticket_type_id);

create table public.tickets (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  order_id uuid not null references public.orders(id) on delete cascade,
  event_id uuid not null references public.events(id) on delete cascade,
  ticket_type_id uuid not null references public.ticket_types(id) on delete restrict,
  holder_name text not null,
  checked_in_at timestamptz,
  checked_in_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);
create index tickets_order_idx on public.tickets(order_id);
create index tickets_event_idx on public.tickets(event_id);
create index tickets_ticket_type_idx on public.tickets(ticket_type_id);
create index tickets_checked_in_by_idx on public.tickets(checked_in_by);

create function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin new.updated_at := now(); return new; end $$;
create trigger events_touch before update on public.events
  for each row execute function public.touch_updated_at();

-- ============ Row level security ============

alter table public.events enable row level security;
alter table public.ticket_types enable row level security;
alter table public.orders enable row level security;
alter table public.order_items enable row level security;
alter table public.tickets enable row level security;

create policy "published events are public" on public.events
  for select using (status <> 'draft' or organizer_id = (select auth.uid()));
create policy "organizers create own events" on public.events
  for insert to authenticated with check (organizer_id = (select auth.uid()));
create policy "organizers update own events" on public.events
  for update to authenticated using (organizer_id = (select auth.uid()))
  with check (organizer_id = (select auth.uid()));
create policy "organizers delete own unsold events" on public.events
  for delete to authenticated using (organizer_id = (select auth.uid()));

create policy "ticket types visible with event" on public.ticket_types
  for select using (exists (select 1 from public.events e where e.id = event_id
    and (e.status <> 'draft' or e.organizer_id = (select auth.uid()))));
create policy "organizers add ticket types" on public.ticket_types
  for insert to authenticated with check (exists (select 1 from public.events e
    where e.id = event_id and e.organizer_id = (select auth.uid())));
create policy "organizers edit ticket types" on public.ticket_types
  for update to authenticated using (exists (select 1 from public.events e
    where e.id = event_id and e.organizer_id = (select auth.uid())));
create policy "organizers delete unsold ticket types" on public.ticket_types
  for delete to authenticated using (sold = 0 and exists (select 1 from public.events e
    where e.id = event_id and e.organizer_id = (select auth.uid())));

create policy "organizers read their orders" on public.orders
  for select to authenticated using (exists (select 1 from public.events e
    where e.id = event_id and e.organizer_id = (select auth.uid())));
create policy "organizers read their order items" on public.order_items
  for select to authenticated using (exists (select 1 from public.orders o
    join public.events e on e.id = o.event_id
    where o.id = order_id and e.organizer_id = (select auth.uid())));
create policy "organizers read their tickets" on public.tickets
  for select to authenticated using (exists (select 1 from public.events e
    where e.id = event_id and e.organizer_id = (select auth.uid())));

-- Organizers can't change sold counts, move ticket types or reassign events.
revoke insert, update on public.ticket_types from anon, authenticated;
grant insert (event_id, name, description, price_kes, quantity, max_per_order, sales_end_at, sort_order)
  on public.ticket_types to authenticated;
grant update (name, description, price_kes, quantity, max_per_order, sales_end_at, sort_order)
  on public.ticket_types to authenticated;
revoke insert, update on public.events from anon;
revoke update on public.events from authenticated;
-- slug is set once when the event is created and never changes, so shared links keep working.
grant update (title, description, venue, city, starts_at, ends_at, cover_url, status)
  on public.events to authenticated;
-- Orders, items and tickets are only written through the functions below.
revoke insert, update, delete on public.orders, public.order_items, public.tickets from anon, authenticated;

-- ============ Functions ============

-- Release stock held by pending orders that timed out.
create function public.release_expired_orders() returns integer
language plpgsql security definer set search_path = '' as $$
declare n integer := 0; r record;
begin
  for r in
    select o.id from public.orders o
    where o.status = 'pending' and o.expires_at < now()
    for update skip locked
  loop
    update public.ticket_types tt set sold = tt.sold - oi.quantity
      from public.order_items oi
      where oi.order_id = r.id and oi.ticket_type_id = tt.id;
    update public.orders set status = 'expired' where id = r.id;
    n := n + 1;
  end loop;
  return n;
end $$;

-- Issue one ticket per seat for an order (internal).
create function public.issue_tickets(p_order_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare o record; it record; i integer;
begin
  select * into o from public.orders where id = p_order_id;
  if exists (select 1 from public.tickets where order_id = p_order_id) then return; end if;
  for it in select * from public.order_items where order_id = p_order_id loop
    for i in 1..it.quantity loop
      insert into public.tickets (code, order_id, event_id, ticket_type_id, holder_name)
      values ('SP-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 6)) || '-'
                    || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 6)),
              p_order_id, o.event_id, it.ticket_type_id, o.buyer_name);
    end loop;
  end loop;
end $$;

-- Public: reserve tickets and open an order. Prices come from the database, never the client.
-- p_items: [{"ticket_type_id": "...", "quantity": 2}, ...]
create function public.create_order(
  p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  ev record; tt record; item jsonb; qty integer; total integer := 0; seats integer := 0;
  v_order_id uuid; v_token uuid; v_status text;
begin
  perform public.release_expired_orders();

  select * into ev from public.events where id = p_event_id;
  if ev is null or ev.status <> 'published' then raise exception 'EVENT_NOT_ON_SALE'; end if;
  if coalesce(ev.ends_at, ev.starts_at + interval '12 hours') < now() then raise exception 'EVENT_OVER'; end if;

  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) = 0 or jsonb_array_length(p_items) > 20 then
    raise exception 'NO_TICKETS_SELECTED';
  end if;

  -- anti-abuse: at most 3 unpaid orders per phone at a time
  if (select count(*) from public.orders where buyer_phone = p_buyer_phone and status = 'pending') >= 3 then
    raise exception 'TOO_MANY_PENDING_ORDERS';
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

  if total = 0 then
    update public.orders set total_kes = 0, status = 'paid', paid_at = now() where id = v_order_id;
    perform public.issue_tickets(v_order_id);
    v_status := 'paid';
  else
    update public.orders set total_kes = total where id = v_order_id;
    v_status := 'pending';
  end if;

  return jsonb_build_object('order_id', v_order_id, 'access_token', v_token,
                            'total_kes', total, 'status', v_status);
end $$;

-- Public: view an order (with tickets once paid) using its secret access token.
create function public.get_order(p_order_id uuid, p_access_token uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'id', o.id, 'status', o.status, 'total_kes', o.total_kes,
    'buyer_name', o.buyer_name, 'buyer_email', o.buyer_email,
    'buyer_phone', '+' || left(o.buyer_phone, 6) || '***' || right(o.buyer_phone, 3),
    'created_at', o.created_at, 'expires_at', o.expires_at, 'paid_at', o.paid_at,
    'mpesa_receipt', o.mpesa_receipt, 'failure_reason', o.failure_reason,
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

-- Server only: record the M-Pesa checkout request for an order.
create function public.attach_checkout_request(p_order_id uuid, p_checkout_request_id text) returns void
language sql security definer set search_path = '' as $$
  update public.orders set mpesa_checkout_request_id = p_checkout_request_id,
    failure_reason = null
  where id = p_order_id and status = 'pending';
$$;

-- Server only: payment confirmed by M-Pesa.
create function public.mark_order_paid(p_checkout_request_id text, p_receipt text, p_amount integer)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare o record; short integer;
begin
  select * into o from public.orders where mpesa_checkout_request_id = p_checkout_request_id for update;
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
    -- payment arrived after the hold lapsed: re-reserve if seats are still free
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

-- Server only: M-Pesa says the payment failed or was cancelled. Release the seats.
create function public.mark_order_failed(p_checkout_request_id text, p_reason text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare o record;
begin
  select * into o from public.orders where mpesa_checkout_request_id = p_checkout_request_id for update;
  if not found then return jsonb_build_object('result', 'unknown_request'); end if;
  if o.status <> 'pending' then return jsonb_build_object('result', 'ignored_' || o.status); end if;
  update public.ticket_types tt set sold = tt.sold - oi.quantity
    from public.order_items oi where oi.order_id = o.id and oi.ticket_type_id = tt.id;
  update public.orders set status = 'failed', failure_reason = left(p_reason, 300) where id = o.id;
  return jsonb_build_object('result', 'failed', 'order_id', o.id);
end $$;

-- Organizer: check a ticket in at the door.
create function public.check_in_ticket(p_event_id uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare rec record; v_code text := upper(trim(p_code));
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  select tk.id, tk.code, tk.event_id, tk.holder_name, tk.checked_in_at, tt.name as type_name into rec
    from public.tickets tk
    join public.ticket_types tt on tt.id = tk.ticket_type_id
    join public.orders o on o.id = tk.order_id
    where tk.code = v_code and o.status = 'paid' for update of tk;
  if not found then return jsonb_build_object('result', 'not_found', 'code', v_code); end if;
  if rec.event_id <> p_event_id then return jsonb_build_object('result', 'wrong_event', 'code', v_code); end if;
  if rec.checked_in_at is not null then
    return jsonb_build_object('result', 'already_checked_in', 'code', rec.code, 'holder_name', rec.holder_name,
                              'type', rec.type_name, 'checked_in_at', rec.checked_in_at);
  end if;
  update public.tickets set checked_in_at = now(), checked_in_by = auth.uid() where id = rec.id;
  return jsonb_build_object('result', 'ok', 'code', rec.code, 'holder_name', rec.holder_name, 'type', rec.type_name);
end $$;

-- Who may call what
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.create_order(uuid, jsonb, text, text, text) to anon, authenticated;
grant execute on function public.get_order(uuid, uuid) to anon, authenticated;
grant execute on function public.check_in_ticket(uuid, text) to authenticated;
grant execute on function public.attach_checkout_request(uuid, text) to service_role;
grant execute on function public.mark_order_paid(text, text, integer) to service_role;
grant execute on function public.mark_order_failed(text, text) to service_role;
grant execute on function public.release_expired_orders() to service_role;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;
