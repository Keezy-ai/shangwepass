-- ============ Event approval ============
-- Run after admin.sql. A published event is only visible and on sale once a platform admin
-- approves it. Events by admins are approved automatically.

alter table public.events
  add column review_status text not null default 'pending'
    check (review_status in ('pending', 'approved', 'rejected')),
  add column review_note text check (review_note is null or length(review_note) <= 500),
  add column reviewed_at timestamptz;
create index events_review_idx on public.events(review_status, status);

-- Events that already exist were created before approval existed: keep them as they are.
update public.events set review_status = 'approved', reviewed_at = now();

-- Organizers can't approve themselves (they only have update rights on the listed columns,
-- which don't include the review columns). Admins' own events are approved on creation.
create function public.auto_approve_admin_events() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if exists (select 1 from public.platform_admins where user_id = new.organizer_id) then
    new.review_status := 'approved';
    new.reviewed_at := now();
  else
    new.review_status := 'pending';
    new.review_note := null;
    new.reviewed_at := null;
  end if;
  return new;
end $$;
create trigger events_auto_approve before insert on public.events
  for each row execute function public.auto_approve_admin_events();
revoke execute on function public.auto_approve_admin_events() from public, anon, authenticated;

-- Visibility: the public only sees approved events; organizers always see their own.
drop policy "published events are public" on public.events;
create policy "approved events are public" on public.events
  for select using ((status <> 'draft' and review_status = 'approved') or organizer_id = (select auth.uid()));
drop policy "ticket types visible with event" on public.ticket_types;
create policy "ticket types visible with event" on public.ticket_types
  for select using (exists (select 1 from public.events e where e.id = event_id
    and ((e.status <> 'draft' and e.review_status = 'approved') or e.organizer_id = (select auth.uid()))));

-- Publishing a rejected event again sends it back for review.
create function public.resubmit_rejected_event() returns trigger
language plpgsql set search_path = '' as $$
begin
  if new.status = 'published' and old.status <> 'published' and old.review_status = 'rejected' then
    new.review_status := 'pending';
    new.reviewed_at := null;
  end if;
  return new;
end $$;
create trigger events_resubmit before update on public.events
  for each row execute function public.resubmit_rejected_event();
revoke execute on function public.resubmit_rejected_event() from public, anon, authenticated;

-- Admin: approve or reject, with a note the organizer sees.
create function public.admin_review_event(p_event_id uuid, p_decision text, p_note text default null)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if p_decision not in ('approved', 'rejected') then
    raise exception 'Decision must be approved or rejected';
  end if;
  update public.events
    set review_status = p_decision, reviewed_at = now(),
        review_note = nullif(left(trim(coalesce(p_note, '')), 500), ''),
        -- a rejected event goes back to draft so the organizer can fix it and publish again
        status = case when p_decision = 'rejected' and status = 'published' then 'draft' else status end
    where id = p_event_id;
  if not found then raise exception 'Event not found'; end if;
end $$;
revoke execute on function public.admin_review_event(uuid, text, text) from public, anon;
grant execute on function public.admin_review_event(uuid, text, text) to authenticated;

-- Ticket sales require approval (replaces the check in create_order).
create or replace function public.create_order(
  p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  ev record; tt record; item jsonb; qty integer; total integer := 0; seats integer := 0;
  v_order_id uuid; v_token uuid; v_status text;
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

-- Admin overview with review details.
create or replace function public.admin_overview() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare
  result jsonb;
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;

  with paid as (
    select * from public.orders where status = 'paid'
  ), ev as (
    select e.id, e.slug, e.title, e.city, e.starts_at, e.status, e.created_at, e.organizer_id,
           e.review_status, e.review_note, e.description, e.venue,
           (select coalesce(jsonb_agg(jsonb_build_object('name', t.name, 'price_kes', t.price_kes,
              'quantity', t.quantity) order by t.sort_order, t.price_kes), '[]'::jsonb)
            from public.ticket_types t where t.event_id = e.id) as ticket_types,
           u.email as organizer_email,
           coalesce((select sum(t.quantity) from public.ticket_types t where t.event_id = e.id), 0) as capacity,
           coalesce((select sum(t.sold) from public.ticket_types t where t.event_id = e.id), 0) as sold,
           coalesce((select sum(p.total_kes) from paid p where p.event_id = e.id), 0) as revenue
    from public.events e
    left join auth.users u on u.id = e.organizer_id
  )
  select jsonb_build_object(
    'totals', jsonb_build_object(
      'organizers', (select count(*) from auth.users),
      'events', (select count(*) from public.events),
      'published', (select count(*) from public.events where status = 'published'),
      'revenue', (select coalesce(sum(total_kes), 0) from paid),
      'paid_orders', (select count(*) from paid),
      'tickets', (select count(*) from public.tickets),
      'checked_in', (select count(*) from public.tickets where checked_in_at is not null),
      'needs_refund', (select count(*) from public.orders where status = 'needs_refund'),
      'awaiting_review', (select count(*) from public.events where review_status = 'pending' and status = 'published'),
      'revenue_30d', (select coalesce(sum(total_kes), 0) from paid where paid_at > now() - interval '30 days')
    ),
    'organizers', coalesce((select jsonb_agg(o order by o.created_at desc) from (
      select u.id, u.email, u.created_at, u.last_sign_in_at,
             u.email_confirmed_at is not null as confirmed,
             exists (select 1 from public.platform_admins a where a.user_id = u.id) as is_admin,
             (select count(*) from ev where ev.organizer_id = u.id) as events,
             (select coalesce(sum(ev.revenue), 0) from ev where ev.organizer_id = u.id) as revenue
      from auth.users u
    ) o), '[]'::jsonb),
    'events', coalesce((select jsonb_agg(to_jsonb(ev) - 'organizer_id' order by ev.starts_at desc) from ev), '[]'::jsonb),
    'orders', coalesce((select jsonb_agg(r order by r.created_at desc) from (
      select o.id, o.buyer_name, o.buyer_phone, o.buyer_email, o.total_kes, o.status,
             o.mpesa_receipt, o.failure_reason, o.created_at, e.title as event_title, e.slug as event_slug
      from public.orders o join public.events e on e.id = o.event_id
      order by o.created_at desc limit 100
    ) r), '[]'::jsonb)
  ) into result;
  return result;
end $$;
