-- ============ Organizer sales numbers ============
-- Paid sales only (held/pending tickets are not counted), for the signed-in organizer's events.
-- "Today" and "last 7 days" use Kenya time.
create function public.organizer_sales(p_event_id uuid default null) returns jsonb
language sql stable security definer set search_path = '' as $$
  with my_events as (
    select id from public.events
    where organizer_id = (select auth.uid()) and (p_event_id is null or id = p_event_id)
  ), paid as (
    select o.id, o.event_id, o.total_kes, o.paid_at,
           (o.paid_at at time zone 'Africa/Nairobi')::date as day
    from public.orders o join my_events e on e.id = o.event_id
    where o.status = 'paid'
  ), items as (
    select p.event_id, p.day, i.ticket_type_id, i.quantity, i.quantity * i.unit_price_kes as amount
    from paid p join public.order_items i on i.order_id = p.id
  ), today as (select (now() at time zone 'Africa/Nairobi')::date as d)
  select jsonb_build_object(
    'totals', jsonb_build_object(
      'revenue', (select coalesce(sum(total_kes), 0) from paid),
      'orders', (select count(*) from paid),
      'tickets', (select coalesce(sum(quantity), 0) from items),
      'revenue_today', (select coalesce(sum(total_kes), 0) from paid, today where day = today.d),
      'tickets_today', (select coalesce(sum(quantity), 0) from items, today where day = today.d),
      'revenue_7d', (select coalesce(sum(total_kes), 0) from paid, today where day > today.d - 7),
      'tickets_7d', (select coalesce(sum(quantity), 0) from items, today where day > today.d - 7),
      'checked_in', (select count(*) from public.tickets t join my_events e on e.id = t.event_id
                     where t.checked_in_at is not null)
    ),
    'events', coalesce((select jsonb_object_agg(e.id, jsonb_build_object(
        'revenue', (select coalesce(sum(total_kes), 0) from paid where paid.event_id = e.id),
        'orders', (select count(*) from paid where paid.event_id = e.id),
        'tickets', (select coalesce(sum(quantity), 0) from items where items.event_id = e.id)))
      from my_events e), '{}'::jsonb),
    'types', coalesce((select jsonb_object_agg(ticket_type_id, jsonb_build_object(
        'tickets', q, 'revenue', a))
      from (select ticket_type_id, sum(quantity) q, sum(amount) a from items group by ticket_type_id) x), '{}'::jsonb)
  );
$$;
revoke execute on function public.organizer_sales(uuid) from public, anon;
grant execute on function public.organizer_sales(uuid) to authenticated;
