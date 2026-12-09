-- ============ Ticket SMS ============
-- Run after schema.sql, admin.sql and approval.sql. Once an order is paid the server texts the
-- buyer their ticket link (Africa's Talking). These columns and functions make sure each order
-- gets that SMS at most once, even when the M-Pesa callback and the order page's status check
-- confirm the same payment at the same moment.

alter table public.orders
  add column if not exists sms_sent_at timestamptz,
  add column if not exists sms_error text check (sms_error is null or length(sms_error) <= 300);

-- Server only: claim the automatic ticket SMS for a paid order. Returns true for exactly one caller.
create or replace function public.claim_order_sms(p_order_id uuid) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update public.orders set sms_sent_at = now(), sms_error = null
    where id = p_order_id and status = 'paid' and sms_sent_at is null;
  return found;
end $$;

-- Server only (admin "Resend SMS"): sends again whatever happened before, but at most once a minute.
create or replace function public.claim_order_sms_resend(p_order_id uuid) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update public.orders set sms_sent_at = now(), sms_error = null
    where id = p_order_id and status = 'paid'
      and (sms_sent_at is null or sms_sent_at < now() - interval '1 minute');
  return found;
end $$;

-- Server only: the SMS couldn't be sent. Kept for the admin page; the buyer isn't told it was sent.
create or replace function public.record_order_sms_error(p_order_id uuid, p_error text) returns void
language sql security definer set search_path = '' as $$
  update public.orders set sms_error = left(coalesce(nullif(trim(p_error), ''), 'Unknown error'), 300)
  where id = p_order_id;
$$;

revoke execute on function public.claim_order_sms(uuid), public.claim_order_sms_resend(uuid),
  public.record_order_sms_error(uuid, text) from public, anon, authenticated;
grant execute on function public.claim_order_sms(uuid), public.claim_order_sms_resend(uuid),
  public.record_order_sms_error(uuid, text) to service_role;

-- Order page: same as in schema.sql, plus sms_sent_at (only when the SMS didn't fail).
create or replace function public.get_order(p_order_id uuid, p_access_token uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'id', o.id, 'status', o.status, 'total_kes', o.total_kes,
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

-- Admin overview: same as in approval.sql, plus each order's SMS status.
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
             o.mpesa_receipt, o.failure_reason, o.created_at, e.title as event_title, e.slug as event_slug,
             o.sms_sent_at, o.sms_error
      from public.orders o join public.events e on e.id = o.event_id
      order by o.created_at desc limit 100
    ) r), '[]'::jsonb)
  ) into result;
  return result;
end $$;
