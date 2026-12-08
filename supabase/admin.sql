-- ============ Platform admin ============
-- Accounts listed here can open /admin. Add one with:
--   insert into public.platform_admins (user_id)
--   select id from auth.users where email = 'you@example.com';

create table public.platform_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.platform_admins enable row level security;
-- No policies: the table is only read by the functions below.
revoke all on public.platform_admins from anon, authenticated;

create function public.is_platform_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.platform_admins where user_id = (select auth.uid()));
$$;

-- Everything the admin page shows, in one call. Refuses anyone who isn't an admin.
create function public.admin_overview() returns jsonb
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

-- Lets an admin hide an event (back to draft) or put it back on sale.
create function public.admin_set_event_status(p_event_id uuid, p_status text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if p_status not in ('draft', 'published') then
    raise exception 'Status must be draft or published';
  end if;
  update public.events set status = p_status where id = p_event_id and status <> 'cancelled';
  if not found then
    raise exception 'Event not found or cancelled';
  end if;
end $$;

revoke execute on function public.is_platform_admin(), public.admin_overview(),
  public.admin_set_event_status(uuid, text) from public, anon;
grant execute on function public.is_platform_admin(), public.admin_overview(),
  public.admin_set_event_status(uuid, text) to authenticated;
