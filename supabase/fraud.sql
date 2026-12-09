-- Fraud checks: a log of every gate scan, the organizer's gate report and the admin's alerts.
-- Run after transfer.sql.

-- Every scan or typed code at the gate, accepted or not.
create table if not exists public.checkin_attempts (
  id bigint generated always as identity primary key,
  event_id uuid not null references public.events(id) on delete cascade,
  ticket_id uuid references public.tickets(id) on delete set null,
  code text not null,
  result text not null,
  typed boolean not null default false,   -- typed by hand instead of scanning a live QR
  staff_id uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists checkin_attempts_event_idx on public.checkin_attempts (event_id, created_at desc);
create index if not exists checkin_attempts_ticket_idx on public.checkin_attempts (ticket_id);
alter table public.checkin_attempts enable row level security;
revoke all on public.checkin_attempts from anon, authenticated;

-- The check itself (transfer.sql) becomes check_in_ticket_core; check_in_ticket now logs each attempt.
do $$ begin
  if not exists (select 1 from pg_proc where proname = 'check_in_ticket_core' and pronamespace = 'public'::regnamespace) then
    alter function public.check_in_ticket(uuid, text) rename to check_in_ticket_core;
  end if;
end $$;
revoke execute on function public.check_in_ticket_core(uuid, text) from public, anon, authenticated;

create or replace function public.check_in_ticket(p_event_id uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb; v_ticket record; v_typed boolean := position('.' in coalesce(p_code, '')) = 0;
begin
  r := public.check_in_ticket_core(p_event_id, p_code);  -- refuses anyone who isn't organizer or staff
  select t.id, t.checked_in_at, u.email as checked_in_by into v_ticket
    from public.tickets t left join auth.users u on u.id = t.checked_in_by
    where t.code = r->>'code';
  insert into public.checkin_attempts (event_id, ticket_id, code, result, typed, staff_id)
    values (p_event_id, v_ticket.id, left(coalesce(r->>'code', ''), 40), r->>'result', v_typed, auth.uid());
  if r->>'result' = 'already_checked_in' then
    -- Tell the gate who let this ticket in first, and how often it has been tried since.
    r := r || jsonb_build_object(
      'checked_in_by', v_ticket.checked_in_by,
      'repeat_tries', (select count(*) from public.checkin_attempts
                       where ticket_id = v_ticket.id and result = 'already_checked_in'));
  end if;
  return r;
end $$;
revoke execute on function public.check_in_ticket(uuid, text) from public, anon;
grant execute on function public.check_in_ticket(uuid, text) to authenticated;

-- The organizer's gate report for one event.
create or replace function public.event_gate_log(p_event_id uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  return jsonb_build_object(
    'staff', coalesce((select jsonb_agg(s order by s.admitted desc) from (
        select coalesce(u.email, 'removed account') as email,
               count(*) filter (where a.result = 'ok') as admitted,
               count(*) filter (where a.result = 'ok' and a.typed) as typed,
               count(*) filter (where a.result <> 'ok') as refused,
               max(a.created_at) as last_at
        from public.checkin_attempts a left join auth.users u on u.id = a.staff_id
        where a.event_id = p_event_id group by u.email) s), '[]'),
    'repeats', coalesce((select jsonb_agg(r order by r.last_try desc) from (
        select t.code, t.holder_name, t.checked_in_at, u.email as checked_in_by,
               count(*) as tries, max(a.created_at) as last_try,
               (array_agg(coalesce(su.email, 'removed account') order by a.created_at desc))[1] as last_try_by
        from public.checkin_attempts a
        join public.tickets t on t.id = a.ticket_id
        left join auth.users u on u.id = t.checked_in_by
        left join auth.users su on su.id = a.staff_id
        where a.event_id = p_event_id and a.result = 'already_checked_in'
        group by t.code, t.holder_name, t.checked_in_at, u.email) r), '[]'),
    'recent', coalesce((select jsonb_agg(x order by x.at desc) from (
        select a.created_at as at, coalesce(u.email, 'removed account') as email, a.code, t.holder_name,
               a.result, a.typed
        from public.checkin_attempts a
        left join auth.users u on u.id = a.staff_id
        left join public.tickets t on t.id = a.ticket_id
        where a.event_id = p_event_id order by a.created_at desc limit 100) x), '[]'));
end $$;
revoke execute on function public.event_gate_log(uuid) from public, anon;
grant execute on function public.event_gate_log(uuid) to authenticated;

-- Admin alerts: patterns that often mean touts, scams or gate fraud. Each list is short and
-- recent, so an empty page means nothing needs a look.
create or replace function public.admin_fraud_flags() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  return jsonb_build_object(
    -- One phone holding many tickets for one event: possible tout.
    'bulk_buyers', coalesce((select jsonb_agg(b order by b.tickets desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, e.title as event, e.slug,
               sum(i.quantity) as tickets, count(distinct o.id) as orders
        from public.orders o join public.order_items i on i.order_id = o.id join public.events e on e.id = o.event_id
        where o.status = 'paid' and o.paid_at > now() - interval '90 days'
        group by o.buyer_phone, e.title, e.slug having sum(i.quantity) >= 10 limit 50) b), '[]'),
    -- One phone buying for many different events in a month.
    'many_events', coalesce((select jsonb_agg(m order by m.events desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, count(distinct o.event_id) as events,
               count(*) as orders
        from public.orders o where o.status = 'paid' and o.paid_at > now() - interval '30 days'
        group by o.buyer_phone having count(distinct o.event_id) >= 4 limit 50) m), '[]'),
    -- Many failed or abandoned payments from one phone in a day: testing stolen lines or spamming prompts.
    'failed_payments', coalesce((select jsonb_agg(f order by f.failed desc) from (
        select o.buyer_phone as phone, max(o.buyer_name) as name, count(*) as failed, max(o.created_at) as last_at
        from public.orders o where o.status in ('failed', 'expired') and o.created_at > now() - interval '24 hours'
        group by o.buyer_phone having count(*) >= 5 limit 50) f), '[]'),
    -- Tickets passed on again and again: often resold several times.
    'resold', coalesce((select jsonb_agg(r order by r.times desc) from (
        select t.code, t.holder_name, t.holder_phone as phone, t.transfer_count as times, e.title as event, e.slug
        from public.tickets t join public.events e on e.id = t.event_id
        where t.transferred_at is null and t.transfer_count >= 3
          and coalesce(e.ends_at, e.starts_at + interval '12 hours') > now() - interval '7 days' limit 50) r), '[]'),
    -- Gate staff letting many people in by typed code instead of a live QR.
    'typed_entries', coalesce((select jsonb_agg(g order by g.typed desc) from (
        select coalesce(u.email, 'removed account') as email, e.title as event, e.slug,
               count(*) filter (where a.typed) as typed, count(*) as admitted
        from public.checkin_attempts a join public.events e on e.id = a.event_id
        left join auth.users u on u.id = a.staff_id
        where a.result = 'ok' and a.created_at > now() - interval '30 days'
        group by u.email, e.title, e.slug
        having count(*) filter (where a.typed) >= 10
           and count(*) filter (where a.typed) * 100 >= count(*) * 30 limit 50) g), '[]'),
    -- Tickets tried again after they were used: shared or copied tickets.
    'repeat_scans', coalesce((select jsonb_agg(r order by r.tries desc) from (
        select t.code, t.holder_name, e.title as event, e.slug, count(*) as tries, max(a.created_at) as last_at
        from public.checkin_attempts a join public.tickets t on t.id = a.ticket_id join public.events e on e.id = a.event_id
        where a.result = 'already_checked_in' and a.created_at > now() - interval '30 days'
        group by t.code, t.holder_name, e.title, e.slug having count(*) >= 2 limit 50) r), '[]'),
    -- Many fake, screenshot or cancelled tickets shown at one event's gate.
    'fake_tickets', coalesce((select jsonb_agg(x order by x.attempts desc) from (
        select e.title as event, e.slug, count(*) as attempts,
               count(*) filter (where a.result = 'not_found') as invalid,
               count(*) filter (where a.result = 'old_qr') as screenshots,
               count(*) filter (where a.result = 'transferred') as sent_on
        from public.checkin_attempts a join public.events e on e.id = a.event_id
        where a.result in ('not_found', 'old_qr', 'transferred') and a.created_at > now() - interval '30 days'
        group by e.title, e.slug having count(*) >= 5 limit 50) x), '[]'));
end $$;
revoke execute on function public.admin_fraud_flags() from public, anon;
grant execute on function public.admin_fraud_flags() to authenticated;
