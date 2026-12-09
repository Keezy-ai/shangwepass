-- ============ Organizer payouts ============
-- All ticket money lands in the ShangwePass till. Each organizer earns their paid sales minus
-- the ShangwePass fee; money for an event becomes due once the event has ended.
-- Payouts are recorded by a platform admin after sending the money.

-- The fee, in one place. Change it here (it is also shown on the Terms page).
create table if not exists public.platform_settings (
  id boolean primary key default true check (id),
  commission_percent numeric(5,2) not null default 5 check (commission_percent >= 0 and commission_percent < 100)
);
insert into public.platform_settings (id) values (true) on conflict do nothing;
alter table public.platform_settings enable row level security;
revoke all on public.platform_settings from anon, authenticated;

create or replace function public.commission_percent() returns numeric
language sql stable security definer set search_path = '' as $$
  select commission_percent from public.platform_settings where id;
$$;

-- Where each organizer wants to be paid.
create table if not exists public.organizer_payout_details (
  user_id uuid primary key references auth.users(id) on delete cascade,
  mpesa_phone text,
  account_name text,
  notes text,
  updated_at timestamptz not null default now()
);
alter table public.organizer_payout_details enable row level security;
revoke all on public.organizer_payout_details from anon, authenticated;

create table if not exists public.payouts (
  id uuid primary key default gen_random_uuid(),
  organizer_id uuid not null references auth.users(id) on delete restrict,
  amount_kes integer not null check (amount_kes > 0),
  method text not null check (method in ('mpesa', 'bank', 'other')),
  reference text not null,
  note text,
  paid_at timestamptz not null default now(),
  created_by uuid references auth.users(id) on delete set null
);
create index if not exists payouts_organizer_idx on public.payouts(organizer_id, paid_at desc);
create index if not exists payouts_created_by_idx on public.payouts(created_by);
alter table public.payouts enable row level security;
revoke all on public.payouts from anon, authenticated;

-- Money per event (paid orders only). Not callable directly; used by the functions below.
create or replace function public.event_money(p_organizer uuid default null)
returns table (event_id uuid, organizer_id uuid, title text, starts_at timestamptz, ended boolean,
               gross integer, fee integer, net integer)
language sql stable security definer set search_path = '' as $$
  with rate as (select public.commission_percent() as pct)
  select e.id, e.organizer_id, e.title, e.starts_at,
         coalesce(e.ends_at, e.starts_at + interval '12 hours') < now(),
         g.gross, round(g.gross * rate.pct / 100)::int, g.gross - round(g.gross * rate.pct / 100)::int
  from public.events e
  cross join rate
  cross join lateral (select coalesce(sum(o.total_kes), 0)::int as gross from public.orders o
                      where o.event_id = e.id and o.status = 'paid') g
  where (p_organizer is null or e.organizer_id = p_organizer) and g.gross > 0;
$$;
revoke execute on function public.event_money(uuid) from public, anon, authenticated;

-- Organizer: my earnings, payouts and payout details.
create or replace function public.my_earnings() returns jsonb
language sql stable security definer set search_path = '' as $$
  with ev as (select * from public.event_money((select auth.uid()))),
  paid as (select coalesce(sum(amount_kes), 0)::int as total from public.payouts where organizer_id = (select auth.uid()))
  select jsonb_build_object(
    'commission_percent', public.commission_percent(),
    'gross', (select coalesce(sum(gross), 0) from ev),
    'fee', (select coalesce(sum(fee), 0) from ev),
    'net', (select coalesce(sum(net), 0) from ev),
    'net_ended', (select coalesce(sum(net), 0) from ev where ended),
    'paid_out', (select total from paid),
    'due_now', (select coalesce(sum(net), 0) from ev where ended) - (select total from paid),
    'events', coalesce((select jsonb_agg(jsonb_build_object('title', title, 'starts_at', starts_at, 'ended', ended,
                          'gross', gross, 'fee', fee, 'net', net) order by starts_at desc) from ev), '[]'::jsonb),
    'payouts', coalesce((select jsonb_agg(jsonb_build_object('amount', amount_kes, 'method', method,
                          'reference', reference, 'paid_at', paid_at) order by paid_at desc)
                         from public.payouts where organizer_id = (select auth.uid())), '[]'::jsonb),
    'details', (select jsonb_build_object('mpesa_phone', mpesa_phone, 'account_name', account_name, 'notes', notes)
                from public.organizer_payout_details where user_id = (select auth.uid()))
  );
$$;

create or replace function public.set_payout_details(p_mpesa_phone text, p_account_name text, p_notes text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'NOT_SIGNED_IN'; end if;
  if nullif(trim(p_mpesa_phone), '') is not null and trim(p_mpesa_phone) !~ '^254[17][0-9]{8}$' then
    raise exception 'BAD_PAYOUT_PHONE';
  end if;
  insert into public.organizer_payout_details (user_id, mpesa_phone, account_name, notes, updated_at)
  values (auth.uid(), nullif(trim(p_mpesa_phone), ''), nullif(left(trim(p_account_name), 120), ''),
          nullif(left(trim(p_notes), 500), ''), now())
  on conflict (user_id) do update set mpesa_phone = excluded.mpesa_phone, account_name = excluded.account_name,
    notes = excluded.notes, updated_at = now();
end $$;

-- Admin: what every organizer is owed.
create or replace function public.admin_payouts() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  return (
    with ev as (select * from public.event_money(null)),
    paid as (select organizer_id, sum(amount_kes)::int as total from public.payouts group by organizer_id),
    org as (
      select o.organizer_id,
             sum(ev.gross)::int as gross, sum(ev.fee)::int as fee, sum(ev.net)::int as net,
             coalesce(sum(ev.net) filter (where ev.ended), 0)::int as net_ended
      from (select distinct organizer_id from ev union select organizer_id from paid) o
      left join ev on ev.organizer_id = o.organizer_id
      group by o.organizer_id
    )
    select jsonb_build_object(
      'commission_percent', public.commission_percent(),
      'totals', jsonb_build_object(
        'gross', (select coalesce(sum(gross), 0) from ev),
        'fees', (select coalesce(sum(fee), 0) from ev),
        'paid_out', (select coalesce(sum(total), 0) from paid),
        'owed_total', (select coalesce(sum(net), 0) from ev) - (select coalesce(sum(total), 0) from paid),
        'due_now', (select coalesce(sum(greatest(org.net_ended - coalesce(p.total, 0), 0)), 0)
                    from org left join paid p using (organizer_id))),
      'organizers', coalesce((select jsonb_agg(jsonb_build_object(
          'organizer_id', org.organizer_id, 'email', u.email,
          'gross', coalesce(org.gross, 0), 'fee', coalesce(org.fee, 0), 'net', coalesce(org.net, 0),
          'net_ended', org.net_ended, 'paid_out', coalesce(p.total, 0),
          'due_now', org.net_ended - coalesce(p.total, 0),
          'upcoming', coalesce(org.net, 0) - org.net_ended,
          'mpesa_phone', d.mpesa_phone, 'account_name', d.account_name, 'notes', d.notes,
          'events', coalesce((select jsonb_agg(jsonb_build_object('title', ev.title, 'starts_at', ev.starts_at,
                     'ended', ev.ended, 'gross', ev.gross, 'fee', ev.fee, 'net', ev.net) order by ev.starts_at desc)
                     from ev where ev.organizer_id = org.organizer_id), '[]'::jsonb))
          order by (org.net_ended - coalesce(p.total, 0)) desc, u.email)
        from org
        join auth.users u on u.id = org.organizer_id
        left join paid p on p.organizer_id = org.organizer_id
        left join public.organizer_payout_details d on d.user_id = org.organizer_id), '[]'::jsonb),
      'payouts', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'email', u.email, 'amount', p.amount_kes,
                    'method', p.method, 'reference', p.reference, 'note', p.note, 'paid_at', p.paid_at)
                    order by p.paid_at desc)
                  from (select * from public.payouts order by paid_at desc limit 100) p
                  join auth.users u on u.id = p.organizer_id), '[]'::jsonb)
    )
  );
end $$;

create or replace function public.admin_record_payout(p_organizer_id uuid, p_amount integer, p_method text,
                                                     p_reference text, p_note text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare v_id uuid;
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  if p_amount is null or p_amount <= 0 then raise exception 'BAD_PAYOUT_AMOUNT'; end if;
  if nullif(trim(p_reference), '') is null then raise exception 'PAYOUT_REFERENCE_REQUIRED'; end if;
  if not exists (select 1 from auth.users where id = p_organizer_id) then raise exception 'NO_SUCH_ORGANIZER'; end if;
  insert into public.payouts (organizer_id, amount_kes, method, reference, note, created_by)
  values (p_organizer_id, p_amount, p_method, upper(left(trim(p_reference), 60)), nullif(left(trim(p_note), 300), ''), auth.uid())
  returning id into v_id;
  return v_id;
end $$;

create or replace function public.admin_delete_payout(p_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  delete from public.payouts where id = p_id;
end $$;

revoke execute on function public.commission_percent(), public.my_earnings(),
  public.set_payout_details(text, text, text), public.admin_payouts(),
  public.admin_record_payout(uuid, integer, text, text, text), public.admin_delete_payout(uuid) from public;
grant execute on function public.commission_percent() to anon, authenticated;
grant execute on function public.my_earnings(), public.set_payout_details(text, text, text), public.admin_payouts(),
  public.admin_record_payout(uuid, integer, text, text, text), public.admin_delete_payout(uuid) to authenticated;
