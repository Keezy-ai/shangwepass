-- ============ Organizer verification ============
-- Run after payouts.sql (and admin.sql, approval.sql). Before ShangwePass pays an organizer,
-- an admin checks who they are: legal name, national ID or passport number, and phone.
-- Payouts can only be recorded for verified organizers.
-- Safe to run again: tables use "if not exists" and functions use "create or replace".

create table if not exists public.organizer_verification (
  user_id uuid primary key references auth.users(id) on delete cascade,
  legal_name text not null check (length(legal_name) between 3 and 120),
  -- Kenyan national ID or passport number: 6 to 12 letters/digits, stored in capitals.
  id_number text not null check (id_number ~ '^[A-Z0-9]{6,12}$'),
  phone text not null check (phone ~ '^254[17][0-9]{8}$'),
  org_name text check (org_name is null or length(org_name) <= 120),
  status text not null default 'pending' check (status in ('pending', 'verified', 'rejected')),
  admin_note text check (admin_note is null or length(admin_note) <= 500),
  submitted_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id) on delete set null
);
create index if not exists organizer_verification_status_idx on public.organizer_verification(status, submitted_at);
create index if not exists organizer_verification_reviewed_by_idx on public.organizer_verification(reviewed_by);
alter table public.organizer_verification enable row level security;
-- No policies: the table is only read and written by the functions below.
revoke all on public.organizer_verification from anon, authenticated;

-- 12345678 -> 12****78. Used so admin lists never carry the full ID number.
create or replace function public.mask_id_number(p_id text) returns text
language sql immutable set search_path = '' as $$
  select case when p_id is null then null
              when length(p_id) <= 4 then repeat('*', length(p_id))
              else left(p_id, 2) || repeat('*', length(p_id) - 4) || right(p_id, 2) end;
$$;

-- Organizer: send (or update) my details. Any change sends the record back for review;
-- re-sending the exact details of a verified record changes nothing.
-- Returns the resulting status ('pending' or 'verified').
create or replace function public.submit_verification(p_legal_name text, p_id_number text, p_phone text,
                                                      p_org_name text default null) returns text
language plpgsql security definer set search_path = '' as $$
declare
  v_uid uuid := auth.uid();
  v_name text := regexp_replace(trim(coalesce(p_legal_name, '')), '\s+', ' ', 'g');
  v_id text := upper(regexp_replace(coalesce(p_id_number, ''), '[[:space:]-]', '', 'g'));
  v_phone text := trim(coalesce(p_phone, ''));
  v_org text := nullif(left(regexp_replace(trim(coalesce(p_org_name, '')), '\s+', ' ', 'g'), 120), '');
  v_old public.organizer_verification%rowtype;
begin
  if v_uid is null then raise exception 'NOT_SIGNED_IN'; end if;
  if length(v_name) < 3 or length(v_name) > 120 then raise exception 'BAD_LEGAL_NAME'; end if;
  if v_id !~ '^[A-Z0-9]{6,12}$' then raise exception 'BAD_ID_NUMBER'; end if;
  if v_phone !~ '^254[17][0-9]{8}$' then raise exception 'BAD_VERIFICATION_PHONE'; end if;

  select * into v_old from public.organizer_verification where user_id = v_uid for update;
  if found and v_old.status = 'verified'
     and v_old.legal_name = v_name and v_old.id_number = v_id and v_old.phone = v_phone
     and v_old.org_name is not distinct from v_org then
    return 'verified';
  end if;

  insert into public.organizer_verification (user_id, legal_name, id_number, phone, org_name, status, submitted_at)
  values (v_uid, v_name, v_id, v_phone, v_org, 'pending', now())
  on conflict (user_id) do update set legal_name = excluded.legal_name, id_number = excluded.id_number,
    phone = excluded.phone, org_name = excluded.org_name, status = 'pending', admin_note = null,
    submitted_at = now(), reviewed_at = null, reviewed_by = null;
  return 'pending';
end $$;

-- Organizer: my verification, or null if I haven't sent it yet.
create or replace function public.my_verification() returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('legal_name', legal_name, 'id_number', id_number, 'phone', phone, 'org_name', org_name,
                            'status', status, 'admin_note', admin_note, 'submitted_at', submitted_at,
                            'reviewed_at', reviewed_at)
  from public.organizer_verification where user_id = (select auth.uid());
$$;

-- Admin: everything to review. The full ID number is only included for records waiting
-- for review (shown on the review card); every record carries a masked copy for lists.
create or replace function public.admin_verifications() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  return jsonb_build_object(
    'pending', coalesce((select jsonb_agg(jsonb_build_object(
        'user_id', v.user_id, 'email', u.email, 'legal_name', v.legal_name, 'org_name', v.org_name,
        'phone', v.phone, 'id_number', v.id_number, 'id_masked', public.mask_id_number(v.id_number),
        'status', v.status, 'submitted_at', v.submitted_at,
        'events', (select count(*) from public.events e where e.organizer_id = v.user_id))
        order by v.submitted_at)
      from public.organizer_verification v
      left join auth.users u on u.id = v.user_id
      where v.status = 'pending'), '[]'::jsonb),
    'reviewed', coalesce((select jsonb_agg(r order by r.reviewed_at desc nulls last) from (
        select v.user_id, u.email, v.legal_name, v.org_name, v.phone,
               public.mask_id_number(v.id_number) as id_masked, v.status, v.admin_note,
               v.submitted_at, v.reviewed_at, rb.email as reviewed_by_email
        from public.organizer_verification v
        left join auth.users u on u.id = v.user_id
        left join auth.users rb on rb.id = v.reviewed_by
        where v.status <> 'pending'
        order by v.reviewed_at desc nulls last
        limit 200
      ) r), '[]'::jsonb)
  );
end $$;

-- Admin: verify or reject. Rejecting needs a note the organizer sees.
-- p_submitted_at (optional): the submitted_at the admin was looking at; if the organizer
-- changed their details since, the review is refused so nobody approves details they didn't see.
create or replace function public.admin_review_verification(p_user_id uuid, p_decision text, p_note text default null,
                                                            p_submitted_at timestamptz default null) returns void
language plpgsql security definer set search_path = '' as $$
declare v_note text := nullif(left(trim(coalesce(p_note, '')), 500), '');
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  if p_decision is null or p_decision not in ('verified', 'rejected') then raise exception 'BAD_DECISION'; end if;
  if p_decision = 'rejected' and v_note is null then raise exception 'VERIFICATION_NOTE_REQUIRED'; end if;
  if not exists (select 1 from public.organizer_verification where user_id = p_user_id) then
    raise exception 'NO_SUCH_VERIFICATION';
  end if;
  update public.organizer_verification
    set status = p_decision, admin_note = v_note, reviewed_at = now(), reviewed_by = auth.uid()
    where user_id = p_user_id
      and (p_submitted_at is null or submitted_at = p_submitted_at);
  if not found then raise exception 'VERIFICATION_CHANGED'; end if;
end $$;

-- Payouts: refuse organizers who aren't verified (copy of payouts.sql, one check added).
create or replace function public.admin_record_payout(p_organizer_id uuid, p_amount integer, p_method text,
                                                     p_reference text, p_note text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare v_id uuid;
begin
  if not public.is_platform_admin() then raise exception 'NOT_ADMIN'; end if;
  if p_amount is null or p_amount <= 0 then raise exception 'BAD_PAYOUT_AMOUNT'; end if;
  if nullif(trim(p_reference), '') is null then raise exception 'PAYOUT_REFERENCE_REQUIRED'; end if;
  if not exists (select 1 from auth.users where id = p_organizer_id) then raise exception 'NO_SUCH_ORGANIZER'; end if;
  if not exists (select 1 from public.organizer_verification
                 where user_id = p_organizer_id and status = 'verified') then
    raise exception 'ORGANIZER_NOT_VERIFIED';
  end if;
  insert into public.payouts (organizer_id, amount_kes, method, reference, note, created_by)
  values (p_organizer_id, p_amount, p_method, upper(left(trim(p_reference), 60)), nullif(left(trim(p_note), 300), ''), auth.uid())
  returning id into v_id;
  return v_id;
end $$;

-- Admin payouts: each organizer also carries 'verified' and 'verification_status'
-- (copy of payouts.sql; changed lines marked "verification").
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
          'verified', coalesce(vf.status = 'verified', false),                    -- verification
          'verification_status', coalesce(vf.status, 'none'),                     -- verification
          'events', coalesce((select jsonb_agg(jsonb_build_object('title', ev.title, 'starts_at', ev.starts_at,
                     'ended', ev.ended, 'gross', ev.gross, 'fee', ev.fee, 'net', ev.net) order by ev.starts_at desc)
                     from ev where ev.organizer_id = org.organizer_id), '[]'::jsonb))
          order by (org.net_ended - coalesce(p.total, 0)) desc, u.email)
        from org
        join auth.users u on u.id = org.organizer_id
        left join paid p on p.organizer_id = org.organizer_id
        left join public.organizer_payout_details d on d.user_id = org.organizer_id
        left join public.organizer_verification vf on vf.user_id = org.organizer_id), '[]'::jsonb),  -- verification
      'payouts', coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'email', u.email, 'amount', p.amount_kes,
                    'method', p.method, 'reference', p.reference, 'note', p.note, 'paid_at', p.paid_at)
                    order by p.paid_at desc)
                  from (select * from public.payouts order by paid_at desc limit 100) p
                  join auth.users u on u.id = p.organizer_id), '[]'::jsonb)
    )
  );
end $$;

-- Admin overview: each event also carries 'organizer_verification' ('none', 'pending',
-- 'verified' or 'rejected') for the Approvals tab (copy of approval.sql, one line added).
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
           coalesce((select vf.status from public.organizer_verification vf where vf.user_id = e.organizer_id),
                    'none') as organizer_verification,  -- verification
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
             o.sms_sent_at, o.sms_error  -- from sms.sql
      from public.orders o join public.events e on e.id = o.event_id
      order by o.created_at desc limit 100
    ) r), '[]'::jsonb)
  ) into result;
  return result;
end $$;

-- Grants. admin_record_payout, admin_payouts and admin_overview keep their existing grants.
revoke execute on function public.mask_id_number(text) from public, anon, authenticated;
revoke execute on function public.submit_verification(text, text, text, text), public.my_verification(),
  public.admin_verifications(), public.admin_review_verification(uuid, text, text, timestamptz) from public, anon;
grant execute on function public.submit_verification(text, text, text, text), public.my_verification(),
  public.admin_verifications(), public.admin_review_verification(uuid, text, text, timestamptz) to authenticated;
