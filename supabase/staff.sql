-- Gate staff: people an organizer allows to scan tickets for one event.
-- Staff can check tickets in. They cannot see sales, money, orders or buyer details:
-- they get no table access at all, only the functions below.

create table if not exists public.event_staff (
  event_id uuid not null references public.events(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  added_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (event_id, user_id)
);
create index if not exists event_staff_user_idx on public.event_staff(user_id);
create index if not exists event_staff_added_by_idx on public.event_staff(added_by);
alter table public.event_staff enable row level security;  -- no policies: only the functions below touch it
revoke all on public.event_staff from anon, authenticated;

-- Organizer adds a staff member by the email they signed up with.
create or replace function public.add_event_staff(p_event_id uuid, p_email text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_user uuid;
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  select id into v_user from auth.users where lower(email) = lower(trim(p_email)) limit 1;
  if v_user is null then raise exception 'STAFF_NO_ACCOUNT'; end if;
  if v_user = auth.uid() then raise exception 'STAFF_IS_YOU'; end if;
  insert into public.event_staff (event_id, user_id, added_by) values (p_event_id, v_user, auth.uid())
    on conflict do nothing;
  return jsonb_build_object('result', 'ok');
end $$;

create or replace function public.remove_event_staff(p_event_id uuid, p_user_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  delete from public.event_staff where event_id = p_event_id and user_id = p_user_id;
end $$;

-- Organizer: who can scan this event.
create or replace function public.list_event_staff(p_event_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.events where id = p_event_id and organizer_id = auth.uid()) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('user_id', s.user_id, 'email', u.email,
                                                       'added_at', s.created_at) order by s.created_at)
                   from public.event_staff s join auth.users u on u.id = s.user_id
                   where s.event_id = p_event_id), '[]'::jsonb);
end $$;

-- Staff: the events I scan for (name, date, place only).
create or replace function public.my_staff_events() returns jsonb
language sql stable security definer set search_path = '' as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'title', e.title, 'starts_at', e.starts_at,
                                               'venue', e.venue, 'city', e.city) order by e.starts_at), '[]'::jsonb)
  from public.event_staff s join public.events e on e.id = s.event_id
  where s.user_id = auth.uid();
$$;

-- Scanner page: event basics if I'm the organizer or staff; null otherwise.
create or replace function public.scanner_event(p_event_id uuid) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('id', e.id, 'title', e.title, 'is_organizer', e.organizer_id = auth.uid())
  from public.events e
  where e.id = p_event_id
    and (e.organizer_id = auth.uid()
         or exists (select 1 from public.event_staff s where s.event_id = e.id and s.user_id = auth.uid()));
$$;

-- Check-in: organizer or that event's staff.
create or replace function public.check_in_ticket(p_event_id uuid, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare rec record; v_code text := upper(trim(p_code));
begin
  if not exists (select 1 from public.events e where e.id = p_event_id
                 and (e.organizer_id = auth.uid()
                      or exists (select 1 from public.event_staff s where s.event_id = e.id and s.user_id = auth.uid()))) then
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

revoke execute on function public.add_event_staff(uuid, text), public.remove_event_staff(uuid, uuid),
  public.list_event_staff(uuid), public.my_staff_events(), public.scanner_event(uuid) from public, anon;
grant execute on function public.add_event_staff(uuid, text), public.remove_event_staff(uuid, uuid),
  public.list_event_staff(uuid), public.my_staff_events(), public.scanner_event(uuid),
  public.check_in_ticket(uuid, text) to authenticated;
