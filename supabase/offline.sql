-- Offline gate scanning.
-- While online, the scanner downloads the event's tickets (scanner_offline_pack) so it can check
-- tickets with no signal. Scans made offline are sent later with the time they happened
-- (check_in_ticket_offline); a ticket let in at two offline gates comes back as a conflict.

alter table public.checkin_attempts add column if not exists offline boolean not null default false;

-- The check itself, at a given moment: now() for live scans, the scan time for offline ones.
create or replace function public.check_in_ticket_at(p_event_id uuid, p_code text, p_at timestamptz)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare rec record; v_in text := upper(btrim(coalesce(p_code, ''))); v_code text := v_in;
        v_parts text[]; v_live boolean := false; v_counter bigint;
        v_now bigint := floor(extract(epoch from p_at) / 30);
begin
  if not exists (select 1 from public.events e where e.id = p_event_id
                 and (e.organizer_id = auth.uid()
                      or exists (select 1 from public.event_staff s where s.event_id = e.id and s.user_id = auth.uid()))) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  if v_in ~ '^SP-[0-9A-F]{6}-[0-9A-F]{6}\.[0-9]{1,12}\.[0-9A-F]{10}$' then
    v_parts := string_to_array(v_in, '.');
    v_code := v_parts[1]; v_counter := v_parts[2]::bigint; v_live := true;
  end if;
  select tk.id, tk.code, tk.event_id, tk.holder_name, tk.checked_in_at, tk.transferred_at, tk.qr_secret,
         tt.name as type_name into rec
    from public.tickets tk
    join public.ticket_types tt on tt.id = tk.ticket_type_id
    join public.orders o on o.id = tk.order_id
    where tk.code = v_code and o.status = 'paid' for update of tk;
  if not found then return jsonb_build_object('result', 'not_found', 'code', v_code); end if;
  if v_live and upper(left(encode(extensions.hmac(convert_to(v_code || '.' || v_counter, 'UTF8'),
                                                  rec.qr_secret, 'sha256'), 'hex'), 10)) <> v_parts[3] then
    return jsonb_build_object('result', 'not_found', 'code', v_code);
  end if;
  if rec.event_id <> p_event_id then return jsonb_build_object('result', 'wrong_event', 'code', v_code); end if;
  if rec.transferred_at is not null then
    return jsonb_build_object('result', 'transferred', 'code', rec.code, 'type', rec.type_name);
  end if;
  if v_live and (v_counter < v_now - 4 or v_counter > v_now + 2) then
    return jsonb_build_object('result', 'old_qr', 'code', rec.code, 'type', rec.type_name);
  end if;
  if rec.checked_in_at is not null then
    return jsonb_build_object('result', 'already_checked_in', 'code', rec.code, 'holder_name', rec.holder_name,
                              'type', rec.type_name, 'checked_in_at', rec.checked_in_at, 'typed', not v_live);
  end if;
  update public.tickets set checked_in_at = p_at, checked_in_by = auth.uid() where id = rec.id;
  return jsonb_build_object('result', 'ok', 'code', rec.code, 'holder_name', rec.holder_name,
                            'type', rec.type_name, 'typed', not v_live);
end $$;

create or replace function public.check_in_ticket_core(p_event_id uuid, p_code text)
returns jsonb language sql security definer set search_path = '' as $$
  select public.check_in_ticket_at(p_event_id, p_code, now());
$$;

-- A scan made with no signal, sent when the phone is back online.
create or replace function public.check_in_ticket_offline(p_event_id uuid, p_code text, p_scanned_at timestamptz)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r jsonb; v_ticket record; v_typed boolean := position('.' in coalesce(p_code, '')) = 0;
begin
  -- A phone's saved scans are at most a few days old; nothing from the future.
  if p_scanned_at is null or p_scanned_at > now() + interval '5 minutes' or p_scanned_at < now() - interval '4 days' then
    raise exception 'BAD_SCAN_TIME';
  end if;
  r := public.check_in_ticket_at(p_event_id, p_code, p_scanned_at);
  select t.id, t.checked_in_at, t.checked_in_by, u.email as checked_in_by_email into v_ticket
    from public.tickets t left join auth.users u on u.id = t.checked_in_by
    where t.code = r->>'code';
  insert into public.checkin_attempts (event_id, ticket_id, code, result, typed, staff_id, offline, created_at)
    values (p_event_id, v_ticket.id, left(coalesce(r->>'code', ''), 40), r->>'result', v_typed, auth.uid(), true,
            least(p_scanned_at, now()));
  if r->>'result' = 'already_checked_in' then
    -- Same phone sending the same scan twice (a lost reply) is not a conflict.
    r := r || jsonb_build_object(
      'checked_in_by', v_ticket.checked_in_by_email,
      'conflict', not (v_ticket.checked_in_by = auth.uid()
                       and abs(extract(epoch from v_ticket.checked_in_at - p_scanned_at)) < 2));
  end if;
  return r;
end $$;

-- Everything a scanner needs to check this event's tickets with no signal.
-- t: [code, qr key (hex), holder name, ticket type, checked in?, transferred?]
create or replace function public.scanner_offline_pack(p_event_id uuid)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.events e where e.id = p_event_id
                 and (e.organizer_id = auth.uid()
                      or exists (select 1 from public.event_staff s where s.event_id = e.id and s.user_id = auth.uid()))) then
    raise exception 'NOT_YOUR_EVENT';
  end if;
  return jsonb_build_object(
    'server_now', floor(extract(epoch from clock_timestamp()) * 1000)::bigint,
    't', coalesce((
      select jsonb_agg(jsonb_build_array(tk.code, encode(tk.qr_secret, 'hex'), tk.holder_name, tt.name,
                                         tk.checked_in_at is not null, tk.transferred_at is not null))
        from public.tickets tk
        join public.ticket_types tt on tt.id = tk.ticket_type_id
        join public.orders o on o.id = tk.order_id
        where tk.event_id = p_event_id and o.status = 'paid'), '[]'::jsonb));
end $$;

revoke all on function public.check_in_ticket_at(uuid, text, timestamptz) from public, anon, authenticated;
revoke all on function public.check_in_ticket_offline(uuid, text, timestamptz) from public, anon;
revoke all on function public.scanner_offline_pack(uuid) from public, anon;
grant execute on function public.check_in_ticket_offline(uuid, text, timestamptz) to authenticated;
grant execute on function public.scanner_offline_pack(uuid) to authenticated;
