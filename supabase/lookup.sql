-- ============ Find my tickets ============
-- A buyer who lost their ticket page gets it back with the phone number they paid with
-- plus the M-Pesa code from their payment SMS. Only the ShangwePass server may call this
-- (secret key), and each address gets 10 tries per 10 minutes so codes can't be guessed.
create table if not exists public.lookup_attempts (
  id bigint generated always as identity primary key,
  client_ip text not null,
  created_at timestamptz not null default now()
);
create index if not exists lookup_attempts_ip_idx on public.lookup_attempts(client_ip, created_at);
alter table public.lookup_attempts enable row level security;
revoke all on public.lookup_attempts from anon, authenticated;

create or replace function public.find_order(p_client_ip text, p_phone text, p_receipt text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare ip text := coalesce(nullif(trim(p_client_ip), ''), 'unknown'); o record;
begin
  delete from public.lookup_attempts where created_at < now() - interval '1 day';
  if (select count(*) from public.lookup_attempts
      where client_ip = ip and created_at > now() - interval '10 minutes') >= 10 then
    raise exception 'TOO_MANY_LOOKUPS';
  end if;
  insert into public.lookup_attempts (client_ip) values (ip);
  select id, access_token into o from public.orders
    where buyer_phone = p_phone and mpesa_receipt = upper(trim(p_receipt))
      and status in ('paid', 'needs_refund')
    limit 1;
  if not found then return null; end if;
  return jsonb_build_object('order_id', o.id, 'access_token', o.access_token);
end $$;

revoke execute on function public.find_order(text, text, text) from public, anon, authenticated;
grant execute on function public.find_order(text, text, text) to service_role;
