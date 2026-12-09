-- ============ Order rate limit ============
-- Run after schema.sql. Orders are created only by the ShangwePass server (secret key),
-- which passes the buyer's IP: at most 10 orders per address per 10 minutes.
create table public.order_attempts (
  id bigint generated always as identity primary key,
  client_ip text not null,
  created_at timestamptz not null default now()
);
create index order_attempts_ip_idx on public.order_attempts(client_ip, created_at);
alter table public.order_attempts enable row level security;
revoke all on public.order_attempts from anon, authenticated;

create function public.create_order_limited(
  p_client_ip text, p_event_id uuid, p_items jsonb, p_buyer_name text, p_buyer_email text, p_buyer_phone text
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare ip text := coalesce(nullif(trim(p_client_ip), ''), 'unknown');
begin
  delete from public.order_attempts where created_at < now() - interval '1 day';
  if (select count(*) from public.order_attempts
      where client_ip = ip and created_at > now() - interval '10 minutes') >= 10 then
    raise exception 'TOO_MANY_ATTEMPTS';
  end if;
  insert into public.order_attempts (client_ip) values (ip);
  return public.create_order(p_event_id, p_items, p_buyer_name, p_buyer_email, p_buyer_phone);
end $$;

revoke execute on function public.create_order(uuid, jsonb, text, text, text) from public, anon, authenticated;
revoke execute on function public.create_order_limited(text, uuid, jsonb, text, text, text) from public, anon, authenticated;
grant execute on function public.create_order_limited(text, uuid, jsonb, text, text, text) to service_role;
grant execute on function public.create_order(uuid, jsonb, text, text, text) to service_role;
