-- ============ Short ticket links ============
-- Run after schema.sql, lookup.sql and sms.sql. The ticket SMS links to APP_URL/t/<short_code>
-- instead of the long /orders/<id>?t=<token> address, so the whole SMS fits in one segment.
--
-- A short code opens the order page just like access_token does, so it is a secret: 10 characters
-- from a 31-letter alphabet without look-alikes (no 0/o, 1/l/i), about 50 bits, from a
-- cryptographic random source. Only the ShangwePass server (secret key) can turn a code into an
-- order, and each address gets 20 wrong codes per 10 minutes so codes can't be guessed.

create extension if not exists pgcrypto with schema extensions;

-- Server only: a new random short code. Rejection sampling keeps every character equally likely.
create or replace function public.new_short_code() returns text
language plpgsql volatile set search_path = '' as $$
declare
  alphabet constant text := 'abcdefghjkmnpqrstuvwxyz23456789';  -- 31 characters
  code text := '';
  b int;
begin
  while length(code) < 10 loop
    b := get_byte(extensions.gen_random_bytes(1), 0);
    if b < 248 then  -- 248 = 8 * 31: drop the top 8 values so "b % 31" has no bias
      code := code || substr(alphabet, b % 31 + 1, 1);
    end if;
  end loop;
  return code;
end $$;

revoke execute on function public.new_short_code() from public, anon, authenticated;
grant execute on function public.new_short_code() to service_role;

alter table public.orders add column if not exists short_code text;

-- Existing orders get a code too (each row gets its own: the function is volatile).
update public.orders set short_code = public.new_short_code() where short_code is null;

alter table public.orders alter column short_code set default public.new_short_code();
alter table public.orders alter column short_code set not null;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'orders_short_code_key') then
    alter table public.orders add constraint orders_short_code_key unique (short_code);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'orders_short_code_check') then
    alter table public.orders add constraint orders_short_code_check
      check (short_code ~ '^[a-hjkmnp-z2-9]{10}$');
  end if;
end $$;

-- Same table as find_order (lookup.sql); created here too in case lookup.sql wasn't run.
-- Short link misses are stored as 'shortlink:<ip>', so they don't use up Find my tickets tries.
create table if not exists public.lookup_attempts (
  id bigint generated always as identity primary key,
  client_ip text not null,
  created_at timestamptz not null default now()
);
create index if not exists lookup_attempts_ip_idx on public.lookup_attempts(client_ip, created_at);
alter table public.lookup_attempts enable row level security;
revoke all on public.lookup_attempts from anon, authenticated;

-- Server only: short code -> {order_id, access_token}, or null for an unknown code.
-- After 20 unknown codes from one address in 10 minutes, raises TOO_MANY_LOOKUPS.
create or replace function public.resolve_short_code(p_client_ip text, p_code text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  ip text := 'shortlink:' || left(coalesce(nullif(trim(p_client_ip), ''), 'unknown'), 64);
  o record;
begin
  if (select count(*) from public.lookup_attempts
      where client_ip = ip and created_at > now() - interval '10 minutes') >= 20 then
    raise exception 'TOO_MANY_LOOKUPS';
  end if;
  if p_code ~ '^[a-hjkmnp-z2-9]{10}$' then
    select id, access_token into o from public.orders where short_code = p_code;
    if found then
      return jsonb_build_object('order_id', o.id, 'access_token', o.access_token);
    end if;
  end if;
  -- Unknown code: count the miss.
  delete from public.lookup_attempts where created_at < now() - interval '1 day';
  insert into public.lookup_attempts (client_ip) values (ip);
  return null;
end $$;

revoke execute on function public.resolve_short_code(text, text) from public, anon, authenticated;
grant execute on function public.resolve_short_code(text, text) to service_role;
