-- ============ Email codes for signing in and creating accounts ============
-- Run after protect.sql. Organizers, gate staff and admins sign in with their password AND a
-- 6-digit code emailed to them; new accounts are confirmed by typing a code. The server sends
-- the codes (Gmail) and checks them here.
--
-- The website alone isn't enough: someone with a stolen password could call the database API
-- directly. So once "otp_required" is switched on, every signed-in database request must come
-- from a session that passed a code (public.require_verified_session, run by PostgREST before
-- each request). Switch it on only after codes are being delivered:
--   update public.app_flags set enabled = true where name = 'otp_required';

create table if not exists public.app_flags (
  name text primary key,
  enabled boolean not null default false
);
insert into public.app_flags (name) values ('otp_required') on conflict (name) do nothing;

create table if not exists public.login_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  purpose text not null check (purpose in ('signin', 'signup')),
  code_hash text not null,
  attempts integer not null default 0,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '10 minutes',
  used_at timestamptz
);
create index if not exists login_codes_user on public.login_codes (user_id, purpose, created_at desc);

create table if not exists public.verified_sessions (
  session_id uuid primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  verified_at timestamptz not null default now()
);

-- Wrong passwords and wrong codes, for the guessing limits below.
create table if not exists public.auth_failures (
  id bigint generated always as identity primary key,
  kind text not null check (kind in ('password', 'code')),
  client_ip text not null,
  email text not null,
  created_at timestamptz not null default now()
);
create index if not exists auth_failures_ip on public.auth_failures (kind, client_ip, created_at);
create index if not exists auth_failures_email on public.auth_failures (kind, email, created_at);

alter table public.app_flags enable row level security;
alter table public.login_codes enable row level security;
alter table public.verified_sessions enable row level security;
alter table public.auth_failures enable row level security;
revoke all on public.app_flags, public.login_codes, public.verified_sessions, public.auth_failures
  from public, anon, authenticated;

-- Server only: true when an email had 10 wrong tries, or one connection 30, in 15 minutes.
create or replace function public.auth_blocked(p_kind text, p_ip text, p_email text) returns boolean
language sql stable security definer set search_path = '' as $$
  select (select count(*) from public.auth_failures where kind = p_kind and email = lower(trim(p_email))
            and created_at > now() - interval '15 minutes') >= 10
      or (select count(*) from public.auth_failures where kind = p_kind and client_ip = coalesce(nullif(p_ip, ''), 'unknown')
            and created_at > now() - interval '15 minutes') >= 30;
$$;

create or replace function public.auth_failed(p_kind text, p_ip text, p_email text) returns void
language sql security definer set search_path = '' as $$
  insert into public.auth_failures (kind, client_ip, email)
    values (p_kind, coalesce(nullif(p_ip, ''), 'unknown'), lower(trim(p_email)));
  delete from public.auth_failures where created_at < now() - interval '2 days';
$$;

-- Server only: a new 6-digit code for this person (earlier unused ones stop working).
-- At most 5 codes an hour per person, so nobody can flood an inbox.
create or replace function public.issue_login_code(p_user_id uuid, p_purpose text) returns text
language plpgsql security definer set search_path = '' as $$
declare v_code text;
begin
  if (select count(*) from public.login_codes where user_id = p_user_id
        and created_at > now() - interval '1 hour') >= 5 then
    raise exception 'CODE_LIMIT';
  end if;
  update public.login_codes set used_at = now()
    where user_id = p_user_id and purpose = p_purpose and used_at is null;
  v_code := lpad((('x' || encode(extensions.gen_random_bytes(4), 'hex'))::bit(32)::bigint % 1000000)::text, 6, '0');
  insert into public.login_codes (user_id, purpose, code_hash)
    values (p_user_id, p_purpose, encode(extensions.digest(p_user_id::text || ':' || v_code, 'sha256'), 'hex'));
  delete from public.login_codes where created_at < now() - interval '2 days';
  return v_code;
end $$;

-- Server only: 'ok', 'wrong', 'expired', 'too_many' or 'locked'. A code works once, for 10 minutes;
-- 5 wrong tries end it, and 15 wrong codes in a day lock code sign-in for the account for a day.
create or replace function public.verify_login_code(p_user_id uuid, p_purpose text, p_code text) returns text
language plpgsql security definer set search_path = '' as $$
declare c record;
begin
  if (select coalesce(sum(attempts), 0) from public.login_codes
        where user_id = p_user_id and created_at > now() - interval '24 hours') >= 15 then
    return 'locked';
  end if;
  select * into c from public.login_codes
    where user_id = p_user_id and purpose = p_purpose and used_at is null
    order by created_at desc limit 1 for update;
  if c is null or c.expires_at < now() then return 'expired'; end if;
  if c.attempts >= 5 then return 'too_many'; end if;
  update public.login_codes set attempts = attempts + 1 where id = c.id;
  if c.code_hash <> encode(extensions.digest(p_user_id::text || ':' || regexp_replace(coalesce(p_code, ''), '\D', '', 'g'),
                                             'sha256'), 'hex') then
    return case when c.attempts + 1 >= 5 then 'too_many' else 'wrong' end;
  end if;
  -- The right code doesn't count as a wrong try.
  update public.login_codes set used_at = now(), attempts = attempts - 1 where id = c.id;
  return 'ok';
end $$;

-- Server only: this login session passed a code (or an emailed link).
create or replace function public.mark_session_verified(p_session_id uuid, p_user_id uuid) returns void
language sql security definer set search_path = '' as $$
  insert into public.verified_sessions (session_id, user_id) values (p_session_id, p_user_id)
    on conflict (session_id) do nothing;
  delete from public.verified_sessions v
    where v.verified_at < now() - interval '1 day'
      and not exists (select 1 from auth.sessions s where s.id = v.session_id);
$$;

-- Server only: the account behind an email, for codes to accounts that can't sign in yet.
create or replace function public.find_account(p_email text) returns jsonb
language sql stable security definer set search_path = '' as $$
  select jsonb_build_object('id', u.id, 'confirmed', u.email_confirmed_at is not null)
  from auth.users u where lower(u.email) = lower(trim(p_email)) limit 1;
$$;

-- Server only: whether codes are required right now.
create or replace function public.otp_required() returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce((select enabled from public.app_flags where name = 'otp_required'), false);
$$;

revoke execute on function public.issue_login_code(uuid, text), public.verify_login_code(uuid, text, text),
  public.mark_session_verified(uuid, uuid), public.find_account(text), public.otp_required(),
  public.auth_blocked(text, text, text), public.auth_failed(text, text, text)
  from public, anon, authenticated;
grant execute on function public.issue_login_code(uuid, text), public.verify_login_code(uuid, text, text),
  public.mark_session_verified(uuid, uuid), public.find_account(text), public.otp_required(),
  public.auth_blocked(text, text, text), public.auth_failed(text, text, text)
  to service_role;

-- Runs before every database API request. Signed-in requests must come from a verified session
-- once codes are required. Visitors (anon) and the server (service_role) are not affected.
create or replace function public.require_verified_session() returns void
language plpgsql stable security definer set search_path = '' as $$
declare claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
begin
  if claims->>'role' is distinct from 'authenticated' then return; end if;
  if not coalesce((select enabled from public.app_flags where name = 'otp_required'), false) then return; end if;
  if not exists (select 1 from public.verified_sessions
                 where session_id = nullif(claims->>'session_id', '')::uuid) then
    raise exception 'SESSION_NOT_VERIFIED' using errcode = 'PT401',
      detail = 'Sign in again: enter the code we email you.';
  end if;
end $$;
grant execute on function public.require_verified_session() to anon, authenticated;

alter role authenticator set pgrst.db_pre_request to 'public.require_verified_session';
notify pgrst, 'reload config';
