-- Lets the platform admin confirm an organizer's email by hand, for people whose
-- confirmation email never arrived or whose link didn't open. Run after admin.sql.
create or replace function public.admin_confirm_email(p_user_id uuid) returns text
language plpgsql security definer set search_path = '' as $$
declare v_email text;
begin
  if not public.is_platform_admin() then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  update auth.users set email_confirmed_at = now()
    where id = p_user_id and email_confirmed_at is null
    returning email into v_email;
  return v_email;
end $$;
revoke execute on function public.admin_confirm_email(uuid) from public, anon;
grant execute on function public.admin_confirm_email(uuid) to authenticated;
