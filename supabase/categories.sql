-- ============ Event categories ============
-- Run after schema.sql and approval.sql. Safe to run more than once.
-- The list must match CATEGORIES in shangwepass/fmt.py.

alter table public.events
  add column if not exists category text not null default 'other';

alter table public.events drop constraint if exists events_category_check;
alter table public.events add constraint events_category_check check (category in (
  'music', 'nightlife', 'comedy', 'arts', 'sports', 'festival', 'faith', 'business', 'food', 'family', 'other'));

create index if not exists events_category_idx on public.events(category);

-- Organizers only have update rights on listed columns (see schema.sql): add the new one.
-- Insert is already allowed on the whole row for signed-in users (RLS checks the organizer).
grant update (category) on public.events to authenticated;
