-- ============ Event cover images ============
-- A public Storage bucket for event covers. The app uploads with the secret key from the server
-- (after checking the organizer owns the event), so browsers need no storage policies:
-- don't add insert/update/delete policies on storage.objects for this bucket.
-- Public buckets serve files at /storage/v1/object/public/covers/... without any select policy.

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('covers', 'covers', true, 4194304, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do nothing;
