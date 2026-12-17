-- Add independent quantities (legacy records remain valid).
-- Run once in the Supabase project's SQL Editor before publishing.
alter table public.expiry_goods
add column if not exists box_qty integer check (box_qty >= 0),
add column if not exists bucket_qty integer check (bucket_qty >= 0);

notify pgrst, 'reload schema';
