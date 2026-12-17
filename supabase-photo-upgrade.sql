-- Adds optional, separate photos for each expiry date.
-- Existing goods and user records are not deleted or rewritten.
begin;

alter table public.expiry_goods
  add column if not exists photo_paths text[] not null default '{}'
    check (cardinality(photo_paths) <= 3 and array_position(photo_paths, null) is null);

create index if not exists expiry_goods_photo_paths_idx
  on public.expiry_goods using gin (photo_paths);

-- A private bucket; uploads are compressed JPEGs of at most 2 MiB each.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('expiry-goods-photos', 'expiry-goods-photos', false, 2097152, array['image/jpeg'])
on conflict (id) do update
set public = false, file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

-- Only authorised staff can access the bucket. Neither anonymous visitors nor
-- merely registered but unauthorised accounts are granted photo access.
drop policy if exists expiry_photo_read on storage.objects;
create policy expiry_photo_read on storage.objects
for select to authenticated using (
  bucket_id = 'expiry-goods-photos' and (select public.is_expiry_member())
);

drop policy if exists expiry_photo_insert on storage.objects;
create policy expiry_photo_insert on storage.objects
for insert to authenticated with check (
  bucket_id = 'expiry-goods-photos'
  and (select public.is_expiry_member())
  and name ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.jpg$'
);

-- Only unreferenced photos may be removed by the app, protecting any
-- photo still used by another saved record.
create or replace function public.can_remove_expiry_photo(object_name text)
returns boolean language sql stable security definer set search_path = '' as $$
  select public.is_expiry_member() and not exists (
    select 1 from public.expiry_goods where photo_paths @> array[object_name]
  );
$$;
revoke all on function public.can_remove_expiry_photo(text) from public, anon;
grant execute on function public.can_remove_expiry_photo(text) to authenticated;

drop policy if exists expiry_photo_delete on storage.objects;
create policy expiry_photo_delete on storage.objects
for delete to authenticated using (
  bucket_id = 'expiry-goods-photos'
  and (select public.can_remove_expiry_photo(name))
);

-- Restrictive guards also protect this new bucket if the project has an
-- older permissive Storage policy. Other buckets are unaffected.
drop policy if exists expiry_photo_anon_guard on storage.objects;
create policy expiry_photo_anon_guard on storage.objects as restrictive
for all to anon using (bucket_id <> 'expiry-goods-photos')
with check (bucket_id <> 'expiry-goods-photos');

drop policy if exists expiry_photo_staff_guard on storage.objects;
create policy expiry_photo_staff_guard on storage.objects as restrictive
for all to authenticated using (
  bucket_id <> 'expiry-goods-photos' or (select public.is_expiry_member())
) with check (
  bucket_id <> 'expiry-goods-photos' or (select public.is_expiry_member())
);

drop policy if exists expiry_photo_no_overwrite on storage.objects;
create policy expiry_photo_no_overwrite on storage.objects as restrictive
for update to authenticated using (bucket_id <> 'expiry-goods-photos')
with check (bucket_id <> 'expiry-goods-photos');

drop policy if exists expiry_photo_shared_guard on storage.objects;
create policy expiry_photo_shared_guard on storage.objects as restrictive
for delete to authenticated using (
  bucket_id <> 'expiry-goods-photos'
  or (select public.can_remove_expiry_photo(name))
);

-- Atomically edit the original batch and add up to 99 new expiry dates.
-- All new dates share product details, but each has its own photos.
create or replace function public.save_expiry_goods_edit(
  p_id uuid, p_expected timestamptz, p_entries jsonb
)
returns integer language plpgsql security invoker set search_path = '' as $$
declare
  first_entry jsonb;
  entry jsonb;
  existing_id uuid;
  entry_count integer;
begin
  if not public.is_expiry_member() then
    raise exception 'Access denied';
  end if;
  if p_entries is null or jsonb_typeof(p_entries) <> 'array' then
    raise exception 'Invalid entries';
  end if;
  entry_count := jsonb_array_length(p_entries);
  if entry_count not between 1 and 100 then
    raise exception 'Invalid entry count';
  end if;
  select id into existing_id
    from public.expiry_goods
   where id = p_id and updated_at = p_expected
   for update;
  if not found then
    return 0;
  end if;
  first_entry := p_entries -> 0;

  update public.expiry_goods
     set record_date = (first_entry->>'record_date')::date,
         expiry_date = (first_entry->>'expiry_date')::date,
         goods_name = first_entry->>'goods_name',
         goods_code = first_entry->>'goods_code',
         storage_location = first_entry->>'storage_location',
         note = first_entry->>'note',
         quantity = (first_entry->>'quantity')::integer,
         quantity_unit = first_entry->>'quantity_unit',
         box_qty = (first_entry->>'box_qty')::integer,
         bucket_qty = (first_entry->>'bucket_qty')::integer,
         photo_paths = array(select jsonb_array_elements_text(first_entry->'photo_paths'))
   where id = p_id;

  for entry in select value from jsonb_array_elements(p_entries) with ordinality as e(value, ord)
                where ord > 1 order by ord
  loop
    insert into public.expiry_goods (
      record_date, expiry_date, goods_name, goods_code, storage_location, note,
      quantity, quantity_unit, box_qty, bucket_qty, photo_paths
    ) values (
      (entry->>'record_date')::date, (entry->>'expiry_date')::date,
      first_entry->>'goods_name', first_entry->>'goods_code',
      first_entry->>'storage_location', first_entry->>'note',
      (entry->>'quantity')::integer, entry->>'quantity_unit',
      (entry->>'box_qty')::integer, (entry->>'bucket_qty')::integer,
      array(select jsonb_array_elements_text(entry->'photo_paths'))
    );
  end loop;
  return entry_count;
end;
$$;
revoke all on function public.save_expiry_goods_edit(uuid,timestamptz,jsonb) from public, anon;
grant execute on function public.save_expiry_goods_edit(uuid,timestamptz,jsonb) to authenticated;

notify pgrst, 'reload schema';
commit;
