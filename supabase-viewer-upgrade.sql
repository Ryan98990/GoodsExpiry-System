-- Read-only employee permissions for GoodsExpiry-System.
-- Preserves all existing records, photos and employee write permissions.
-- Run once in Supabase SQL Editor BEFORE publishing the new website.
begin;

alter table public.expiry_members
  add column if not exists can_edit boolean not null default true;
alter table public.expiry_members enable row level security;
revoke all on public.expiry_members from anon, authenticated;

-- Only a confirmed, authorised user with can_edit=true may write.
create or replace function public.can_edit_expiry_goods()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.expiry_members m
    join auth.users u on lower(u.email) = m.email
    where u.id = (select auth.uid())
      and u.email_confirmed_at is not null
      and m.can_edit
  );
$$;
revoke all on function public.can_edit_expiry_goods() from public, anon;
grant execute on function public.can_edit_expiry_goods() to authenticated;

alter table public.expiry_goods enable row level security;
drop policy if exists expiry_member_access on public.expiry_goods;
create policy expiry_member_access on public.expiry_goods
  for select to authenticated using ((select public.is_expiry_member()));

-- Restrictive guards disallow writes even if another permissive policy exists.
drop policy if exists expiry_member_read_guard on public.expiry_goods;
create policy expiry_member_read_guard on public.expiry_goods as restrictive
  for select to authenticated using ((select public.is_expiry_member()));

drop policy if exists expiry_editor_insert on public.expiry_goods;
create policy expiry_editor_insert on public.expiry_goods
  for insert to authenticated with check ((select public.can_edit_expiry_goods()));
drop policy if exists expiry_editor_update on public.expiry_goods;
create policy expiry_editor_update on public.expiry_goods
  for update to authenticated using ((select public.can_edit_expiry_goods()))
  with check ((select public.can_edit_expiry_goods()));
drop policy if exists expiry_editor_delete on public.expiry_goods;
create policy expiry_editor_delete on public.expiry_goods
  for delete to authenticated using ((select public.can_edit_expiry_goods()));

drop policy if exists expiry_editor_insert_guard on public.expiry_goods;
create policy expiry_editor_insert_guard on public.expiry_goods as restrictive
  for insert to authenticated with check ((select public.can_edit_expiry_goods()));
drop policy if exists expiry_editor_update_guard on public.expiry_goods;
create policy expiry_editor_update_guard on public.expiry_goods as restrictive
  for update to authenticated using ((select public.can_edit_expiry_goods()))
  with check ((select public.can_edit_expiry_goods()));
drop policy if exists expiry_editor_delete_guard on public.expiry_goods;
create policy expiry_editor_delete_guard on public.expiry_goods as restrictive
  for delete to authenticated using ((select public.can_edit_expiry_goods()));

-- Existing photo SELECT access is unchanged. Block viewer uploads and deletes.
drop policy if exists expiry_photo_editor_insert on storage.objects;
create policy expiry_photo_editor_insert on storage.objects as restrictive
  for insert to authenticated with check (
    bucket_id <> 'expiry-goods-photos' or (select public.can_edit_expiry_goods())
  );
drop policy if exists expiry_photo_editor_delete on storage.objects;
create policy expiry_photo_editor_delete on storage.objects as restrictive
  for delete to authenticated using (
    bucket_id <> 'expiry-goods-photos' or (select public.can_edit_expiry_goods())
  );
-- Existing expiry_photo_no_overwrite already blocks photo updates.

create or replace function public.can_remove_expiry_photo(object_name text)
returns boolean language sql stable security definer set search_path = '' as $$
  select public.can_edit_expiry_goods() and not exists (
    select 1 from public.expiry_goods where photo_paths @> array[object_name]
  );
$$;
revoke all on function public.can_remove_expiry_photo(text) from public, anon;
grant execute on function public.can_remove_expiry_photo(text) to authenticated;

-- The existing atomic edit-and-add-dates function also checks editor access.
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
  if not public.can_edit_expiry_goods() then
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

-- To add a read-only employee later, first create the account in Authentication.
-- INSERT INTO public.expiry_members (email, can_edit)
-- VALUES (lower('employee@example.com'), false)
-- ON CONFLICT (email) DO UPDATE SET can_edit = excluded.can_edit;
