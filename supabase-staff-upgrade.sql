-- Staff permission management for GoodsExpiry-System.
-- Run after the quantity and photo migrations; preserves existing records.
begin;

alter table public.expiry_members
  add column if not exists can_edit boolean not null default true,
  add column if not exists can_add boolean,
  add column if not exists can_delete boolean,
  add column if not exists can_handle boolean,
  add column if not exists can_export boolean,
  add column if not exists enabled boolean not null default true;
-- Existing employees keep their previous permissions, including any read-only members.
update public.expiry_members set
  can_add=coalesce(can_add,can_edit),
  can_delete=coalesce(can_delete,can_edit),
  can_handle=coalesce(can_handle,can_edit),
  can_export=coalesce(can_export,can_edit)
where can_add is null or can_delete is null or can_handle is null or can_export is null;
alter table public.expiry_members alter column can_add set default false, alter column can_add set not null;
alter table public.expiry_members alter column can_edit set default false, alter column can_edit set not null;
alter table public.expiry_members alter column can_delete set default false, alter column can_delete set not null;
alter table public.expiry_members alter column can_handle set default false, alter column can_handle set not null;
alter table public.expiry_members alter column can_export set default false, alter column can_export set not null;
alter table public.expiry_members enable row level security;
revoke all on public.expiry_members from public, anon, authenticated;

-- Administrator is bound to a verified Auth UUID, not to user-supplied metadata.
-- Bootstrap separately in the SQL Editor after confirming the owner's Auth UUID.
create table if not exists public.expiry_staff_admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);
alter table public.expiry_staff_admins enable row level security;
revoke all on public.expiry_staff_admins from public, anon, authenticated;

create or replace function public.get_expiry_permissions()
returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'admin', a.user_id is not null,
    'add', m.can_add or a.user_id is not null,
    'edit', m.can_edit or a.user_id is not null,
    'delete', m.can_delete or a.user_id is not null,
    'handle', m.can_handle or a.user_id is not null,
    'export', m.can_export or a.user_id is not null
  )
  from public.expiry_members m
  join auth.users u on lower(u.email)=m.email
  left join public.expiry_staff_admins a on a.user_id=u.id
  where u.id=(select auth.uid()) and u.email_confirmed_at is not null and m.enabled;
$$;
revoke all on function public.get_expiry_permissions() from public, anon;
grant execute on function public.get_expiry_permissions() to authenticated;

create or replace function public.is_expiry_member()
returns boolean language sql stable security definer set search_path = '' as $$
  select public.get_expiry_permissions() is not null;
$$;
revoke all on function public.is_expiry_member() from public, anon;
grant execute on function public.is_expiry_member() to authenticated;

create or replace function public.has_expiry_permission(p_permission text)
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((public.get_expiry_permissions()->>p_permission)::boolean,false);
$$;
revoke all on function public.has_expiry_permission(text) from public, anon;
grant execute on function public.has_expiry_permission(text) to authenticated;

create or replace function public.can_edit_expiry_goods()
returns boolean language sql stable security definer set search_path = '' as $$
  select public.has_expiry_permission('edit');
$$;
revoke all on function public.can_edit_expiry_goods() from public, anon;
grant execute on function public.can_edit_expiry_goods() to authenticated;

-- The administrator may list and manage membership, but cannot revoke their own admin account.
create or replace function public.list_expiry_staff()
returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.has_expiry_permission('admin') then
    raise exception 'Access denied' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'email',m.email,'enabled',m.enabled,
      'admin',a.user_id is not null,
      'add',m.can_add or a.user_id is not null,
      'edit',m.can_edit or a.user_id is not null,
      'delete',m.can_delete or a.user_id is not null,
      'handle',m.can_handle or a.user_id is not null,
      'export',m.can_export or a.user_id is not null,
      'confirmed',u.email_confirmed_at is not null
    ) order by (a.user_id is not null) desc,m.email)
    from public.expiry_members m
    left join auth.users u on lower(u.email)=m.email
    left join public.expiry_staff_admins a on a.user_id=u.id
  ),'[]'::jsonb);
end;
$$;
revoke all on function public.list_expiry_staff() from public, anon;
grant execute on function public.list_expiry_staff() to authenticated;

create or replace function public.save_expiry_staff(
  p_email text, p_enabled boolean, p_add boolean, p_edit boolean,
  p_delete boolean, p_handle boolean, p_export boolean, p_new boolean
) returns boolean language plpgsql security definer set search_path = '' as $$
declare email_norm text := lower(trim(p_email));
begin
  if not public.has_expiry_permission('admin') then
    raise exception 'Access denied' using errcode='42501';
  end if;
  if email_norm is null or email_norm='' or length(email_norm)>254
    or p_enabled is null or p_add is null or p_edit is null or p_delete is null
    or p_handle is null or p_export is null or p_new is null then
    raise exception 'Invalid employee settings';
  end if;
  if exists(select 1 from public.expiry_staff_admins a join auth.users u on u.id=a.user_id where lower(u.email)=email_norm) then
    raise exception 'Administrator permissions cannot be changed here' using errcode='42501';
  end if;
  if p_new then
    if not exists(select 1 from auth.users u where lower(u.email)=email_norm and u.email_confirmed_at is not null) then
      raise exception 'A confirmed login account must exist first';
    end if;
    insert into public.expiry_members(email,enabled,can_add,can_edit,can_delete,can_handle,can_export)
      values(email_norm,p_enabled,p_add,p_edit,p_delete,p_handle,p_export);
  else
    update public.expiry_members set enabled=p_enabled,can_add=p_add,can_edit=p_edit,
       can_delete=p_delete,can_handle=p_handle,can_export=p_export
      where email=email_norm;
    if not found then raise exception 'Employee not found'; end if;
  end if;
  return true;
end;
$$;
revoke all on function public.save_expiry_staff(text,boolean,boolean,boolean,boolean,boolean,boolean,boolean) from public, anon;
grant execute on function public.save_expiry_staff(text,boolean,boolean,boolean,boolean,boolean,boolean,boolean) to authenticated;

-- Record permissions are enforced server-side, including requests outside the website.
alter table public.expiry_goods enable row level security;
revoke all on public.expiry_goods from public, anon, authenticated;
grant select,insert,update,delete on public.expiry_goods to authenticated;
drop policy if exists expiry_member_access on public.expiry_goods;
create policy expiry_member_access on public.expiry_goods
  for select to authenticated using ((select public.is_expiry_member()));
drop policy if exists expiry_member_read_guard on public.expiry_goods;
create policy expiry_member_read_guard on public.expiry_goods as restrictive
  for select to authenticated using ((select public.is_expiry_member()));

drop policy if exists expiry_editor_insert on public.expiry_goods;
create policy expiry_editor_insert on public.expiry_goods
  for insert to authenticated with check ((select public.has_expiry_permission('add')));
drop policy if exists expiry_editor_insert_guard on public.expiry_goods;
create policy expiry_editor_insert_guard on public.expiry_goods as restrictive
  for insert to authenticated with check ((select public.has_expiry_permission('add')));
drop policy if exists expiry_editor_update on public.expiry_goods;
create policy expiry_editor_update on public.expiry_goods
  for update to authenticated using ((select public.has_expiry_permission('edit')) or (select public.has_expiry_permission('handle')))
  with check ((select public.has_expiry_permission('edit')) or (select public.has_expiry_permission('handle')));
drop policy if exists expiry_editor_update_guard on public.expiry_goods;
create policy expiry_editor_update_guard on public.expiry_goods as restrictive
  for update to authenticated using ((select public.has_expiry_permission('edit')) or (select public.has_expiry_permission('handle')))
  with check ((select public.has_expiry_permission('edit')) or (select public.has_expiry_permission('handle')));
drop policy if exists expiry_editor_delete on public.expiry_goods;
create policy expiry_editor_delete on public.expiry_goods
  for delete to authenticated using ((select public.has_expiry_permission('delete')));
drop policy if exists expiry_editor_delete_guard on public.expiry_goods;
create policy expiry_editor_delete_guard on public.expiry_goods as restrictive
  for delete to authenticated using ((select public.has_expiry_permission('delete')));

-- Separate the two UPDATE permissions: records vs handled status, even for direct API requests.
create or replace function public.guard_expiry_goods_fields()
returns trigger language plpgsql security invoker set search_path = '' as $$
begin
  if current_user in ('authenticated','anon') then
    if tg_op='INSERT' then
      if not public.has_expiry_permission('add') then
        raise exception 'Adding records is not permitted' using errcode='42501';
      end if;
      if new.handled and not public.has_expiry_permission('handle') then
        raise exception 'Changing handled status is not permitted' using errcode='42501';
      end if;
    else
      if new.id is distinct from old.id or new.created_at is distinct from old.created_at then
        raise exception 'Record identity cannot be changed' using errcode='42501';
      end if;
      if new.handled is distinct from old.handled and not public.has_expiry_permission('handle') then
        raise exception 'Changing handled status is not permitted' using errcode='42501';
      end if;
      if (to_jsonb(new)-array['handled','updated_at']) is distinct from (to_jsonb(old)-array['handled','updated_at'])
        and not public.has_expiry_permission('edit') then
        raise exception 'Editing records is not permitted' using errcode='42501';
      end if;
      -- Do not accept client-supplied version timestamps.
      new.updated_at=clock_timestamp();
    end if;
  end if;
  return new;
end;
$$;
revoke all on function public.guard_expiry_goods_fields() from public, anon, authenticated;
drop trigger if exists expiry_goods_permission_guard on public.expiry_goods;
create trigger expiry_goods_permission_guard before insert or update on public.expiry_goods
  for each row execute function public.guard_expiry_goods_fields();

-- Photo uploads require add or edit; unreferenced-photo cleanup requires a record write permission.
drop policy if exists expiry_photo_editor_insert on storage.objects;
create policy expiry_photo_editor_insert on storage.objects as restrictive for insert to authenticated
  with check (bucket_id <> 'expiry-goods-photos' or (select public.has_expiry_permission('add')) or (select public.has_expiry_permission('edit')));
drop policy if exists expiry_photo_editor_delete on storage.objects;
create policy expiry_photo_editor_delete on storage.objects as restrictive for delete to authenticated
  using (bucket_id <> 'expiry-goods-photos' or (select public.has_expiry_permission('add')) or (select public.has_expiry_permission('edit')) or (select public.has_expiry_permission('delete')));

create or replace function public.can_remove_expiry_photo(object_name text)
returns boolean language sql stable security definer set search_path = '' as $$
  select (public.has_expiry_permission('add') or public.has_expiry_permission('edit') or public.has_expiry_permission('delete'))
    and not exists (select 1 from public.expiry_goods where photo_paths @> array[object_name]);
$$;
revoke all on function public.can_remove_expiry_photo(text) from public, anon;
grant execute on function public.can_remove_expiry_photo(text) to authenticated;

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
  if not public.has_expiry_permission('edit') then
    raise exception 'Access denied';
  end if;
  if p_entries is null or jsonb_typeof(p_entries) <> 'array' then
    raise exception 'Invalid entries';
  end if;
  entry_count := jsonb_array_length(p_entries);
  if entry_count not between 1 and 100 then
    raise exception 'Invalid entry count';
  end if;
  if entry_count > 1 and not public.has_expiry_permission('add') then
    raise exception 'Adding new dates is not permitted' using errcode = '42501';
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

-- Administrator setup: verify the intended account in Authentication > Users first.
-- INSERT INTO public.expiry_staff_admins(user_id) VALUES ('REPLACE-WITH-CONFIRMED-AUTH-USER-ID') ON CONFLICT DO NOTHING;
