-- Run once in the existing Supabase project's SQL Editor.
-- Creates a NEW table; does not modify delivery_data or any old records.
begin;

create table if not exists public.expiry_members (
  email text primary key check (email = lower(trim(email)))
);
alter table public.expiry_members enable row level security;
revoke all on public.expiry_members from anon, authenticated;

-- Only explicitly approved, verified users can access shared stock records.
create or replace function public.is_expiry_member()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.expiry_members m
    join auth.users u on lower(u.email) = m.email
    where u.id = (select auth.uid())
      and u.email_confirmed_at is not null
  );
$$;
revoke all on function public.is_expiry_member() from public, anon;
grant execute on function public.is_expiry_member() to authenticated;

create table if not exists public.expiry_goods (
  id uuid primary key default gen_random_uuid(),
  record_date date not null,
  expiry_date date not null,
  goods_name text not null check (char_length(trim(goods_name)) between 1 and 200),
  goods_code text not null default '' check (char_length(goods_code) <= 100),
  quantity integer not null check (quantity > 0),
  quantity_unit text not null default '' check (char_length(quantity_unit) <= 30),
  storage_location text not null default '' check (char_length(storage_location) <= 200),
  note text not null default '' check (char_length(note) <= 1000),
  handled boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists expiry_goods_record_date_idx on public.expiry_goods (record_date);
create index if not exists expiry_goods_expiry_date_idx on public.expiry_goods (expiry_date);

create or replace function public.set_expiry_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := clock_timestamp();
  return new;
end;
$$;
drop trigger if exists expiry_goods_update_timestamp on public.expiry_goods;
create trigger expiry_goods_update_timestamp before update on public.expiry_goods
  for each row execute function public.set_expiry_updated_at();

alter table public.expiry_goods enable row level security;
revoke all on public.expiry_goods from anon, authenticated;
grant select, insert, update, delete on public.expiry_goods to authenticated;

drop policy if exists expiry_member_access on public.expiry_goods;
create policy expiry_member_access on public.expiry_goods
  for all to authenticated
  using ((select public.is_expiry_member()))
  with check ((select public.is_expiry_member()));

commit;

-- Add authorized staff separately, using their actual login email:
-- insert into public.expiry_members(email) values (lower('staff@example.com'))
--   on conflict do nothing;
-- In Authentication > Users, invite or create that email account.
