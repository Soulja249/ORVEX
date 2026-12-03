-- ORVEX V4 — Supabase schema + security policies
-- Safe to re-run on an existing ORVEX V3 project. Run in Supabase SQL Editor.

create extension if not exists pgcrypto;

-- 1) Profiles -----------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  role text not null default 'user' check (role in ('user','developer','admin')),
  created_at timestamptz not null default now()
);
alter table public.profiles add column if not exists display_name text not null default '';
alter table public.profiles add column if not exists role text not null default 'user';
alter table public.profiles add column if not exists created_at timestamptz not null default now();

create or replace function public.my_role() returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select role from public.profiles where id = auth.uid()
$$;
grant execute on function public.my_role() to anon, authenticated;

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(nullif(trim(new.raw_user_meta_data->>'display_name'), ''), split_part(coalesce(new.email,''), '@', 1)))
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute function public.handle_new_user();

-- Admin role changes are only possible through this checked function.
create or replace function public.admin_set_role(p_user_id uuid, p_role text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if public.my_role() <> 'admin' then raise exception 'Admin access required'; end if;
  if p_role not in ('user','developer','admin') then raise exception 'Invalid role'; end if;
  update public.profiles set role = p_role where id = p_user_id;
end $$;
revoke all on function public.admin_set_role(uuid,text) from public, anon;
grant execute on function public.admin_set_role(uuid,text) to authenticated;

-- 2) Apps ---------------------------------------------------------------------
create table if not exists public.apps (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name text not null,
  pkg text not null,
  category text not null check (category in ('tools','education','media','agriculture')),
  developer_id uuid not null references public.profiles(id) on delete cascade,
  version text,
  short_ar text, short_en text, about_ar text, about_en text, whats_new text,
  icon_url text,
  screenshots text[] not null default '{}',
  apk_path text,
  size_bytes bigint not null default 0,
  sha256 text,
  downloads integer not null default 0,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.apps add column if not exists version text;
alter table public.apps add column if not exists short_ar text;
alter table public.apps add column if not exists short_en text;
alter table public.apps add column if not exists about_ar text;
alter table public.apps add column if not exists about_en text;
alter table public.apps add column if not exists whats_new text;
alter table public.apps add column if not exists icon_url text;
alter table public.apps add column if not exists screenshots text[] not null default '{}';
alter table public.apps add column if not exists apk_path text;
alter table public.apps add column if not exists size_bytes bigint not null default 0;
alter table public.apps add column if not exists sha256 text;
alter table public.apps add column if not exists downloads integer not null default 0;
alter table public.apps add column if not exists status text not null default 'pending';
alter table public.apps add column if not exists created_at timestamptz not null default now();
alter table public.apps add column if not exists updated_at timestamptz not null default now();

-- 3) Developer applications ---------------------------------------------------
create table if not exists public.developer_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  portfolio text,
  message text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

-- 4) App version history ------------------------------------------------------
create table if not exists public.app_versions (
  id uuid primary key default gen_random_uuid(),
  app_id uuid not null references public.apps(id) on delete cascade,
  version text not null,
  apk_path text not null,
  size_bytes bigint not null default 0,
  sha256 text not null,
  whats_new text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_by uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  unique(app_id, version)
);

create or replace function public.guard_version_path() returns trigger
language plpgsql set search_path = public, pg_temp as $$
begin
  if new.apk_path not like new.created_by::text || '/%' then
    raise exception 'Version APK path must be inside the uploader own storage folder';
  end if;
  return new;
end $$;
drop trigger if exists app_versions_guard_path on public.app_versions;
create trigger app_versions_guard_path before insert or update of apk_path, created_by on public.app_versions
for each row execute function public.guard_version_path();

-- 5) Ratings and download events ---------------------------------------------
create table if not exists public.ratings (
  app_id uuid not null references public.apps(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade default auth.uid(),
  stars integer not null check (stars between 1 and 5),
  primary key (app_id, user_id)
);
create table if not exists public.download_events (
  app_id uuid not null references public.apps(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  download_day date not null default (now() at time zone 'utc')::date,
  created_at timestamptz not null default now(),
  primary key (app_id, user_id, download_day)
);

create or replace function public.track_download(p_app uuid) returns boolean
language plpgsql security definer set search_path = public, pg_temp as $$
declare inserted_count integer;
begin
  if auth.uid() is null then return false; end if;
  insert into public.download_events(app_id,user_id)
  select id, auth.uid() from public.apps where id=p_app and status='approved' and apk_path is not null
  on conflict do nothing;
  get diagnostics inserted_count = row_count;
  if inserted_count > 0 then
    update public.apps set downloads=downloads+1 where id=p_app and status='approved';
    return true;
  end if;
  return false;
end $$;
revoke all on function public.track_download(uuid) from public, anon;
grant execute on function public.track_download(uuid) to authenticated;

-- Prevent an app from being approved without a real uploaded APK + checksum.
create or replace function public.guard_app_approval() returns trigger
language plpgsql set search_path = public, pg_temp as $$
begin
  if new.apk_path is not null and new.apk_path not like new.developer_id::text || '/%' then
    raise exception 'APK path must be inside the developer own storage folder';
  end if;
  if new.status='approved' and (new.apk_path is null or new.sha256 is null or new.version is null or new.version='') then
    raise exception 'An approved app must have an APK, SHA-256 checksum, and version';
  end if;
  return new;
end $$;
drop trigger if exists apps_guard_approval on public.apps;
create trigger apps_guard_approval before insert or update of status, apk_path, sha256, version on public.apps
for each row execute function public.guard_app_approval();

-- 6) Updated-at trigger --------------------------------------------------------
create or replace function public.set_updated_at() returns trigger
language plpgsql set search_path = public, pg_temp as $$
begin new.updated_at = now(); return new; end $$;
drop trigger if exists apps_set_updated_at on public.apps;
create trigger apps_set_updated_at before update on public.apps
for each row execute function public.set_updated_at();

-- 7) Row-level security -------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.apps enable row level security;
alter table public.developer_requests enable row level security;
alter table public.app_versions enable row level security;
alter table public.ratings enable row level security;
alter table public.download_events enable row level security;

-- Remove previous ORVEX policies so this script can be re-run.
do $$ declare p record; begin
  for p in select schemaname, tablename, policyname from pg_policies
    where schemaname='public' and tablename in ('profiles','apps','developer_requests','app_versions','ratings','download_events')
      and (policyname like 'orvex_%' or policyname in (
        'profiles_read','profiles_update_self','profiles read','profiles update self','profiles admin',
        'apps_read','apps_insert','apps_update_own','apps_update_admin','apps_delete_own_admin',
        'apps read','apps insert','apps update own','apps admin update','apps delete',
        'developer_requests_read','developer_requests_insert','developer_requests_resubmit','developer_requests_update_admin',
        'app_versions_read','app_versions_insert','app_versions_update_admin','app_versions_delete_admin',
        'ratings_read','ratings_insert','ratings_update','ratings read','ratings insert','ratings update'))
  loop execute format('drop policy if exists %I on %I.%I',p.policyname,p.schemaname,p.tablename); end loop;
end $$;

create policy profiles_read on public.profiles for select using (true);
create policy profiles_update_self on public.profiles for update to authenticated
  using (auth.uid()=id) with check (auth.uid()=id);
-- Restrict self-service updates to display_name only; role changes use admin_set_role.
revoke update on public.profiles from anon, authenticated;
grant update(display_name) on public.profiles to authenticated;
revoke select on public.profiles from anon, authenticated;
grant select(display_name) on public.profiles to anon;
grant select on public.profiles to authenticated;

create policy apps_read on public.apps for select
  using (status='approved' or developer_id=auth.uid() or public.my_role()='admin');
create policy apps_insert on public.apps for insert to authenticated
  with check (developer_id=auth.uid() and (public.my_role()='admin' or (public.my_role()='developer' and status='pending')));
create policy apps_update_own on public.apps for update to authenticated
  using (developer_id=auth.uid() and public.my_role() in ('developer','admin'))
  with check (developer_id=auth.uid() and (public.my_role()='admin' or status='pending'));
create policy apps_update_admin on public.apps for update to authenticated
  using (public.my_role()='admin') with check (public.my_role()='admin');
create policy apps_delete_own_admin on public.apps for delete to authenticated
  using (developer_id=auth.uid() and public.my_role() in ('developer','admin') or public.my_role()='admin');

create policy developer_requests_read on public.developer_requests for select to authenticated
  using (user_id=auth.uid() or public.my_role()='admin');
create policy developer_requests_insert on public.developer_requests for insert to authenticated
  with check (user_id=auth.uid() and public.my_role()='user');
create policy developer_requests_resubmit on public.developer_requests for update to authenticated
  using (user_id=auth.uid() and status='rejected') with check (user_id=auth.uid() and status='pending');
create policy developer_requests_update_admin on public.developer_requests for update to authenticated
  using (public.my_role()='admin') with check (public.my_role()='admin');

create policy app_versions_read on public.app_versions for select
  using (status='approved' or exists(select 1 from public.apps a where a.id=app_id and a.developer_id=auth.uid()) or public.my_role()='admin');
create policy app_versions_insert on public.app_versions for insert to authenticated
  with check (created_by=auth.uid() and exists(select 1 from public.apps a where a.id=app_id and a.developer_id=auth.uid())
    and (public.my_role()='admin' or (public.my_role()='developer' and status='pending')));
create policy app_versions_update_admin on public.app_versions for update to authenticated
  using (public.my_role()='admin') with check (public.my_role()='admin');
create policy app_versions_delete_admin on public.app_versions for delete to authenticated
  using (public.my_role()='admin');

create policy ratings_read on public.ratings for select using (true);
create policy ratings_insert on public.ratings for insert to authenticated with check (user_id=auth.uid());
create policy ratings_update on public.ratings for update to authenticated
  using (user_id=auth.uid()) with check (user_id=auth.uid());

-- Explicit table grants (RLS still decides which rows each role can access).
grant select on public.profiles to anon, authenticated;
grant update(display_name) on public.profiles to authenticated;
grant select on public.apps to anon, authenticated;
grant insert, update, delete on public.apps to authenticated;
grant select on public.developer_requests to authenticated;
grant insert, update on public.developer_requests to authenticated;
grant select on public.app_versions to anon, authenticated;
grant insert, update, delete on public.app_versions to authenticated;
grant select on public.ratings to anon, authenticated;
grant insert, update on public.ratings to authenticated;

-- Download events are intentionally not directly readable/writable by clients.

-- 8) Storage buckets and policies --------------------------------------------
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values
 ('apks','apks',true,52428800,array['application/vnd.android.package-archive','application/octet-stream']),
 ('media','media',true,5242880,array['image/jpeg','image/png','image/webp'])
on conflict(id) do update set public=excluded.public,file_size_limit=excluded.file_size_limit,allowed_mime_types=excluded.allowed_mime_types;

drop policy if exists orvex_public_media_read on storage.objects;
drop policy if exists "upload own files" on storage.objects;
drop policy if exists "delete own files" on storage.objects;
drop policy if exists orvex_upload_own_files on storage.objects;
drop policy if exists orvex_delete_own_files on storage.objects;
create policy orvex_public_media_read on storage.objects for select
  using (bucket_id in ('apks','media'));
create policy orvex_upload_own_files on storage.objects for insert to authenticated
  with check (bucket_id in ('apks','media')
    and (storage.foldername(name))[1]=auth.uid()::text
    and public.my_role() in ('developer','admin'));
create policy orvex_delete_own_files on storage.objects for delete to authenticated
  using (bucket_id in ('apks','media') and
    ((storage.foldername(name))[1]=auth.uid()::text or public.my_role()='admin'));

-- 9) Promote your own account to admin AFTER signing up.
-- Replace the email, then run this statement separately:
-- update public.profiles set role='admin'
-- where id=(select id from auth.users where email='YOUR_EMAIL_HERE');
-- Run only from the SQL Editor as project owner, never expose service_role in HTML.
