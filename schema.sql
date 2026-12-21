-- Ejecuta todo esto en Supabase > SQL Editor > New query > Run
create table if not exists public.vaults (
  username   text primary key check (char_length(username) between 3 and 40),
  auth_hash  text not null,
  salt       text not null,
  verifier   jsonb not null,
  entries    jsonb not null,
  version    integer not null default 1,
  updated_at timestamptz not null default now()
);
alter table public.vaults enable row level security;   -- sin políticas: nadie accede directo a la tabla
revoke all on public.vaults from anon, authenticated;

create or replace function public.vault_salt(p_user text) returns text
language sql security definer set search_path = public as
$$ select salt from vaults where username = p_user $$;

create or replace function public.vault_create(p_user text, p_auth text, p_salt text, p_verifier jsonb, p_entries jsonb)
returns integer language plpgsql security definer set search_path = public as $$
begin
  if length(p_auth) < 40 or length(p_entries::text) > 2000000 then raise exception 'BAD_REQUEST'; end if;
  insert into vaults(username, auth_hash, salt, verifier, entries)
  values (p_user, encode(sha256(convert_to(p_auth,'utf8')),'hex'), p_salt, p_verifier, p_entries);
  return 1;
exception when unique_violation then raise exception 'USER_EXISTS';
end $$;

create or replace function public.vault_get(p_user text, p_auth text)
returns json language plpgsql security definer set search_path = public as $$
declare r vaults;
begin
  select * into r from vaults
   where username = p_user and auth_hash = encode(sha256(convert_to(p_auth,'utf8')),'hex');
  if not found then raise exception 'BAD_AUTH'; end if;
  return json_build_object('salt', r.salt, 'verifier', r.verifier, 'entries', r.entries, 'version', r.version);
end $$;

create or replace function public.vault_save(p_user text, p_auth text, p_entries jsonb, p_version integer)
returns integer language plpgsql security definer set search_path = public as $$
declare v integer; h text := encode(sha256(convert_to(p_auth,'utf8')),'hex');
begin
  if length(p_entries::text) > 2000000 then raise exception 'BAD_REQUEST'; end if;
  update vaults set entries = p_entries, version = version + 1, updated_at = now()
   where username = p_user and auth_hash = h and version = p_version
  returning version into v;
  if v is null then
    if exists (select 1 from vaults where username = p_user and auth_hash = h) then raise exception 'CONFLICT';
    else raise exception 'BAD_AUTH'; end if;
  end if;
  return v;
end $$;

revoke execute on function public.vault_salt, public.vault_create, public.vault_get, public.vault_save from public;
grant  execute on function public.vault_salt, public.vault_create, public.vault_get, public.vault_save to anon;
