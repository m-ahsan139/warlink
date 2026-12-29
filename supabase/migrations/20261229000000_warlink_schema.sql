-- WARLINK schema. Reading is governed by row level security; every change goes
-- through a function that checks who is asking.
create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated, service_role;

create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text not null check (char_length(display_name) between 2 and 24),
  created_at timestamptz not null default now(), updated_at timestamptz not null default now());

create table public.networks (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^WL-[0-9]{4}-[0-9A-Z]{4}$'),
  name text not null check (char_length(name) between 3 and 40),
  description text not null default '' check (char_length(description) <= 200),
  owner_id uuid not null references public.profiles on delete cascade,
  max_members int not null default 10 check (max_members between 2 and 50),
  subnet int not null default (1 + floor(random() * 254))::int check (subnet between 1 and 254),
  created_at timestamptz not null default now());
create index networks_owner on public.networks (owner_id);

create table public.network_settings (
  network_id uuid primary key references public.networks on delete cascade,
  -- true: people holding an invitation link join at once; a typed ID always needs approval
  invite_auto_approve boolean not null default false,
  host_user_id uuid references public.profiles on delete set null,
  updated_at timestamptz not null default now());
create index network_settings_host on public.network_settings (host_user_id);

create table public.network_members (
  network_id uuid not null references public.networks on delete cascade,
  user_id uuid not null references public.profiles on delete cascade,
  role text not null default 'member' check (role in ('owner','member')),
  status text not null default 'pending' check (status in ('pending','active')),
  requested_at timestamptz not null default now(), joined_at timestamptz,
  primary key (network_id, user_id));
create index network_members_user on public.network_members (user_id, status);

create table public.invitations (
  id uuid primary key default gen_random_uuid(),
  network_id uuid not null references public.networks on delete cascade,
  created_by uuid not null references public.profiles on delete cascade,
  token_hash bytea not null unique,
  expires_at timestamptz not null, uses int not null default 0, max_uses int not null default 50,
  created_at timestamptz not null default now());
create index invitations_network on public.invitations (network_id);
create index invitations_creator on public.invitations (created_by);

create table public.registered_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles on delete cascade,
  name text not null check (char_length(name) between 1 and 32),
  wg_public_key text not null unique check (wg_public_key ~ '^[A-Za-z0-9+/]{43}=$'),
  os text not null default '', app_version text not null default '',
  created_at timestamptz not null default now(), last_seen_at timestamptz not null default now());
create index registered_devices_user on public.registered_devices (user_id);

-- A device's place in a network, including its fixed virtual IP.
create table public.device_sessions (
  id uuid primary key default gen_random_uuid(),
  network_id uuid not null, user_id uuid not null,
  device_id uuid not null references public.registered_devices on delete cascade,
  virtual_ip inet not null, created_at timestamptz not null default now(), last_connected_at timestamptz not null default now(),
  unique (network_id, device_id), unique (network_id, virtual_ip),
  foreign key (network_id, user_id) references public.network_members on delete cascade);
create index device_sessions_device on public.device_sessions (device_id);
create index device_sessions_member on public.device_sessions (network_id, user_id);

-- Written only by the desktop app, from measurements.
create table public.connection_status (
  session_id uuid primary key references public.device_sessions on delete cascade,
  network_id uuid not null references public.networks on delete cascade,
  state text not null check (state in ('connected','connecting','disconnected','failed')),
  nat text not null default 'unknown', peers jsonb not null default '[]',
  updated_at timestamptz not null default now());
create index connection_status_network on public.connection_status (network_id);

create table private.config (key text primary key, value text not null);
create table private.rate (user_id uuid not null, action text not null, at timestamptz not null default now());
create index rate_lookup on private.rate (user_id, action, at);
alter table private.config enable row level security; alter table private.rate enable row level security;

/* ---------- helpers ---------- */
create function private.is_member(n uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.network_members where network_id = n and user_id = (select auth.uid()) and status = 'active') $$;
create function private.is_owner(n uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.networks where id = n and owner_id = (select auth.uid())) $$;
create function private.shares_network(u uuid) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.network_members a join public.network_members b using (network_id)
     where a.user_id = (select auth.uid()) and a.status = 'active' and b.user_id = u and (b.status = 'active' or a.role = 'owner')) $$;
create function private.me() returns uuid language plpgsql stable set search_path = '' as
$$ begin if auth.uid() is null then raise exception 'Sign in first' using errcode = '28000'; end if; return auth.uid(); end $$;
create function private.limit_rate(act text, max_hits int, secs int) returns void language plpgsql security definer set search_path = '' as
$$ declare u uuid := private.me(); begin
  delete from private.rate where user_id = u and at < now() - interval '1 day';
  if (select count(*) from private.rate where user_id = u and action = act and at > now() - make_interval(secs => secs)) >= max_hits then
    raise exception 'Too many attempts. Wait a little and try again.' using errcode = 'P0001'; end if;
  insert into private.rate (user_id, action) values (u, act); end $$;
create function private.need_owner(n uuid) returns void language plpgsql stable security definer set search_path = '' as
$$ begin if not private.is_owner(n) then raise exception 'Only the network owner can do that' using errcode = '42501'; end if; end $$;

create function private.new_user() returns trigger language plpgsql security definer set search_path = '' as
$$ declare n text := trim(coalesce(new.raw_user_meta_data->>'display_name', split_part(new.email, '@', 1))); begin
  insert into public.profiles (id, display_name) values (new.id, case when char_length(n) < 2 then 'Player' else left(n, 24) end); return new; end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function private.new_user();

/* ---------- row level security: reading only ---------- */
alter table public.profiles enable row level security; alter table public.networks enable row level security;
alter table public.network_settings enable row level security; alter table public.network_members enable row level security;
alter table public.invitations enable row level security; alter table public.registered_devices enable row level security;
alter table public.device_sessions enable row level security; alter table public.connection_status enable row level security;
revoke all on all tables in schema public from anon, authenticated;
grant select on public.profiles, public.networks, public.network_settings, public.network_members, public.registered_devices, public.device_sessions, public.connection_status to authenticated;
grant select (id, network_id, created_by, expires_at, uses, max_uses, created_at) on public.invitations to authenticated;
grant update (display_name) on public.profiles to authenticated;

create policy "see yourself and squad" on public.profiles for select to authenticated using (id = (select auth.uid()) or private.shares_network(id));
create policy "rename yourself" on public.profiles for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));
create policy "members see network" on public.networks for select to authenticated using (private.is_member(id));
create policy "members see settings" on public.network_settings for select to authenticated using (private.is_member(network_id));
create policy "members see members" on public.network_members for select to authenticated
  using (user_id = (select auth.uid()) or (status = 'active' and private.is_member(network_id)) or private.is_owner(network_id));
create policy "owner sees invitations" on public.invitations for select to authenticated using (private.is_owner(network_id));
create policy "own devices" on public.registered_devices for select to authenticated using (user_id = (select auth.uid()));
create policy "members see sessions" on public.device_sessions for select to authenticated using (private.is_member(network_id));
create policy "members see status" on public.connection_status for select to authenticated using (private.is_member(network_id));

/* ---------- actions ---------- */
create function public.create_network(p_name text, p_description text default '', p_max int default 10) returns public.networks
language plpgsql security definer set search_path = '' as $$
declare u uuid := private.me(); r public.networks; abc text := '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; b bytea; begin
  perform private.limit_rate('create', 10, 3600);
  if (select count(*) from public.networks where owner_id = u) >= 10 then raise exception 'You can own up to 10 networks'; end if;
  loop b := extensions.gen_random_bytes(8);
    begin insert into public.networks (code, name, description, owner_id, max_members) values (
      'WL-' || lpad(((get_byte(b,0) * 256 + get_byte(b,1)) % 10000)::text, 4, '0') || '-' || substr(abc, 1 + get_byte(b,2) % 32, 1) || substr(abc, 1 + get_byte(b,3) % 32, 1) || substr(abc, 1 + get_byte(b,4) % 32, 1) || substr(abc, 1 + get_byte(b,5) % 32, 1),
      trim(p_name), trim(coalesce(p_description, '')), u, p_max) returning * into r; exit;
    exception when unique_violation then null; end; end loop;
  insert into public.network_settings (network_id) values (r.id);
  insert into public.network_members (network_id, user_id, role, status, joined_at) values (r.id, u, 'owner', 'active', now());
  return r; end $$;

create function public.update_network(p_network uuid, p_name text, p_description text, p_max int, p_auto boolean) returns void
language plpgsql security definer set search_path = '' as $$ begin
  perform private.need_owner(p_network);
  if p_max < (select count(*) from public.network_members where network_id = p_network and status = 'active') then raise exception 'The network already has more members than that'; end if;
  update public.networks set name = trim(p_name), description = trim(coalesce(p_description, '')), max_members = p_max where id = p_network;
  update public.network_settings set invite_auto_approve = p_auto, updated_at = now() where network_id = p_network; end $$;

create function public.delete_network(p_network uuid) returns void language plpgsql security definer set search_path = '' as
$$ begin perform private.need_owner(p_network); delete from public.networks where id = p_network; end $$;

create function public.create_invite(p_network uuid) returns text language plpgsql security definer set search_path = '' as $$
declare t text := translate(encode(extensions.gen_random_bytes(18), 'base64'), '+/', '-_'); begin
  if not private.is_member(p_network) then raise exception 'You are not a member of this network' using errcode = '42501'; end if;
  perform private.limit_rate('invite', 30, 3600);
  delete from public.invitations where network_id = p_network and expires_at < now();
  insert into public.invitations (network_id, created_by, token_hash, expires_at) values (p_network, private.me(), extensions.digest(t, 'sha256'), now() + interval '7 days'); return t; end $$;
create function public.revoke_invites(p_network uuid) returns void language plpgsql security definer set search_path = '' as
$$ begin perform private.need_owner(p_network); delete from public.invitations where network_id = p_network; end $$;

create function public.preview_network(p_code text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n public.networks; m public.network_members; begin
  perform private.limit_rate('lookup', 30, 300);
  select * into n from public.networks where code = upper(trim(p_code)); if not found then return null; end if;
  select * into m from public.network_members where network_id = n.id and user_id = private.me();
  return jsonb_build_object('code', n.code, 'name', n.name, 'owner', (select display_name from public.profiles where id = n.owner_id),
    'members', (select count(*) from public.network_members where network_id = n.id and status = 'active'), 'max_members', n.max_members, 'status', m.status); end $$;

create function public.join_network(p_code text, p_token text default null) returns text language plpgsql security definer set search_path = '' as $$
declare u uuid := private.me(); n public.networks; s text; auto boolean := false; inv uuid; begin
  perform private.limit_rate('join', 15, 300);
  select * into n from public.networks where code = upper(trim(p_code)) for update; if not found then raise exception 'No network has that ID. Check it and try again.'; end if;
  select status into s from public.network_members where network_id = n.id and user_id = u; if s = 'active' then return s; end if;
  if (select count(*) from public.network_members where network_id = n.id and status = 'active') >= n.max_members then raise exception 'This network is full'; end if;
  if p_token is not null then
    select i.id into inv from public.invitations i where i.network_id = n.id and i.token_hash = extensions.digest(p_token, 'sha256') and i.expires_at > now() and i.uses < i.max_uses;
    if inv is not null then select invite_auto_approve into auto from public.network_settings where network_id = n.id; update public.invitations set uses = uses + 1 where id = inv; end if; end if;
  if s is null and (select count(*) from public.network_members where network_id = n.id and status = 'pending') >= 50 then raise exception 'This network has too many waiting requests'; end if;
  insert into public.network_members (network_id, user_id, status, joined_at) values (n.id, u, case when auto then 'active' else 'pending' end, case when auto then now() end)
    on conflict (network_id, user_id) do update set status = excluded.status, joined_at = excluded.joined_at returning status into s; return s; end $$;

create function public.approve_member(p_network uuid, p_user uuid) returns void language plpgsql security definer set search_path = '' as $$ begin
  perform private.need_owner(p_network); perform 1 from public.networks where id = p_network for update;
  if (select count(*) from public.network_members where network_id = p_network and status = 'active') >= (select max_members from public.networks where id = p_network) then raise exception 'This network is full'; end if;
  update public.network_members set status = 'active', joined_at = now() where network_id = p_network and user_id = p_user and status = 'pending'; end $$;
-- Removes a member, declines a request, or leaves.
create function public.remove_member(p_network uuid, p_user uuid) returns void language plpgsql security definer set search_path = '' as $$ begin
  if p_user <> private.me() then perform private.need_owner(p_network); end if;
  if exists (select 1 from public.networks where id = p_network and owner_id = p_user) then raise exception 'The owner cannot leave. Delete the network instead.'; end if;
  update public.network_settings set host_user_id = null where network_id = p_network and host_user_id = p_user;
  delete from public.network_members where network_id = p_network and user_id = p_user; end $$;
create function public.set_hosting(p_network uuid, p_on boolean) returns void language plpgsql security definer set search_path = '' as $$ begin
  if not private.is_member(p_network) then raise exception 'You are not a member of this network' using errcode = '42501'; end if;
  update public.network_settings set host_user_id = case when p_on then private.me() end, updated_at = now() where network_id = p_network and (p_on or host_user_id = private.me() or private.is_owner(p_network)); end $$;

create function public.register_device(p_name text, p_key text, p_os text, p_version text) returns uuid language plpgsql security definer set search_path = '' as $$
declare u uuid := private.me(); d uuid; begin
  perform private.limit_rate('device', 60, 3600);
  update public.registered_devices set name = left(trim(p_name), 32), os = left(p_os, 80), app_version = left(p_version, 20), last_seen_at = now() where wg_public_key = p_key and user_id = u returning id into d;
  if d is not null then return d; end if;
  if (select count(*) from public.registered_devices where user_id = u) >= 5 then raise exception 'You already have 5 PCs. Remove one on the website first.'; end if;
  insert into public.registered_devices (user_id, name, wg_public_key, os, app_version) values (u, left(trim(p_name), 32), p_key, left(p_os, 80), left(p_version, 20)) returning id into d; return d; end $$;
create function public.revoke_device(p_device uuid) returns void language plpgsql security definer set search_path = '' as $$ begin
  delete from public.registered_devices d where d.id = p_device and (d.user_id = private.me()); if not found then raise exception 'That PC is not yours' using errcode = '42501'; end if; end $$;

create function public.report_status(p_network uuid, p_device uuid, p_state text, p_nat text, p_peers jsonb) returns void language plpgsql security definer set search_path = '' as $$
declare s uuid; begin
  if octet_length(p_peers::text) > 16000 or jsonb_typeof(p_peers) <> 'array' then raise exception 'Bad report'; end if;
  select id into s from public.device_sessions where network_id = p_network and device_id = p_device and user_id = private.me(); if s is null then raise exception 'Not connected to this network' using errcode = '42501'; end if;
  insert into public.connection_status (session_id, network_id, state, nat, peers) values (s, p_network, p_state, left(p_nat, 16), p_peers)
    on conflict (session_id) do update set state = excluded.state, nat = excluded.nat, peers = excluded.peers, updated_at = now(); end $$;

-- Facts for a network pass. Only the server function may call it, for a user it has authenticated.
create function public.issue_access(p_user uuid, p_code text, p_device uuid) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n public.networks; d public.registered_devices; ip inet; base text; begin
  select x.* into n from public.networks x join public.network_members m on m.network_id = x.id where x.code = upper(trim(p_code)) and m.user_id = p_user and m.status = 'active' for update of x;
  if not found then return jsonb_build_object('denied', case when exists (select 1 from public.networks x join public.network_members m on m.network_id = x.id where x.code = upper(trim(p_code)) and m.user_id = p_user) then 'The network owner has not approved you yet.' else 'You are not a member of this network.' end); end if;
  select * into d from public.registered_devices where id = p_device and user_id = p_user; if not found then return jsonb_build_object('denied', 'This PC was removed from your account. Sign in again.'); end if;
  update public.device_sessions set last_connected_at = now() where network_id = n.id and device_id = d.id returning virtual_ip into ip;
  if ip is null then base := '10.87.' || n.subnet || '.';
    select (base || g)::inet into ip from generate_series(2, 254) g where not exists (select 1 from public.device_sessions s where s.network_id = n.id and s.virtual_ip = (base || g)::inet) order by g limit 1;
    if ip is null then return jsonb_build_object('denied', 'This network has no free addresses.'); end if;
    insert into public.device_sessions (network_id, user_id, device_id, virtual_ip) values (n.id, p_user, d.id, ip); end if;
  update public.registered_devices set last_seen_at = now() where id = d.id;
  return jsonb_build_object('net', n.code, 'network_id', n.id, 'network_name', n.name, 'dev', d.id, 'uid', p_user, 'ip', host(ip), 'prefix', 24, 'wg', d.wg_public_key, 'host', n.owner_id = p_user,
    'name', (select display_name from public.profiles where id = p_user)); end $$;

create function public.server_config(p_key text, p_value text default null) returns text language plpgsql security definer set search_path = '' as $$
declare v text; begin if p_value is not null then insert into private.config values (p_key, p_value) on conflict do nothing; end if; select value into v from private.config where key = p_key; return v; end $$;

revoke execute on all functions in schema public from public, anon, authenticated;
revoke execute on all functions in schema private from public, anon;
grant execute on function private.is_member, private.is_owner, private.shares_network to authenticated;
grant execute on function public.create_network, public.update_network, public.delete_network, public.create_invite, public.revoke_invites, public.preview_network, public.join_network, public.approve_member, public.remove_member, public.set_hosting, public.register_device, public.revoke_device, public.report_status to authenticated;
grant execute on function public.issue_access, public.server_config to service_role;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;

alter publication supabase_realtime add table public.networks, public.network_members, public.network_settings, public.device_sessions, public.connection_status;

