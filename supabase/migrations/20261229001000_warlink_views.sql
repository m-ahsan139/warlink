-- One call per screen. A device counts as online only while its app keeps reporting.
create function private.fresh(state text, at timestamptz) returns boolean language sql stable set search_path = '' as $$ select state = 'connected' and at > now() - interval '60 seconds' $$;

create function public.dashboard() returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare u uuid := private.me(); begin return jsonb_build_object(
  'name', (select display_name from public.profiles where id = u),
  'networks', coalesce((select jsonb_agg(x order by x.last_used desc nulls last, x.created_at desc) from (
    select n.code, n.name, n.description, m.role, m.status, n.max_members, n.created_at,
      (select count(*) from public.network_members where network_id = n.id and status = 'active') members,
      case when m.role = 'owner' then (select count(*) from public.network_members where network_id = n.id and status = 'pending') else 0 end requests,
      case when m.status = 'active' then (select count(distinct s.user_id) from public.device_sessions s join public.connection_status c on c.session_id = s.id where s.network_id = n.id and private.fresh(c.state, c.updated_at)) else 0 end online,
      (select max(last_connected_at) from public.device_sessions where network_id = n.id and user_id = u) last_used
    from public.network_members m join public.networks n on n.id = m.network_id where m.user_id = u) x), '[]'),
  'friends', coalesce((select jsonb_agg(distinct jsonb_build_object('name', p.display_name, 'network', n.name, 'code', n.code))
    from public.network_members mine join public.device_sessions s on s.network_id = mine.network_id join public.connection_status c on c.session_id = s.id
    join public.profiles p on p.id = s.user_id join public.networks n on n.id = s.network_id
    where mine.user_id = u and mine.status = 'active' and s.user_id <> u and private.fresh(c.state, c.updated_at)), '[]'),
  'devices', coalesce((select jsonb_agg(jsonb_build_object('id', d.id, 'name', d.name, 'os', d.os, 'version', d.app_version, 'last_seen', d.last_seen_at,
    'connected_to', (select n.name from public.device_sessions s join public.connection_status c on c.session_id = s.id join public.networks n on n.id = s.network_id where s.device_id = d.id and private.fresh(c.state, c.updated_at) limit 1)) order by d.last_seen_at desc)
    from public.registered_devices d where d.user_id = u), '[]')); end $$;

create function public.room(p_code text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare u uuid := private.me(); n public.networks; own boolean; st public.network_settings; begin
  select x.* into n from public.networks x join public.network_members m on m.network_id = x.id where x.code = upper(trim(p_code)) and m.user_id = u and m.status = 'active';
  if not found then return null; end if; own := n.owner_id = u; select * into st from public.network_settings where network_id = n.id;
  return jsonb_build_object('me', u, 'owner', own, 'id', n.id, 'code', n.code, 'name', n.name, 'description', n.description, 'max_members', n.max_members, 'auto_approve', st.invite_auto_approve, 'host', st.host_user_id,
    'members', (select jsonb_agg(jsonb_build_object('id', m.user_id, 'name', p.display_name, 'role', m.role, 'status', m.status, 'devices', coalesce((
        select jsonb_agg(jsonb_build_object('id', s.device_id, 'name', d.name, 'ip', host(s.virtual_ip), 'online', coalesce(private.fresh(c.state, c.updated_at), false),
          'state', case when c.updated_at > now() - interval '60 seconds' then c.state else 'disconnected' end, 'nat', c.nat, 'peers', case when private.fresh(c.state, c.updated_at) then c.peers else '[]' end, 'seen', s.last_connected_at) order by s.virtual_ip)
        from public.device_sessions s join public.registered_devices d on d.id = s.device_id left join public.connection_status c on c.session_id = s.id where s.network_id = n.id and s.user_id = m.user_id), '[]'))
      order by m.status, m.role desc, m.joined_at) from public.network_members m join public.profiles p on p.id = m.user_id where m.network_id = n.id and (m.status = 'active' or own))); end $$;

revoke execute on function private.fresh, public.dashboard, public.room from public, anon, authenticated;
grant execute on function public.dashboard, public.room to authenticated;

