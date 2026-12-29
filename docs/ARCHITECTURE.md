# How WARLINK works

```
 PC A  <======= WireGuard over UDP, direct =======>  PC B
   \                                                 /
    \-- control (WebSocket) --  server  -- control -/
     `- - - encrypted packets, only if blocked - - -'
 website (Vercel) -> Supabase: accounts, networks, access passes
```

1. **Pass.** The app logs in to Supabase and registers its public WireGuard key. The `access` function checks membership and signs a 30 minute pass (Ed25519) with the network ID, device, virtual IP and key. The signing key is created inside Supabase and is readable by no user role.
2. **Meeting.** The app shows the pass to the coordination server and proves that it holds the matching private key. The server passes everyone's passes and addresses on. Each PC verifies the others' passes itself, so the server cannot add a stranger.
3. **Path.** Every PC sends authenticated probes to all known addresses of a peer: local, public and IPv6. The fastest that answers carries the traffic. Until then, and whenever nothing answers for about 3 seconds, packets go through the relay.
4. **Traffic.** One WireGuard tunnel per pair. A peer may only send from its own virtual IP. Broadcast and multicast packets are copied to every connected peer, so LAN server lists work.
5. **Leaving.** Removing a member sends a signed order to the server, which tells the squad to drop that device, and refuses its older passes.

Networks use 10.87.x.0/24. Tunnel MTU is 1380. The server uses UDP 41820 and 41821 and TCP 41821.

## Environment variables

| Where | Name | Value |
|---|---|---|
| Website | `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_KEY` | Optional, public. Defaults are in `web/lib/supabase.ts` |
| Server | `WARLINK_TICKET_PUBLIC_KEY` | Public key, from `GET /functions/v1/access` |
| Server | `WARLINK_LISTEN`, `WARLINK_UDP_PORT`, `WARLINK_TRUST_PROXY` | Optional: `0.0.0.0:41821`, `41820`, `0` |

The server's address is stored in the database: `insert into private.config values ('server_url', 'ws://IP:41821/ws') on conflict (key) do update set value = excluded.value;`
