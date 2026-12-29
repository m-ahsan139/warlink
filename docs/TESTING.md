# Test results (29 December 2026)

| What | Where | Result |
|---|---|---|
| Engine: direct, relay, broadcast, outages, removal, forged and stolen passes | Linux lab, each PC behind its own simulated router, `tests/netlab.py` | 28 of 28 |
| 10 devices at once: 45 pairs, 4500 pings | Same lab | All connected, 0% loss |
| Real Wintun adapter, encrypted traffic, UDP, LAN search, server loss | Windows Server 2022 (build 20348) and 2025 (build 26100), `tests/windows.ps1` | 9 of 9 on each |
| Installer: install, start, uninstall, firewall rules | Same two | All passed |
| Database permission rules | The live Supabase project, rolled back | All passed |
| Website, two people from sign-up to a live tunnel and removal | Local copy of the backend with the real access function, engine and server | 23 of 23 |

Server 2022 and 2025 are the closest relatives of Windows 10 and Windows 11 that GitHub offers. They are not Windows 10 and 11.

## Not tested yet

- A Windows 10 or Windows 11 home PC.
- Two PCs over the real internet, and real ping. The lab has no distance, so its ping figures mean nothing.
- Login and connecting inside the desktop app's window against the live backend.
- Any Call of Duty game.
- A comparison with ZeroTier. No claim is made.

## Known limits

- Two players who both have strict routers use the relay. There is no UPnP support yet.
- The installer is not code-signed, so Windows shows a warning.
- An IPv6-only internet connection has not been tried.
