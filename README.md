# WARLINK

Your squad. Your network. Your battle. A private, encrypted virtual LAN for playing games with friends.

| Folder | What it is |
|---|---|
| `crates/engine` | Networking engine: WireGuard tunnels, NAT traversal, relay fallback, LAN broadcast |
| `crates/server` | Coordination and relay server (runs on a small VPS) |
| `crates/cli` | The engine without a window, for tests |
| `desktop` | Windows app (Tauri) |
| `web` | Website (Next.js, Vercel) |
| `supabase` | Database schema and the access function |
| `tests` | Network lab and results |
| `docs` | Architecture, server setup, testing, limits |
