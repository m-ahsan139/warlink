use crate::{control::{self, Event}, peer::{Path, Peer}, AccessError, Config, Nat, State, Status, MTU};
use anyhow::{anyhow, bail, Context, Result};
use boringtun::noise::{handshake::parse_handshake_anon, rate_limiter::RateLimiter, Packet, Tunn, TunnResult};
use ed25519_dalek::VerifyingKey;
use std::{collections::HashMap, net::{IpAddr, Ipv4Addr, SocketAddr}, sync::Arc, time::{Duration, Instant}};
use tokio::{net::UdpSocket, sync::{mpsc, watch}};
use warlink_proto::*;

const KEEPALIVE: u16 = 20;
/// Broadcasts are copied to every member, so a runaway program must not flood the squad.
const BROADCAST_PER_SEC: u32 = 400;
/// Windows chatter that is of no use to games.
const NOISE_PORTS: [u16; 3] = [5353, 5355, 1900];

fn bind(domain: socket2::Domain, addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let s = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?; if domain == socket2::Domain::IPV6 { s.set_only_v6(true)?; }
    let _ = s.set_recv_buffer_size(4 << 20); let _ = s.set_send_buffer_size(4 << 20); s.set_nonblocking(true)?; s.bind(&addr.into())?; UdpSocket::from_std(s.into())
}

struct Server { sid: u32, token: [u8; 32], main: SocketAddr, alt: SocketAddr, seq: u32, bound: Option<Instant>, seen: Option<SocketAddr>, seen_alt: Option<SocketAddr>, since: Instant }

struct Core {
    me: Ticket, secret: StaticSecret, public: PublicKey, id: u64, verify: VerifyingKey, limiter: Arc<RateLimiter>,
    v4: UdpSocket, v6: Option<UdpSocket>, tun: tun_rs::AsyncDevice,
    peers: HashMap<u64, Peer>, by_ip: HashMap<Ipv4Addr, u64>, by_index: HashMap<u32, u64>, next_index: u32,
    server: Option<Server>, was_online: bool, casts: u32, out: Vec<u8>,
}

pub async fn run(cfg: Config, mut stop: mpsc::Receiver<()>, status: &watch::Sender<Status>) -> Result<()> {
    let access = loop { match (cfg.access)().await { Ok(a) => break a, Err(AccessError::Denied(r)) => bail!(r),
        Err(AccessError::Temporary(r)) => { status.send_modify(|s| s.error = Some(r)); tokio::select! { _ = tokio::time::sleep(Duration::from_secs(3)) => {}, _ = stop.recv() => return Ok(()) } } } };
    let verify = VerifyingKey::from_bytes(&access.verify_key)?; let me = Ticket::verify(&access.ticket, &verify).context("the website issued a ticket this app cannot verify")?;
    let secret = StaticSecret::from(cfg.private_key); let public = PublicKey::from(&secret);
    if key32(&me.wg)? != *public.as_bytes() { bail!("This PC's key does not match the one registered on the website. Sign out and in again.") }
    let v4 = bind(socket2::Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], cfg.port))).context("cannot open a UDP port")?; let port = v4.local_addr()?.port();
    let v6 = bind(socket2::Domain::IPV6, SocketAddr::from(([0u16; 8], port))).ok();
    let tun = adapter(&cfg, &me).context("Cannot create the virtual network adapter")?;
    status.send_modify(|s| { s.error = None; s.network = Some(me.net.clone()); s.ip = Some(me.ip); s.local_port = port; });

    let (ev_tx, mut ev) = mpsc::channel(256); let (cand_tx, cand_rx) = watch::channel(vec![]);
    let ctl = tokio::spawn(control::run(cfg.access.clone(), access, secret.clone(), ev_tx, cand_rx));
    let mut c = Core { id: peer_id(&public), limiter: Arc::new(RateLimiter::new(&boringtun::x25519::PublicKey::from(*public.as_bytes()), 100)), me, secret, public, verify, v4, v6, tun, peers: HashMap::new(), by_ip: HashMap::new(), by_index: HashMap::new(), next_index: 1, server: None, was_online: false, casts: 0, out: vec![0; 2048] };
    let (mut b4, mut b6, mut bt) = (vec![0u8; 2048], vec![0u8; 2048], vec![0u8; 2048]);
    let mut tick = tokio::time::interval(Duration::from_millis(100)); tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay); let mut n = 0u64; let mut end = Ok(()); let mut tun_errors = 0;
    loop { tokio::select! { biased;
        _ = stop.recv() => break,
        r = c.v4.recv_from(&mut b4) => if let Ok((n, from)) = r { // Windows reports earlier unreachable targets here: ignore
            c.udp(&mut b4[..n], from).await; for _ in 0..32 { match c.v4.try_recv_from(&mut b4) { Ok((n, from)) => c.udp(&mut b4[..n], from).await, Err(_) => break } } },
        r = async { match &c.v6 { Some(s) => s.recv_from(&mut b6).await, None => std::future::pending().await } } => if let Ok((n, from)) = r { c.udp(&mut b6[..n], from).await },
        r = c.tun.recv(&mut bt) => match r { Ok(n) => { tun_errors = 0; c.from_game(&bt[..n]).await } Err(e) => { tun_errors += 1; if tun_errors > 20 { end = Err(anyhow!("The virtual network adapter stopped working: {e}")); break } tokio::time::sleep(Duration::from_millis(20)).await } },
        e = ev.recv() => match e { Some(Event::Denied(r)) => { end = Err(anyhow!(r)); break } None => { end = Err(anyhow!("control task ended")); break } Some(e) => c.event(e, status) },
        _ = tick.tick() => { c.tick().await; if n % 10 == 0 { c.casts = 0; } if n % 5 == 0 { let l = c.candidates(port); cand_tx.send_if_modified(|o| if *o != l { *o = l; true } else { false }); }
            if n % 5 == 0 { c.publish(status); } n += 1 }
    } }
    ctl.abort(); end
}

fn adapter(cfg: &Config, me: &Ticket) -> Result<tun_rs::AsyncDevice> {
    #[allow(unused_mut)]
    let mut b = tun_rs::DeviceBuilder::new().name(cfg.adapter_name.clone()).ipv4(me.ip, me.prefix, None).mtu(MTU);
    #[cfg(windows)] // lowest metric: games send their LAN search to the preferred adapter
    { b = b.with(|o| { o.metric(1).description("WARLINK private gaming network").device_guid(0x57a2_11e0_4c1d_4b6e_9a53_7741_524c_4e4b).ring_capacity(4 << 20); if let Some(f) = &cfg.wintun { o.wintun_file(f.clone()); } }); }
    Ok(b.build_async()?)
}

impl Core {
    async fn send(&self, to: SocketAddr, b: &[u8]) { let s = if to.is_ipv4() { Some(&self.v4) } else { self.v6.as_ref() }; if let Some(s) = s { let _ = s.send_to(b, to).await; } }
    async fn send_path(&self, sid: Option<u32>, path: Path, b: &[u8]) { match path { Path::Direct(a) => self.send(a, b).await, Path::Relay => if let (Some(s), Some(d)) = (&self.server, sid) { if s.bound.is_some() { self.send(s.main, &relay_frame(s.sid, d, b)).await } } } }
    async fn send_peer(&self, id: u64, b: &[u8]) { if let Some(p) = self.peers.get(&id) { if let Some(r) = p.route() { self.send_path(p.sid, r, b).await } } }

    fn candidates(&self, port: u16) -> Vec<SocketAddr> {
        let mut l: Vec<SocketAddr> = if_addrs::get_if_addrs().unwrap_or_default().into_iter().filter(|i| !i.is_loopback()).filter_map(|i| match i.ip() {
            IpAddr::V4(a) if a != self.me.ip && !a.is_link_local() && !a.is_unspecified() => Some(SocketAddr::from((a, port))),
            IpAddr::V6(a) if self.v6.is_some() && a.segments()[0] & 0xffc0 != 0xfe80 => Some(SocketAddr::from((a, port))), _ => None }).collect();
        if let Some(s) = &self.server { l.extend(s.seen); l.extend(s.seen_alt); }
        l.sort(); l.dedup(); l.truncate(16); l
    }

    fn event(&mut self, e: Event, status: &watch::Sender<Status>) {
        match e {
            Event::Online { sid, token, server, ports, peers } => {
                self.server = Some(Server { sid, token, main: (server, ports[0]).into(), alt: (server, ports[1]).into(), seq: 0, bound: None, seen: None, seen_alt: None, since: Instant::now() }); self.was_online = true; status.send_modify(|s| s.error = None);
                for p in self.peers.values_mut() { p.sid = None; } for p in peers { self.peer(p); }
                for p in self.peers.values_mut() { if p.sid.is_none() && p.gone.is_none() { p.gone = Some(Instant::now()); } }
            }
            Event::Peer(p) => self.peer(p),
            // Someone whose connection to the server dropped may still be reachable directly.
            Event::Left(sid) => if let Some(p) = self.peers.values_mut().find(|p| p.sid == Some(sid)) { p.sid = None; p.gone = Some(Instant::now()); },
            Event::Revoked(dev) => { let gone: Vec<u64> = self.peers.values().filter(|p| p.ticket.dev == dev).map(|p| p.id).collect(); for id in gone { self.drop_peer(id); } }
            Event::Offline(why) => { tracing::warn!("coordination server: {why}"); if let Some(s) = &mut self.server { s.bound = None; } self.server = None; if self.peers.values().all(|p| !p.linked()) { status.send_modify(|s| s.error = Some(why)); } }
            Event::Denied(_) => unreachable!("handled by the caller"),
        }
    }
    fn peer(&mut self, i: PeerInfo) {
        let t = match Ticket::verify(&i.ticket, &self.verify) { Ok(t) if t.net == self.me.net && t.dev != self.me.dev => t, Ok(_) => return, Err(e) => return tracing::warn!("ignored a peer: {e}") };
        let Ok(public) = t.public_key() else { return }; let id = peer_id(&public); if id == self.id { return }
        // An address or device belongs to one key at a time: the newest ticket wins.
        if let Some(old) = self.peers.values().find(|p| p.id != id && (p.ticket.dev == t.dev || p.ticket.ip == t.ip)) { if old.ticket.iat > t.iat { return } let o = old.id; self.drop_peer(o); }
        if !self.peers.contains_key(&id) {
            let index = self.next_index; self.next_index = self.next_index % 0x7f_ffff + 1; let tunn = self.tunnel(&public, index);
            self.peers.insert(id, Peer::new(id, i.sid, t.clone(), public, probe_key(&self.secret, &public), index, tunn)); self.by_index.insert(index, id); self.by_ip.insert(t.ip, id);
        }
        let p = self.peers.get_mut(&id).unwrap(); if p.sid != Some(i.sid) { p.retry(); } p.sid = Some(i.sid); p.gone = None; if t.exp >= p.ticket.exp { p.ticket = t; } for c in i.candidates { p.add_candidate(c); }
    }
    fn tunnel(&self, peer: &PublicKey, index: u32) -> Tunn { Tunn::new(self.secret.to_bytes().into(), (*peer.as_bytes()).into(), None, Some(KEEPALIVE), index, Some(self.limiter.clone())) }
    fn drop_peer(&mut self, id: u64) { if let Some(p) = self.peers.remove(&id) { self.by_index.remove(&p.index); if self.by_ip.get(&p.ticket.ip) == Some(&id) { self.by_ip.remove(&p.ticket.ip); } tracing::info!(peer = %p.ticket.name, "removed"); } }

    async fn udp(&mut self, b: &mut [u8], from: SocketAddr) {
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        match frame_type(b) {
            Some(T_BOUND) => if let Some(s) = &mut self.server { if let Ok((_, seen)) = open_bound(b, &s.token) { if from == s.main { s.bound = Some(Instant::now()); s.seen = Some(seen); } else if from == s.alt { s.seen_alt = Some(seen); } } },
            Some(T_RELAY) => { let Some(s) = &self.server else { return }; if from != s.main { return } let me = s.sid; let Some((_, dst, inner)) = open_relay(b) else { return }; if dst != me { return } let mut inner = inner.to_vec(); self.packet(&mut inner, Path::Relay).await }
            _ => self.packet(b, Path::Direct(from)).await,
        }
    }
    /// A probe or a WireGuard packet, whichever way it came.
    async fn packet(&mut self, b: &mut [u8], via: Path) {
        match frame_type(b) {
            Some(T_PING) => { let Some(p) = probe_from(b).and_then(|i| self.peers.get_mut(&i)) else { return }; let Ok(tx) = open_probe(b, &p.key) else { return };
                // The sender's address as seen here may be one it does not know itself.
                if let Path::Direct(a) = via { p.add_candidate(a); } let r = probe_frame(T_PONG, self.id, tx, &p.key); let sid = p.sid; self.send_path(sid, via, &r).await }
            Some(T_PONG) => if let Some(p) = probe_from(b).and_then(|i| self.peers.get_mut(&i)) { if let Ok(tx) = open_probe(b, &p.key) { p.answered(tx); } },
            Some(_) => {}
            None => self.wireguard(b).await,
        }
    }
    async fn wireguard(&mut self, b: &[u8]) {
        let id = match Tunn::parse_incoming_packet(b) {
            Ok(Packet::HandshakeInit(p)) => { let sk = self.secret.to_bytes().into(); let pk = boringtun::x25519::PublicKey::from(*self.public.as_bytes()); parse_handshake_anon(&sk, &pk, &p).ok().map(|h| peer_id(&PublicKey::from(h.peer_static_public))) }
            Ok(Packet::HandshakeResponse(p)) => self.by_index.get(&(p.receiver_idx >> 8)).copied(), Ok(Packet::PacketCookieReply(p)) => self.by_index.get(&(p.receiver_idx >> 8)).copied(), Ok(Packet::PacketData(p)) => self.by_index.get(&(p.receiver_idx >> 8)).copied(), Err(_) => None };
        let Some(id) = id else { return }; let mut buf = std::mem::take(&mut self.out); let mut first = true;
        loop {
            let Some(p) = self.peers.get_mut(&id) else { break };
            match p.tunn.decapsulate(None, if first { b } else { &[] }, &mut buf) {
                TunnResult::WriteToNetwork(r) => { let r = r.to_vec(); first = false; self.send_peer(id, &r).await; continue }
                TunnResult::WriteToTunnelV4(d, src) => { // a member may only speak from its own address
                    if src == p.ticket.ip { p.rx += d.len() as u64; let dst = Ipv4Addr::new(d[16], d[17], d[18], d[19]); if dst == self.me.ip || self.is_cast(dst) { let _ = self.tun.send(d).await; } } }
                TunnResult::Err(e) => tracing::trace!("wireguard: {e:?}"), _ => {}
            } break
        }
        self.out = buf;
    }
    fn is_cast(&self, a: Ipv4Addr) -> bool { a.is_broadcast() || a.is_multicast() || { let host = u32::MAX.checked_shr(self.me.prefix as u32).unwrap_or(0); u32::from(a) | host == u32::from(a) && u32::from(a) & !host == u32::from(self.me.ip) & !host } }

    async fn from_game(&mut self, b: &[u8]) {
        if b.len() < 20 || b[0] >> 4 != 4 { return } let dst = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
        if let Some(id) = self.by_ip.get(&dst).copied() { return self.encrypt(id, b).await }
        if !self.is_cast(dst) { return }
        let ihl = (b[0] & 15) as usize * 4; if b[9] == 17 && b.len() >= ihl + 4 && NOISE_PORTS.contains(&u16::from_be_bytes([b[ihl + 2], b[ihl + 3]])) { return } if b[9] == 2 { return }
        self.casts += 1; if self.casts > BROADCAST_PER_SEC { return }
        let all: Vec<u64> = self.peers.values().filter(|p| p.linked()).map(|p| p.id).collect(); for id in all { self.encrypt(id, b).await }
    }
    async fn encrypt(&mut self, id: u64, b: &[u8]) {
        let mut buf = std::mem::take(&mut self.out);
        if let Some(p) = self.peers.get_mut(&id) { if let TunnResult::WriteToNetwork(d) = p.tunn.encapsulate(b, &mut buf) { p.tx += b.len() as u64; self.send_peer(id, d).await; } } self.out = buf;
    }

    async fn tick(&mut self) {
        self.limiter.reset_count(); let now = Instant::now(); let mut buf = std::mem::take(&mut self.out);
        // Keep our public address fresh, and quickly at the start.
        if let Some(s) = &mut self.server { s.seq += 1; let every = if s.bound.is_none() { 5 } else { 100 };
            if s.seq == 1 || s.seq % every == 0 { let f = bind_frame(s.sid, s.seq, &s.token); let (m, a) = (s.main, s.alt); let alt = s.seen_alt.is_none() || s.seq % 300 == 0; self.send(m, &f).await; if alt { self.send(a, &f).await; } } }
        let ids: Vec<u64> = self.peers.keys().copied().collect();
        for id in ids {
            let p = self.peers.get_mut(&id).unwrap();
            // Access that was not renewed ends here, even without the server's help.
            if p.ticket.exp + CLOCK_SKEW < warlink_proto::now() || p.gone.is_some_and(|g| g.elapsed() > Duration::from_secs(45) && !p.linked()) { self.drop_peer(id); continue }
            let (sid, key) = (p.sid, p.key); let mut frames = vec![];
            for plan in p.plan(now) { let tx = u64::from_be_bytes(random()); p.pending.insert(tx, (plan.path, now, plan.counted)); frames.push((plan.path, tx)); }
            for (path, tx) in frames { self.send_path(sid, path, &probe_frame(T_PING, self.id, tx, &key)).await; }
            let p = self.peers.get_mut(&id).unwrap(); if p.linked() { p.had_link = true; }
            // One side starts, the other steps in if nothing happens, so handshakes do not collide.
            let wait = Duration::from_millis(if self.id < id { 0 } else { 2500 });
            if !p.session() && p.active.is_some_and(|a| p.alive(a)) && p.active_since.elapsed() >= wait && p.last_init.is_none_or(|t| t.elapsed() > Duration::from_millis(2000)) {
                p.last_init = Some(now); if p.tunn.is_expired() { let t = Tunn::new(self.secret.to_bytes().into(), (*p.public.as_bytes()).into(), None, Some(KEEPALIVE), p.index, Some(self.limiter.clone())); p.tunn = t; }
                if let TunnResult::WriteToNetwork(d) = p.tunn.format_handshake_initiation(&mut buf, true) { self.send_peer(id, d).await; } continue
            }
            if let TunnResult::WriteToNetwork(d) = p.tunn.update_timers(&mut buf) { self.send_peer(id, d).await; }
        }
        self.out = buf;
    }

    fn publish(&self, status: &watch::Sender<Status>) {
        let mut peers: Vec<_> = self.peers.values().map(Peer::status).collect(); peers.sort_by_key(|p| p.ip);
        let nat = match &self.server { None => Nat::Unknown, Some(s) => match (s.seen, s.seen_alt) { (Some(a), Some(b)) if a == b => Nat::Friendly, (Some(_), Some(_)) => Nat::Strict, (None, None) if s.since.elapsed() > Duration::from_secs(8) => Nat::Blocked, _ => Nat::Unknown } };
        let online = self.server.is_some(); let bound = self.server.as_ref().is_some_and(|s| s.bound.is_some()); let linked = self.peers.values().any(|p| p.linked());
        let state = if linked || bound { State::Connected } else if self.was_online { State::Reconnecting } else { State::Connecting };
        status.send_modify(|s| { s.state = if online || linked { state } else if self.was_online { State::Reconnecting } else { State::Connecting }; s.server_online = online; s.nat = nat; s.public_address = self.server.as_ref().and_then(|x| x.seen).map(|a| a.to_string()); s.peers = peers; });
    }
}
