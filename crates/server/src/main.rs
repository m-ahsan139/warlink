//! WARLINK coordination and relay server.
//!
//! TCP: WebSocket control channel (/ws), health (/health), removals (/admin/kick).
//! UDP: tells clients their public address and relays encrypted packets between
//! members of the same network when no direct path exists. It never holds a key
//! that could decrypt game traffic.

use anyhow::{Context, Result};
use axum::{extract::{ws::{Message, WebSocket}, ConnectInfo, State, WebSocketUpgrade}, http::{HeaderMap, StatusCode}, response::IntoResponse, routing::{get, post}, Json, Router};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use std::{collections::HashMap, net::{IpAddr, SocketAddr}, sync::{atomic::{AtomicU64, Ordering::Relaxed}, Arc, Mutex}, time::{Duration, Instant}};
use tokio::{net::UdpSocket, sync::mpsc};
use tracing::{debug, info, warn};
use warlink_proto::*;

const MAX_PER_NETWORK: usize = 64;
const MAX_SESSIONS: usize = 5000;
const MAX_CONN_PER_IP: usize = 40;
/// Relay allowance per device: games need well under 1 Mbit/s.
const RELAY_RATE: f64 = 1_500_000.0; // bytes per second
const RELAY_BURST: f64 = 3_000_000.0;

struct Session { net: String, dev: String, uid: String, raw: String, exp: u64, token: [u8; 32], candidates: Vec<SocketAddr>, udp: Option<SocketAddr>, tx: mpsc::Sender<ServerMsg>, budget: f64, refill: Instant }

#[derive(Default)]
struct Table { next: u32, sessions: HashMap<u32, Session>, per_ip: HashMap<IpAddr, usize>, revoked: Vec<Revoked> }
/// Tickets issued up to `at` are void, so a removed member cannot return with an old one.
struct Revoked { net: String, uid: Option<String>, dev: Option<String>, at: u64 }
impl Revoked { fn hits(&self, net: &str, uid: &str, dev: &str) -> bool { self.net == net && self.uid.as_ref().is_none_or(|u| u == uid) && self.dev.as_ref().is_none_or(|d| d == dev) } }
impl Table {
    fn info(&self, sid: u32) -> Option<PeerInfo> { self.sessions.get(&sid).map(|s| PeerInfo { sid, ticket: s.raw.clone(), candidates: s.candidates.clone() }) }
    fn tell_others(&self, sid: u32, net: &str, msg: ServerMsg) { for (id, s) in &self.sessions { if *id != sid && s.net == net { let _ = s.tx.try_send(msg.clone()); } } }
    fn remove(&mut self, sid: u32, kick: Option<&str>) {
        if let Some(s) = self.sessions.remove(&sid) {
            if let Some(r) = kick { let _ = s.tx.try_send(ServerMsg::Kicked { reason: r.into() }); }
            self.tell_others(sid, &s.net, ServerMsg::Left { sid });
            if kick.is_some() { self.tell_others(sid, &s.net, ServerMsg::Revoked { dev: s.dev }); }
        }
    }
}
struct App { key: VerifyingKey, admin: Option<String>, ports: [u16; 2], table: Mutex<Table>, relayed: AtomicU64, trust_proxy: bool }
type Shared = Arc<App>;

fn env(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.into()) }

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(env("RUST_LOG", "info")).init();
    let key = VerifyingKey::from_bytes(&key32(&std::env::var("WARLINK_TICKET_PUBLIC_KEY").context("WARLINK_TICKET_PUBLIC_KEY is not set")?)?)?;
    let udp: u16 = env("WARLINK_UDP_PORT", "41820").parse()?; let tcp = env("WARLINK_LISTEN", "0.0.0.0:41821");
    let admin = std::env::var("WARLINK_ADMIN_SECRET").ok().filter(|s| s.len() >= 24);
    if admin.is_none() { warn!("WARLINK_ADMIN_SECRET is missing or shorter than 24 characters: removals take effect when tickets expire"); }
    let app = Arc::new(App { key, admin, ports: [udp, udp + 1], table: Default::default(), relayed: 0.into(), trust_proxy: env("WARLINK_TRUST_PROXY", "0") == "1" });

    for (i, port) in app.ports.into_iter().enumerate() { let s = Arc::new(udp_socket(port)?); tokio::spawn(udp_loop(app.clone(), s, i == 0)); }
    let a = app.clone();
    tokio::spawn(async move { let mut t = tokio::time::interval(Duration::from_secs(5)); loop { t.tick().await; let mut tb = a.table.lock().unwrap();
        let old: Vec<u32> = tb.sessions.iter().filter(|(_, s)| s.exp + CLOCK_SKEW < now()).map(|(i, _)| *i).collect(); for s in old { tb.remove(s, Some("Your access expired. Connect again.")); } } });

    let router = Router::new().route("/ws", get(upgrade)).route("/health", get(health)).route("/admin/kick", post(kick)).with_state(app);
    let l = tokio::net::TcpListener::bind(&tcp).await?;
    info!("control on {tcp}, UDP on {udp} and {}", udp + 1);
    axum::serve(l, router.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    Ok(())
}

fn udp_socket(port: u16) -> Result<UdpSocket> {
    let s = match socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).and_then(|s| { s.set_only_v6(false)?; s.bind(&SocketAddr::from(([0u16; 8], port)).into())?; Ok(s) }) {
        Ok(s) => s, Err(_) => { let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?; s.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?; s } };
    let _ = s.set_recv_buffer_size(4 << 20); let _ = s.set_send_buffer_size(4 << 20); s.set_nonblocking(true)?; Ok(UdpSocket::from_std(s.into())?)
}
fn canon(a: SocketAddr) -> SocketAddr { SocketAddr::new(a.ip().to_canonical(), a.port()) }

async fn udp_loop(app: Shared, sock: Arc<UdpSocket>, primary: bool) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue }; let b = &buf[..n];
        match frame_type(b) {
            Some(T_BIND) => {
                let Some(sid) = bind_sid(b) else { continue };
                let reply = { let mut t = app.table.lock().unwrap(); let Some(s) = t.sessions.get_mut(&sid) else { continue }; let Ok(seq) = open_bind(b, &s.token) else { continue };
                    if primary { s.udp = Some(from); } bound_frame(seq, canon(from), &s.token) };
                let _ = sock.send_to(&reply, from).await;
            }
            Some(T_RELAY) if primary => {
                let Some((src, dst, _)) = open_relay(b) else { continue };
                let to = { let mut t = app.table.lock().unwrap(); let Some(s) = t.sessions.get_mut(&src) else { continue }; if s.udp != Some(from) { continue }
                    let now = Instant::now(); s.budget = (s.budget + now.duration_since(s.refill).as_secs_f64() * RELAY_RATE).min(RELAY_BURST); s.refill = now; if s.budget < n as f64 { continue } s.budget -= n as f64;
                    let net = s.net.clone(); match t.sessions.get(&dst) { Some(d) if d.net == net => d.udp, _ => None } };
                if let Some(to) = to { app.relayed.fetch_add(n as u64, Relaxed); let _ = sock.send_to(b, to).await; }
            }
            _ => {}
        }
    }
}

async fn health(State(a): State<Shared>) -> impl IntoResponse { Json(serde_json::json!({ "ok": true, "sessions": a.table.lock().unwrap().sessions.len(), "relayed_bytes": a.relayed.load(Relaxed), "udp_ports": a.ports })) }

#[derive(serde::Deserialize)]
struct Kick { net: String, uid: Option<String>, dev: Option<String> }
/// Called by the website when a member is removed, a device is revoked or a network is deleted.
async fn kick(State(a): State<Shared>, h: HeaderMap, Json(k): Json<Kick>) -> impl IntoResponse {
    let given = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    match &a.admin { Some(s) if same(s.as_bytes(), given.as_bytes()) => {} _ => return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "unauthorized" }))) }
    let r = Revoked { net: k.net.clone(), uid: k.uid, dev: k.dev, at: now() }; let mut t = a.table.lock().unwrap();
    let hit: Vec<u32> = t.sessions.iter().filter(|(_, s)| s.net == k.net && r.hits(&s.net, &s.uid, &s.dev)).map(|(i, _)| *i).collect();
    for s in &hit { t.remove(*s, Some("You no longer have access to this network.")); }
    t.revoked.retain(|x| x.at + 86400 > now()); t.revoked.push(r);
    (StatusCode::OK, Json(serde_json::json!({ "removed": hit.len() })))
}

async fn upgrade(ws: WebSocketUpgrade, State(app): State<Shared>, ConnectInfo(from): ConnectInfo<SocketAddr>, h: HeaderMap) -> impl IntoResponse {
    let ip = if app.trust_proxy { h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse().ok()).unwrap_or(from.ip()) } else { from.ip() };
    { let mut t = app.table.lock().unwrap(); let n = t.per_ip.entry(ip).or_default(); if *n >= MAX_CONN_PER_IP { return StatusCode::TOO_MANY_REQUESTS.into_response(); } *n += 1; }
    ws.max_message_size(32 * 1024).on_upgrade(move |s| async move {
        if let Err(e) = client(&app, s).await { debug!("client {ip}: {e:#}"); }
        let mut t = app.table.lock().unwrap(); if let Some(n) = t.per_ip.get_mut(&ip) { *n -= 1; if *n == 0 { t.per_ip.remove(&ip); } }
    }).into_response()
}

fn json(m: &ServerMsg) -> Message { Message::Text(serde_json::to_string(m).expect("message is serialisable").into()) }

async fn client(app: &Shared, ws: WebSocket) -> Result<()> {
    let (mut out, mut inp) = ws.split();
    // Prove possession of the device key, so a leaked ticket alone is useless.
    let eph = StaticSecret::from(random::<32>()); let nonce: [u8; 32] = random();
    out.send(json(&ServerMsg::Challenge { nonce: b64(&nonce), key: b64(PublicKey::from(&eph).as_bytes()) })).await?;
    let hello = tokio::time::timeout(Duration::from_secs(10), inp.next()).await?.context("closed")??;
    let ClientMsg::Hello { ticket, proof: p, version } = serde_json::from_str(hello.to_text()?)? else { anyhow::bail!("expected hello") };
    let refuse = |r: String| json(&ServerMsg::Kicked { reason: r });
    let t = match Ticket::verify(&ticket, &app.key) { Ok(t) => t, Err(e) => { out.send(refuse(format!("Access refused: {e}"))).await?; return Ok(()) } };
    let void = |t: &Ticket| app.table.lock().unwrap().revoked.iter().any(|r| r.at >= t.iat && r.hits(&t.net, &t.uid, &t.dev));
    if void(&t) { out.send(refuse("You no longer have access to this network.".into())).await?; return Ok(()) }
    if !same(&key32(&p)?, &proof(eph.diffie_hellman(&t.public_key()?).as_bytes(), &nonce)) { out.send(refuse("Access refused: this PC's key does not match".into())).await?; return Ok(()) }

    let (tx, mut rx) = mpsc::channel::<ServerMsg>(256); let token: [u8; 32] = random();
    let sid = { let mut tb = app.table.lock().unwrap();
        let same_dev: Vec<u32> = tb.sessions.iter().filter(|(_, s)| s.dev == t.dev).map(|(i, _)| *i).collect(); for s in same_dev { tb.remove(s, None); } // a reconnect replaces the old session
        let count = tb.sessions.values().filter(|s| s.net == t.net).count();
        if count >= MAX_PER_NETWORK || tb.sessions.len() >= MAX_SESSIONS { None } else {
            tb.next = tb.next.wrapping_add(1).max(1); let sid = tb.next;
            tb.sessions.insert(sid, Session { net: t.net.clone(), dev: t.dev.clone(), uid: t.uid.clone(), raw: ticket, exp: t.exp, token, candidates: vec![], udp: None, tx, budget: RELAY_BURST, refill: Instant::now() });
            Some(sid) } };
    let Some(sid) = sid else { out.send(refuse("This server is full.".into())).await?; return Ok(()) };
    let peers = { let tb = app.table.lock().unwrap(); tb.sessions.iter().filter(|(i, s)| **i != sid && s.net == t.net).filter_map(|(i, _)| tb.info(*i)).collect() };
    info!(net = %t.net, name = %t.name, ip = %t.ip, version, "joined");
    out.send(json(&ServerMsg::Welcome { sid, token: b64(&token), udp_ports: app.ports, peers })).await?;
    { let tb = app.table.lock().unwrap(); if let Some(i) = tb.info(sid) { tb.tell_others(sid, &t.net, ServerMsg::Peer { peer: i }); } }

    let mut beat = tokio::time::interval(Duration::from_secs(5)); let mut heard = Instant::now(); let mut budget = 60u32;
    let r: Result<()> = async { loop { tokio::select! {
        m = rx.recv() => match m { Some(m) => { let last = matches!(m, ServerMsg::Kicked { .. }); out.send(json(&m)).await?; if last { return Ok(()) } } None => return Ok(()) },
        _ = beat.tick() => { budget = (budget + 10).min(60); anyhow::ensure!(heard.elapsed() < Duration::from_secs(20), "silent"); out.send(Message::Ping(Default::default())).await?; }
        m = inp.next() => { let m = m.context("closed")??; heard = Instant::now();
            let Message::Text(s) = m else { if matches!(m, Message::Close(_)) { return Ok(()) } continue };
            anyhow::ensure!(budget > 0, "too many messages"); budget -= 1;
            match serde_json::from_str(&s)? {
                ClientMsg::Candidates { mut list } => { list.truncate(16); let mut tb = app.table.lock().unwrap(); if let Some(x) = tb.sessions.get_mut(&sid) { x.candidates = list; } if let Some(i) = tb.info(sid) { tb.tell_others(sid, &t.net, ServerMsg::Peer { peer: i }); } }
                ClientMsg::Renew { ticket } => { let n = Ticket::verify(&ticket, &app.key)?; anyhow::ensure!(n.net == t.net && n.dev == t.dev && n.wg == t.wg && n.ip == t.ip, "ticket is for something else"); anyhow::ensure!(!void(&n), "ticket was withdrawn");
                    let mut tb = app.table.lock().unwrap(); if let Some(x) = tb.sessions.get_mut(&sid) { x.raw = ticket; x.exp = n.exp; } if let Some(i) = tb.info(sid) { tb.tell_others(sid, &t.net, ServerMsg::Peer { peer: i }); } }
                ClientMsg::Hello { .. } => anyhow::bail!("unexpected hello"),
            } }
    } } }.await;
    app.table.lock().unwrap().remove(sid, None); info!(net = %t.net, name = %t.name, "left"); r
}
