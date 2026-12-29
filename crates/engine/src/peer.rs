use crate::{PathKind, PeerState, PeerStatus};
use boringtun::noise::Tunn;
use std::{collections::{HashMap, VecDeque}, net::SocketAddr, time::{Duration, Instant}};
use warlink_proto::{PublicKey, Ticket};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Path { Direct(SocketAddr), Relay }
impl Path { pub fn kind(self) -> PathKind { match self { Path::Direct(_) => PathKind::Direct, Path::Relay => PathKind::Relay } } }

/// A path is given up when it has been silent this long.
pub const PATH_TIMEOUT: Duration = Duration::from_millis(3200);
const LOSS_AFTER: Duration = Duration::from_millis(1500);

#[derive(Default)]
pub struct Probe { pub sent: Option<Instant>, pub heard: Option<Instant>, pub rtt: Option<Duration> }

pub struct Peer {
    pub id: u64, pub sid: Option<u32>, pub ticket: Ticket, pub public: PublicKey, pub key: [u8; 32], pub index: u32, pub tunn: Tunn,
    pub paths: HashMap<Path, Probe>, pub active: Option<Path>, pub active_since: Instant,
    pub pending: HashMap<u64, (Path, Instant, bool)>,
    /// Until then, every address is tried in quick succession.
    pub burst: Instant, pub last_init: Option<Instant>, pub created: Instant, pub gone: Option<Instant>,
    results: VecDeque<Option<f32>>, pub rx: u64, pub tx: u64, pub had_link: bool,
}

pub struct ProbePlan { pub path: Path, pub counted: bool }

impl Peer {
    pub fn new(id: u64, sid: u32, ticket: Ticket, public: PublicKey, key: [u8; 32], index: u32, tunn: Tunn) -> Self {
        let n = Instant::now();
        Peer { id, sid: Some(sid), ticket, public, key, index, tunn, paths: HashMap::from([(Path::Relay, Probe::default())]), active: None, active_since: n, pending: HashMap::new(), burst: n + Duration::from_secs(15), last_init: None, created: n, gone: None, results: VecDeque::new(), rx: 0, tx: 0, had_link: false }
    }
    pub fn retry(&mut self) { self.burst = Instant::now() + Duration::from_secs(15); }
    pub fn add_candidate(&mut self, a: SocketAddr) -> bool {
        let ip = a.ip(); if a.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || self.paths.len() > 40 { return false }
        let new = !self.paths.contains_key(&Path::Direct(a)); self.paths.entry(Path::Direct(a)).or_default(); if new { self.retry(); } new
    }
    pub fn alive(&self, p: Path) -> bool { self.paths.get(&p).and_then(|x| x.heard).is_some_and(|h| h.elapsed() < PATH_TIMEOUT) }
    pub fn session(&self) -> bool { self.tunn.time_since_last_handshake().is_some_and(|d| d < Duration::from_secs(175)) }
    pub fn linked(&self) -> bool { self.session() && self.active.is_some_and(|a| self.alive(a)) }
    /// Where to send now. Before anything has answered, the relay is the best guess.
    pub fn route(&self) -> Option<Path> { self.active.or(self.sid.map(|_| Path::Relay)) }

    /// Decides which paths to probe at this moment.
    pub fn plan(&mut self, now: Instant) -> Vec<ProbePlan> {
        let timed: Vec<u64> = self.pending.iter().filter(|(_, (_, t, _))| now - *t > LOSS_AFTER).map(|(k, _)| *k).collect();
        for k in timed { if let Some((p, _, true)) = self.pending.remove(&k) { if self.active == Some(p) { self.record(None); } } }
        if let Some(a) = self.active { if !self.alive(a) { tracing::info!(peer = %self.ticket.name, path = ?a, "path lost"); self.active = None; self.retry(); if a != Path::Relay && self.alive(Path::Relay) { self.switch(Path::Relay); } } }
        let direct = matches!(self.active, Some(Path::Direct(_))); let burst = now < self.burst; let active = self.active;
        // A path in use that misses a beat is checked faster, so failures are noticed within seconds.
        let shaky = active.and_then(|a| self.paths[&a].heard).is_some_and(|h| h.elapsed() > Duration::from_millis(1300));
        self.paths.iter_mut().filter_map(|(p, x)| {
            let every = if Some(*p) == active { if shaky { 300 } else { 1000 } }
                else if *p == Path::Relay { if active.is_none() { 400 } else { 2500 } }
                else if direct { 30_000 } else if burst { 400 } else { 5000 };
            if x.sent.is_some_and(|s| now - s < Duration::from_millis(every)) { return None } x.sent = Some(now); Some(ProbePlan { path: *p, counted: Some(*p) == active && !shaky })
        }).collect()
    }
    fn switch(&mut self, p: Path) { if self.active != Some(p) { tracing::info!(peer = %self.ticket.name, path = ?p, "using path"); self.active = Some(p); self.active_since = Instant::now(); self.results.clear(); } }

    pub fn answered(&mut self, tx: u64) {
        let Some((path, sent, counted)) = self.pending.remove(&tx) else { return }; let rtt = sent.elapsed();
        let e = self.paths.entry(path).or_default(); e.heard = Some(Instant::now()); e.rtt = Some(e.rtt.map_or(rtt, |o| (o * 3 + rtt) / 4)); let mine = e.rtt.unwrap();
        if counted && self.active == Some(path) { self.record(Some(rtt.as_secs_f32() * 1000.0)); }
        let better = match (self.active, path) { (None, _) => true, (Some(a), p) if a == p => false, (Some(Path::Relay), Path::Direct(_)) => true, (Some(Path::Direct(_)), Path::Relay) => false,
            (Some(a), _) => self.paths[&a].rtt.is_none_or(|cur| mine + Duration::from_millis(2) < cur * 4 / 5), };
        if better { self.switch(path); }
    }
    fn record(&mut self, r: Option<f32>) { self.results.push_back(r); if self.results.len() > 60 { self.results.pop_front(); } }

    pub fn status(&self) -> PeerStatus {
        let ok: Vec<f32> = self.results.iter().flatten().copied().collect(); let linked = self.linked();
        let recent = &ok[ok.len().saturating_sub(5)..];
        let ping = (linked && !recent.is_empty()).then(|| recent.iter().sum::<f32>() / recent.len() as f32);
        let jitter = (linked && ok.len() >= 5).then(|| ok.windows(2).map(|w| (w[0] - w[1]).abs()).sum::<f32>() / (ok.len() - 1) as f32);
        let loss = (linked && self.results.len() >= 10).then(|| 100.0 * (self.results.len() - ok.len()) as f32 / self.results.len() as f32);
        let state = if linked { PeerState::Connected } else if self.had_link || self.created.elapsed() > Duration::from_secs(25) { PeerState::Lost } else { PeerState::Connecting };
        PeerStatus { device: self.ticket.dev.clone(), user: self.ticket.uid.clone(), name: self.ticket.name.clone(), ip: self.ticket.ip, host: self.ticket.host, state, path: self.active.filter(|_| linked).map(Path::kind),
            endpoint: self.active.and_then(|a| match a { Path::Direct(x) => Some(x.to_string()), Path::Relay => None }), ping_ms: ping, jitter_ms: jitter, loss_pct: loss, rx_bytes: self.rx, tx_bytes: self.tx }
    }
}
