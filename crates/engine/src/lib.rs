//! WARLINK networking engine.
//!
//! One WireGuard tunnel (boringtun) per peer over a single UDP socket. Paths are
//! found by probing every known address of a peer; the relay carries traffic until,
//! or whenever, no direct path answers. LAN broadcasts are copied to every peer so
//! that games can find each other's servers.

mod adapter;
mod control;
mod peer;
mod run;

use serde::Serialize;
use std::{future::Future, net::Ipv4Addr, pin::Pin, sync::Arc};
use tokio::{sync::{mpsc, watch}, task::JoinHandle};
pub use warlink_proto as proto;

/// Room for WireGuard, UDP, IP and the relay header even on PPPoE lines.
pub const MTU: u16 = 1380;
pub const ADAPTER: &str = "WARLINK";

#[derive(Clone, Debug)]
pub struct Access { pub ticket: String, pub server: String, pub verify_key: [u8; 32] }

#[derive(Debug)]
pub enum AccessError { /** Not a member any more: stop. */ Denied(String), /** No internet or the site is down: try again. */ Temporary(String) }
/// Fetches a fresh ticket from the website. Called at start and before each expiry.
pub type AccessSource = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Access, AccessError>> + Send>> + Send + Sync>;

pub struct Config {
    pub private_key: [u8; 32],
    pub access: AccessSource,
    pub adapter_name: String,
    /// No adapter: answers pings and UDP by itself. For testing another PC against.
    pub echo: bool,
    /// Location of wintun.dll on Windows
    pub wintun: Option<String>,
    /// Fixed UDP port, or 0 for any. For people who forward a port by hand.
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State { Connecting, Connected, Reconnecting, Failed, Disconnected }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState { Connecting, Connected, Lost }

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind { Direct, Relay }

#[derive(Clone, Debug, Serialize)]
pub struct PeerStatus {
    pub device: String, pub user: String, pub name: String, pub ip: Ipv4Addr, pub host: bool, pub state: PeerState,
    pub path: Option<PathKind>, pub endpoint: Option<String>,
    /// Measured, never estimated: null until enough probes have been answered.
    pub ping_ms: Option<f32>, pub jitter_ms: Option<f32>, pub loss_pct: Option<f32>,
    pub rx_bytes: u64, pub tx_bytes: u64,
}

/// How this internet connection hands out ports, which decides how often direct links work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Nat { Unknown, /** direct links usually work */ Friendly, /** a new port per destination */ Strict, Blocked }

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub state: State, pub error: Option<String>, pub network: Option<String>, pub ip: Option<Ipv4Addr>,
    pub server_online: bool, pub nat: Nat, pub public_address: Option<String>, pub local_port: u16, pub peers: Vec<PeerStatus>,
}
impl Status { fn new() -> Self { Status { state: State::Connecting, error: None, network: None, ip: None, server_online: false, nat: Nat::Unknown, public_address: None, local_port: 0, peers: vec![] } } }

pub struct Engine { stop: mpsc::Sender<()>, status: watch::Receiver<Status>, task: JoinHandle<()> }
impl Engine {
    pub fn start(cfg: Config) -> Engine {
        let (stop, stopped) = mpsc::channel(1); let (tx, status) = watch::channel(Status::new());
        let task = tokio::spawn(async move {
            let end = run::run(cfg, stopped, &tx).await;
            tx.send_modify(|s| { s.peers.clear(); s.server_online = false; match end { Ok(()) => { s.state = State::Disconnected; s.error = None } Err(e) => { tracing::warn!("engine stopped: {e:#}"); s.state = State::Failed; s.error = Some(format!("{e:#}")) } } });
        });
        Engine { stop, status, task }
    }
    pub fn status(&self) -> watch::Receiver<Status> { self.status.clone() }
    /// Closes the tunnels and removes the adapter before returning.
    pub async fn stop(self) { let _ = self.stop.send(()).await; let _ = self.task.await; }
}
