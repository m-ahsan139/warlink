//! WebSocket link to the coordination server. Reconnects for ever; tunnels that
//! are already up keep working while it is away.

use crate::{Access, AccessError, AccessSource};
use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use std::{net::{IpAddr, SocketAddr}, time::{Duration, Instant}};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use warlink_proto::*;

#[derive(Debug)]
pub enum Event { Online { sid: u32, token: [u8; 32], server: IpAddr, ports: [u16; 2], peers: Vec<PeerInfo> }, Peer(PeerInfo), Left(u32), Revoked(String), Offline(String), Denied(String) }

fn renew_after(t: &Ticket) -> Duration { Duration::from_secs((t.exp.saturating_sub(now()) * 2 / 3).max(5)) }

pub async fn run(source: AccessSource, first: Access, secret: StaticSecret, ev: mpsc::Sender<Event>, mut cands: tokio::sync::watch::Receiver<Vec<SocketAddr>>) {
    let mut access = first; let mut wait = 1u64;
    loop {
        let t0 = Instant::now();
        let why = match session(&source, &mut access, &secret, &ev, &mut cands).await { Ok(Some(denied)) => { let _ = ev.send(Event::Denied(denied)).await; return } Ok(None) => "server closed the connection".into(), Err(e) => format!("{e:#}") };
        if ev.send(Event::Offline(why)).await.is_err() { return }
        wait = if t0.elapsed() > Duration::from_secs(30) { 1 } else { (wait * 2).min(20) };
        tokio::time::sleep(Duration::from_millis(wait * 1000 + (random::<1>()[0] as u64) * 4)).await;
        // A ticket that is about to run out would be refused.
        let left = Ticket::verify(&access.ticket, &VerifyingKey::from_bytes(&access.verify_key).expect("checked at start")).map(|t| t.exp.saturating_sub(now())).unwrap_or(0);
        if left < 60 { match source().await { Ok(a) => access = a, Err(AccessError::Denied(r)) => { let _ = ev.send(Event::Denied(r)).await; return } Err(AccessError::Temporary(_)) => {} } }
    }
}

/// Ok(Some(reason)) means access was withdrawn.
async fn session(source: &AccessSource, access: &mut Access, secret: &StaticSecret, ev: &mpsc::Sender<Event>, cands: &mut tokio::sync::watch::Receiver<Vec<SocketAddr>>) -> Result<Option<String>> {
    let key = VerifyingKey::from_bytes(&access.verify_key)?;
    let (ws, _) = tokio::time::timeout(Duration::from_secs(10), tokio_tungstenite::connect_async(&access.server)).await.context("the coordination server did not answer")?.context("cannot reach the coordination server")?;
    let server = match ws.get_ref() { tokio_tungstenite::MaybeTlsStream::Plain(s) => s.peer_addr()?, tokio_tungstenite::MaybeTlsStream::Rustls(s) => s.get_ref().0.peer_addr()?, _ => anyhow::bail!("unexpected stream") }.ip().to_canonical();
    let (mut out, mut inp) = ws.split(); let mut heard = Instant::now(); let mut beat = tokio::time::interval(Duration::from_secs(3)); let mut online = false;
    let mut renew = Box::pin(tokio::time::sleep(renew_after(&Ticket::verify(&access.ticket, &key)?)));
    let text = |m: &ClientMsg| Message::Text(serde_json::to_string(m).expect("serialisable").into());
    loop { tokio::select! {
        _ = beat.tick() => anyhow::ensure!(heard.elapsed() < Duration::from_secs(12), "lost contact with the coordination server"),
        _ = &mut renew, if online => match source().await {
            Ok(a) => { let t = Ticket::verify(&a.ticket, &key)?; out.send(text(&ClientMsg::Renew { ticket: a.ticket.clone() })).await?; renew = Box::pin(tokio::time::sleep(renew_after(&t))); *access = a }
            Err(AccessError::Denied(r)) => return Ok(Some(r)),
            Err(AccessError::Temporary(e)) => { tracing::warn!("ticket renewal: {e}"); renew = Box::pin(tokio::time::sleep(Duration::from_secs(20))) }
        },
        c = cands.changed(), if online => { c?; let list = cands.borrow_and_update().clone(); out.send(text(&ClientMsg::Candidates { list })).await? }
        m = inp.next() => { heard = Instant::now(); let m = m.context("connection closed")??;
            let Message::Text(s) = m else { if matches!(m, Message::Close(_)) { return Ok(None) } if matches!(m, Message::Ping(_)) { out.flush().await? } continue };
            match serde_json::from_str::<ServerMsg>(&s)? {
                ServerMsg::Challenge { nonce, key } => { let shared = secret.diffie_hellman(&PublicKey::from(key32(&key)?)); let p = proof(shared.as_bytes(), &key32(&nonce)?);
                    out.send(text(&ClientMsg::Hello { ticket: access.ticket.clone(), proof: b64(&p), version: env!("CARGO_PKG_VERSION").into() })).await? }
                ServerMsg::Welcome { sid, token, udp_ports, peers } => { online = true; ev.send(Event::Online { sid, token: key32(&token)?, server, ports: udp_ports, peers }).await?; let list = cands.borrow_and_update().clone(); out.send(text(&ClientMsg::Candidates { list })).await? }
                ServerMsg::Peer { peer } => ev.send(Event::Peer(peer)).await?,
                ServerMsg::Left { sid } => ev.send(Event::Left(sid)).await?,
                ServerMsg::Revoked { dev } => ev.send(Event::Revoked(dev)).await?,
                ServerMsg::Kicked { reason } => return match source().await { // ask the website, it has the last word
                    Err(AccessError::Denied(r)) => Ok(Some(r)), Err(AccessError::Temporary(_)) => Ok(Some(reason)), Ok(a) => { *access = a; anyhow::bail!(reason) } },
            } }
    } }
}
