//! Test and troubleshooting tool: runs the same engine as the desktop app without a window.
//!   warlink-cli signkey                                   new website signing key
//!   warlink-cli device                                    new device key
//!   warlink-cli ticket SIGNKEY NET DEV NAME IP WGPUB TTL  sign a ticket (what the website does)
//!   warlink-cli kick SIGNKEY NET DEV                     sign a removal
//!   warlink-cli up TICKETFILE SERVER VERIFYKEY PRIVKEY [adapter | "echo" for a test partner] [statusfile]
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use warlink_engine::{proto::*, Access, AccessError, Config, Engine, ADAPTER};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or("info".into())).with_writer(std::io::stderr).init();
    let a: Vec<String> = std::env::args().skip(1).collect(); let g = |i: usize| a.get(i).cloned().context("missing argument, see the source for usage");
    match g(0)?.as_str() {
        "signkey" => { let s: [u8; 32] = random(); println!("{} {}", b64(&s), b64(SigningKey::from_bytes(&s).verifying_key().as_bytes())) }
        "device" => { let s: [u8; 32] = random(); println!("{} {}", b64(&s), b64(PublicKey::from(&StaticSecret::from(s)).as_bytes())) }
        "ticket" => { let t = Ticket { v: 1, net: g(2)?, dev: g(3)?, uid: g(3)?, name: g(4)?, ip: g(5)?.parse()?, prefix: 24, wg: g(6)?, host: false, iat: now(), exp: now() + g(7)?.parse::<u64>()? }; println!("{}", t.sign(&SigningKey::from_bytes(&key32(&g(1)?)?))) }
        "kick" => println!("{}", Kick { act: "kick".into(), net: g(2)?, uid: None, dev: Some(g(3)?), iat: now() }.sign(&SigningKey::from_bytes(&key32(&g(1)?)?))),
        "up" => {
            let (file, server, key) = (g(1)?, g(2)?, key32(&g(3)?)?);
            let access = Arc::new(move || { let r = std::fs::read_to_string(&file).map_err(|e| AccessError::Temporary(e.to_string())).and_then(|t| if t.trim() == "DENIED" { Err(AccessError::Denied("removed from the network".into())) } else { Ok(Access { ticket: t.trim().into(), server: server.clone(), verify_key: key }) }); Box::pin(async move { r }) as _ });
            let e = Engine::start(Config { private_key: key32(&g(4)?)?, access, adapter_name: a.get(5).cloned().unwrap_or(ADAPTER.into()), echo: a.get(5).is_some_and(|n| n == "echo"), wintun: std::env::var("WARLINK_WINTUN").ok(), port: 0 });
            let mut s = e.status(); let out = a.get(6).cloned();
            #[cfg(unix)] let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            #[cfg(unix)] let ended = async { term.recv().await; }; #[cfg(not(unix))] let ended = std::future::pending::<()>();
            let watch = async { loop { if s.changed().await.is_err() { break } let v = s.borrow_and_update().clone(); let j = serde_json::to_string(&v).unwrap(); match &out { Some(f) => { let t = format!("{f}.tmp"); let _ = std::fs::write(&t, j).and_then(|_| std::fs::rename(&t, f)); } None => println!("{j}") } if v.state == warlink_engine::State::Failed { break } } };
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = ended => {}, _ = watch => {} } e.stop().await
        }
        _ => anyhow::bail!("unknown command"),
    }
    Ok(())
}
