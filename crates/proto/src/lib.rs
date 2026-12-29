//! Everything the engine and the coordination server must agree on:
//! signed tickets, control messages (JSON over WebSocket) and UDP frames.

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use blake2::{digest::{consts::U16, Mac}, Blake2s256, Blake2sMac, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};
pub use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_VERSION: u8 = 1;
/// Tolerated difference between the clocks of a PC and the website.
pub const CLOCK_SKEW: u64 = 300;

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }
pub fn random<const N: usize>() -> [u8; N] { let mut b = [0u8; N]; getrandom::getrandom(&mut b).expect("system random source"); b }
pub fn b64(b: &[u8]) -> String { STANDARD.encode(b) }
pub fn key32(s: &str) -> Result<[u8; 32]> { STANDARD.decode(s.trim())?.try_into().ok().context("expected a 32 byte key") }

/// Proof, signed by the website, that a device belongs to a network.
/// Peers check each other's ticket themselves, so even the coordination
/// server cannot add a device to somebody's network.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Ticket {
    pub v: u8,
    /// Network ID such as WL-8291-73K2
    pub net: String,
    pub dev: String,
    pub uid: String,
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// WireGuard public key, base64
    pub wg: String,
    /// Owner of the network
    #[serde(default)]
    pub host: bool,
    pub iat: u64,
    pub exp: u64,
}

impl Ticket {
    pub fn sign(&self, key: &SigningKey) -> String {
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).expect("ticket is serialisable"));
        let sig = key.sign(body.as_bytes());
        format!("{body}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }
    pub fn verify(raw: &str, key: &VerifyingKey) -> Result<Ticket> {
        ensure!(raw.len() < 4096, "ticket too large");
        let (body, sig) = raw.split_once('.').context("malformed ticket")?;
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig)?)?;
        key.verify_strict(body.as_bytes(), &sig).context("ticket signature is not valid")?;
        let t: Ticket = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?;
        ensure!(t.v == PROTOCOL_VERSION, "unsupported ticket version {}", t.v);
        ensure!(t.exp + CLOCK_SKEW > now(), "ticket has expired");
        ensure!(t.iat < now() + CLOCK_SKEW, "ticket is from the future, check this PC's clock");
        ensure!((8..=30).contains(&t.prefix), "bad network prefix");
        key32(&t.wg)?;
        Ok(t)
    }
    pub fn public_key(&self) -> Result<PublicKey> { Ok(PublicKey::from(key32(&self.wg)?)) }
}

/// Order from the website to end access, signed with the same key as tickets.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Kick { pub act: String, pub net: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub uid: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub dev: Option<String>, pub iat: u64 }
impl Kick {
    pub fn sign(&self, key: &SigningKey) -> String { let b = URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).expect("serialisable")); let s = key.sign(b.as_bytes()); format!("{b}.{}", URL_SAFE_NO_PAD.encode(s.to_bytes())) }
    pub fn verify(raw: &str, key: &VerifyingKey) -> Result<Kick> {
        ensure!(raw.len() < 2048); let (b, s) = raw.trim().split_once('.').context("malformed")?;
        key.verify_strict(b.as_bytes(), &Signature::from_slice(&URL_SAFE_NO_PAD.decode(s)?)?)?;
        let k: Kick = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b)?)?; ensure!(k.act == "kick" && k.iat.abs_diff(now()) < CLOCK_SKEW, "stale order"); Ok(k)
    }
}

/* ---------- Control channel ---------- */

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    /// `proof` shows that the sender holds the private key named in the ticket.
    Hello { ticket: String, proof: String, version: String },
    Candidates { list: Vec<SocketAddr> },
    Renew { ticket: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    Challenge { nonce: String, key: String },
    Welcome { sid: u32, token: String, udp_ports: [u16; 2], peers: Vec<PeerInfo> },
    Peer { peer: PeerInfo },
    Left { sid: u32 },
    /// The website withdrew this device's access: cut it off now.
    Revoked { dev: String },
    /// The session is over and must not be retried without a new ticket.
    Kicked { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo { pub sid: u32, pub ticket: String, pub candidates: Vec<SocketAddr> }

/// Both sides compute this from their own private key and the other's public key.
pub fn proof(shared: &[u8; 32], nonce: &[u8]) -> [u8; 32] {
    Blake2s256::new().chain_update(b"warlink-proof-1").chain_update(shared).chain_update(nonce).finalize().into()
}
pub fn same(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0 }

/* ---------- UDP frames ----------
   WireGuard packets start with 1..=4, ours start with "WL", so both share one port. */

pub const MAGIC: [u8; 2] = *b"WL";
pub const T_BIND: u8 = 1;
pub const T_BOUND: u8 = 2;
pub const T_RELAY: u8 = 3;
pub const T_PING: u8 = 5;
pub const T_PONG: u8 = 6;
pub const RELAY_HEADER: usize = 11;

pub fn mac16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key).expect("32 byte key");
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}
fn sealed(mut b: Vec<u8>, key: &[u8; 32]) -> Vec<u8> { let m = mac16(key, &b); b.extend_from_slice(&m); b }
fn open<'a>(b: &'a [u8], key: &[u8; 32]) -> Result<&'a [u8]> {
    ensure!(b.len() > 16, "short frame");
    let (d, m) = b.split_at(b.len() - 16);
    ensure!(same(&mac16(key, d), m), "bad frame authenticator");
    Ok(d)
}
fn u32_at(b: &[u8], i: usize) -> u32 { u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) }
fn u64_at(b: &[u8], i: usize) -> u64 { u64::from_be_bytes(b[i..i + 8].try_into().unwrap()) }

pub fn frame_type(b: &[u8]) -> Option<u8> { (b.len() >= 3 && b[..2] == MAGIC).then(|| b[2]) }

pub fn bind_frame(sid: u32, seq: u32, token: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![MAGIC[0], MAGIC[1], T_BIND]; b.extend(sid.to_be_bytes()); b.extend(seq.to_be_bytes()); sealed(b, token)
}
pub fn bind_sid(b: &[u8]) -> Option<u32> { (b.len() == 27).then(|| u32_at(b, 3)) }
pub fn open_bind(b: &[u8], token: &[u8; 32]) -> Result<u32> { let d = open(b, token)?; ensure!(d.len() == 11); Ok(u32_at(d, 7)) }

pub fn bound_frame(seq: u32, seen: SocketAddr, token: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![MAGIC[0], MAGIC[1], T_BOUND]; b.extend(seq.to_be_bytes()); b.extend(seen.port().to_be_bytes());
    match seen.ip().to_canonical() { IpAddr::V4(a) => b.extend(a.octets()), IpAddr::V6(a) => b.extend(a.octets()) }
    sealed(b, token)
}
pub fn open_bound(b: &[u8], token: &[u8; 32]) -> Result<(u32, SocketAddr)> {
    let d = open(b, token)?;
    let ip: IpAddr = match d.len() {
        13 => Ipv4Addr::from(<[u8; 4]>::try_from(&d[9..13])?).into(),
        25 => Ipv6Addr::from(<[u8; 16]>::try_from(&d[9..25])?).into(),
        _ => bail!("bad length"),
    };
    Ok((u32_at(d, 3), SocketAddr::new(ip, u16::from_be_bytes([d[7], d[8]]))))
}

pub fn relay_frame(src: u32, dst: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(RELAY_HEADER + payload.len());
    b.extend([MAGIC[0], MAGIC[1], T_RELAY]); b.extend(src.to_be_bytes()); b.extend(dst.to_be_bytes()); b.extend(payload); b
}
pub fn open_relay(b: &[u8]) -> Option<(u32, u32, &[u8])> { (b.len() > RELAY_HEADER).then(|| (u32_at(b, 3), u32_at(b, 7), &b[RELAY_HEADER..])) }

/// Short stable name of a device in path probes.
pub fn peer_id(public: &PublicKey) -> u64 { u64_at(&Blake2s256::digest(public.as_bytes()), 0) }
/// Path probes are authenticated with a key only the two peers can compute.
pub fn probe_key(me: &StaticSecret, peer: &PublicKey) -> [u8; 32] {
    Blake2s256::new().chain_update(b"warlink-probe-1").chain_update(me.diffie_hellman(peer).as_bytes()).finalize().into()
}
pub fn probe_frame(kind: u8, from: u64, tx: u64, key: &[u8; 32]) -> Vec<u8> {
    let mut b = vec![MAGIC[0], MAGIC[1], kind]; b.extend(from.to_be_bytes()); b.extend(tx.to_be_bytes()); sealed(b, key)
}
pub fn probe_from(b: &[u8]) -> Option<u64> { (b.len() == 35).then(|| u64_at(b, 3)) }
pub fn open_probe(b: &[u8], key: &[u8; 32]) -> Result<u64> { let d = open(b, key)?; ensure!(d.len() == 19); Ok(u64_at(d, 11)) }

#[cfg(test)]
mod tests {
    use super::*;
    fn ticket() -> Ticket { Ticket { v: 1, net: "WL-8291-73K2".into(), dev: "d".into(), uid: "u".into(), name: "PC".into(), ip: Ipv4Addr::new(10, 87, 1, 2), prefix: 24, wg: b64(&[7; 32]), host: false, iat: now(), exp: now() + 60 } }

    #[test] fn ticket_round_trip_and_forgery() {
        let k = SigningKey::from_bytes(&random()); let other = SigningKey::from_bytes(&random());
        let s = ticket().sign(&k);
        assert_eq!(Ticket::verify(&s, &k.verifying_key()).unwrap(), ticket());
        assert!(Ticket::verify(&s, &other.verifying_key()).is_err());
        let (body, sig) = s.split_once('.').unwrap();
        let mut t = ticket(); t.net = "WL-0000-0000".into();
        let forged = format!("{}.{sig}", t.sign(&other).split_once('.').unwrap().0);
        assert_ne!(forged.split_once('.').unwrap().0, body);
        assert!(Ticket::verify(&forged, &k.verifying_key()).is_err());
    }
    #[test] fn expired_ticket_is_refused() {
        let k = SigningKey::from_bytes(&random()); let mut t = ticket(); t.exp = now() - CLOCK_SKEW - 1;
        assert!(Ticket::verify(&t.sign(&k), &k.verifying_key()).is_err());
    }
    #[test] fn frames() {
        let key = random(); let v4: SocketAddr = "203.0.113.9:4000".parse().unwrap(); let v6: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
        let b = bind_frame(5, 6, &key); assert_eq!(bind_sid(&b), Some(5)); assert_eq!(open_bind(&b, &key).unwrap(), 6); assert!(open_bind(&b, &random()).is_err());
        for a in [v4, v6] { assert_eq!(open_bound(&bound_frame(1, a, &key), &key).unwrap(), (1, a)); }
        assert_eq!(open_relay(&relay_frame(1, 2, b"hi")).unwrap(), (1, 2, &b"hi"[..]));
        let p = probe_frame(T_PING, 9, 77, &key); assert_eq!(probe_from(&p), Some(9)); assert_eq!(open_probe(&p, &key).unwrap(), 77);
        let mut bad = p.clone(); bad[2] = T_PONG; assert!(open_probe(&bad, &key).is_err());
    }
    #[test] fn probe_keys_match_on_both_sides() {
        let (a, b) = (StaticSecret::from(random::<32>()), StaticSecret::from(random::<32>()));
        assert_eq!(probe_key(&a, &PublicKey::from(&b)), probe_key(&b, &PublicKey::from(&a)));
    }
}
