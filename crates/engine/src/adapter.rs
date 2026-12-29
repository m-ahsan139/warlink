use crate::{proto::Ticket, Config, MTU};
use anyhow::Result;
use std::io;
use tokio::sync::{mpsc, Mutex};

pub enum Adapter { Real(tun_rs::AsyncDevice), Echo(mpsc::Sender<Vec<u8>>, Mutex<mpsc::Receiver<Vec<u8>>>) }

impl Adapter {
    pub fn open(cfg: &Config, me: &Ticket) -> Result<Adapter> {
        if cfg.echo { let (tx, rx) = mpsc::channel(1024); return Ok(Adapter::Echo(tx, Mutex::new(rx))) }
        #[allow(unused_mut)]
        let mut b = tun_rs::DeviceBuilder::new().name(cfg.adapter_name.clone()).ipv4(me.ip, me.prefix, None).mtu(MTU);
        #[cfg(windows)] // lowest metric: games send their LAN search to the preferred adapter
        { b = b.with(|o| { o.metric(1).description("WARLINK private gaming network").device_guid(0x57a2_11e0_4c1d_4b6e_9a53_7741_524c_4e4b).ring_capacity(4 << 20); if let Some(f) = &cfg.wintun { o.wintun_file(f.clone()); } }); }
        Ok(Adapter::Real(b.build_async()?))
    }
    pub async fn recv(&self, b: &mut [u8]) -> io::Result<usize> {
        match self { Adapter::Real(d) => d.recv(b).await, Adapter::Echo(_, rx) => { let p = rx.lock().await.recv().await.ok_or(io::ErrorKind::BrokenPipe)?; b[..p.len()].copy_from_slice(&p); Ok(p.len()) } }
    }
    pub async fn send(&self, b: &[u8], me: std::net::Ipv4Addr) -> io::Result<usize> {
        match self { Adapter::Real(d) => d.send(b).await, Adapter::Echo(tx, _) => { if let Some(r) = echo(b, me) { let _ = tx.try_send(r); } Ok(b.len()) } }
    }
}

fn sum(b: &[u8]) -> u16 { let mut s: u32 = b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum(); while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); } !(s as u16) }
/// Turns a ping or a UDP packet (also a broadcast one) into its answer.
fn echo(b: &[u8], me: std::net::Ipv4Addr) -> Option<Vec<u8>> {
    let h = (b[0] & 15) as usize * 4; if b.len() < h + 8 { return None } let mut r = b.to_vec();
    r[16..20].copy_from_slice(&b[12..16]); r[12..16].copy_from_slice(&me.octets()); r[8] = 64; r[10..12].fill(0); let c = sum(&r[..h]); r[10..12].copy_from_slice(&c.to_be_bytes());
    match b[9] { 1 if b[h] == 8 => { r[h] = 0; r[h + 2..h + 4].fill(0); let c = sum(&r[h..]); r[h + 2..h + 4].copy_from_slice(&c.to_be_bytes()); } 17 => { r[h..h + 2].copy_from_slice(&b[h + 2..h + 4]); r[h + 2..h + 4].copy_from_slice(&b[h..h + 2]); r[h + 6..h + 8].fill(0); } _ => return None }
    Some(r)
}
