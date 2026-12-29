//! Talks to the WARLINK website's services. Tokens stay in this process and in
//! Windows Credential Manager; the window never sees them.
use serde_json::{json, Value};
use std::{sync::Arc, time::{Duration, Instant}};
use tokio::sync::Mutex;
use warlink_engine::{proto, Access, AccessError};

const URL: &str = match option_env!("WARLINK_API_URL") { Some(u) => u, None => "https://bnnxzdwfixzzcmrgzhwq.supabase.co" };
const KEY: &str = match option_env!("WARLINK_API_KEY") { Some(u) => u, None => "sb_publishable_kU1o_d6iZ4DshjloxPhQZw_MfFqb6ul" };

#[derive(Debug)] pub enum Fail { SignedOut, Offline, Said(String) }
impl std::fmt::Display for Fail { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { match self { Fail::SignedOut => write!(f, "Log in again."), Fail::Offline => write!(f, "Cannot reach WARLINK. Check your internet connection."), Fail::Said(s) => write!(f, "{s}") } } }

fn secret(name: &str) -> Option<keyring::Entry> { keyring::Entry::new("WARLINK", name).ok() }
fn load(name: &str) -> Option<String> { secret(name)?.get_password().ok() }
fn save(name: &str, v: &str) -> Result<(), Fail> { secret(name).ok_or(()).and_then(|e| e.set_password(v).map_err(|_| ())).map_err(|_| Fail::Said("Windows could not store your sign-in safely.".into())) }

struct Session { token: String, until: Instant, user: String, email: String }
#[derive(Clone)] pub struct Api { http: reqwest::Client, session: Arc<Mutex<Option<Session>>> }

impl Api {
    pub fn new() -> Self { Api { http: reqwest::Client::builder().timeout(Duration::from_secs(12)).build().expect("http client"), session: Default::default() } }
    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Result<(u16, Value), Fail> {
        let r = self.http.post(format!("{URL}{path}")).header("apikey", KEY).bearer_auth(token.unwrap_or(KEY)).json(&body).send().await.map_err(|_| Fail::Offline)?;
        let code = r.status().as_u16(); let v: Value = r.json().await.unwrap_or(Value::Null); if code >= 500 && code != 503 { return Err(Fail::Offline) } Ok((code, v))
    }
    fn keep(v: &Value) -> Result<Session, Fail> { save("session", v["refresh_token"].as_str().unwrap_or(""))?;
        Ok(Session { token: v["access_token"].as_str().unwrap_or("").into(), until: Instant::now() + Duration::from_secs(v["expires_in"].as_u64().unwrap_or(3600).saturating_sub(90)), user: v["user"]["id"].as_str().unwrap_or("").into(), email: v["user"]["email"].as_str().unwrap_or("").into() }) }
    pub async fn login(&self, email: &str, password: &str) -> Result<(), Fail> {
        let (code, v) = self.post("/auth/v1/token?grant_type=password", None, json!({ "email": email, "password": password })).await?;
        if code != 200 { let m = v["msg"].as_str().or(v["error_description"].as_str()).unwrap_or(""); return Err(Fail::Said(if m.contains("not confirmed") { "Confirm your email first. Open the link we sent you." } else if code == 429 { "Too many attempts. Wait a few minutes." } else { "That email and password do not match." }.into())) }
        *self.session.lock().await = Some(Self::keep(&v)?); Ok(())
    }
    pub async fn logout(&self) { if let Some(s) = self.session.lock().await.take() { let _ = self.post("/auth/v1/logout?scope=local", Some(&s.token), json!({})).await; } if let Some(e) = secret("session") { let _ = e.delete_credential(); } }
    /// A valid token, renewed when needed: (token, user id, email).
    pub async fn token(&self) -> Result<(String, String, String), Fail> {
        let mut s = self.session.lock().await;
        if s.as_ref().is_none_or(|s| s.until < Instant::now()) {
            let old = load("session").filter(|x| !x.is_empty()).ok_or(Fail::SignedOut)?; let (code, v) = self.post("/auth/v1/token?grant_type=refresh_token", None, json!({ "refresh_token": old })).await?;
            if code == 429 { return Err(Fail::Offline) } if code != 200 { *s = None; return Err(Fail::SignedOut) } *s = Some(Self::keep(&v)?);
        }
        let s = s.as_ref().expect("just set"); Ok((s.token.clone(), s.user.clone(), s.email.clone()))
    }
    pub async fn rpc(&self, name: &str, args: Value) -> Result<Value, Fail> {
        let (t, ..) = self.token().await?; let (code, v) = self.post(&format!("/rest/v1/rpc/{name}"), Some(&t), args).await?;
        match code { 200..=299 => Ok(v), 401 => { *self.session.lock().await = None; Err(Fail::SignedOut) } _ => Err(Fail::Said(v["message"].as_str().unwrap_or("Something went wrong. Try again.").into())) }
    }
    /// This PC's identity for the signed-in user. The private key never leaves the PC.
    pub async fn device(&self) -> Result<([u8; 32], String), Fail> {
        let (_, user, _) = self.token().await?; let slot = format!("device-{user}");
        let key = match load(&slot).and_then(|k| proto::key32(&k).ok()) { Some(k) => k, None => { let k: [u8; 32] = proto::random(); save(&slot, &proto::b64(&k))?; k } };
        let public = proto::b64(proto::PublicKey::from(&proto::StaticSecret::from(key)).as_bytes()); let pc = std::env::var("COMPUTERNAME").unwrap_or("My PC".into());
        let id = self.rpc("register_device", json!({ "p_name": pc, "p_key": public, "p_os": crate::os_name(), "p_version": env!("CARGO_PKG_VERSION") })).await?;
        Ok((key, id.as_str().unwrap_or("").into()))
    }
    pub async fn access(&self, code: &str, device: &str) -> Result<(Access, String, String), AccessError> {
        let (t, ..) = self.token().await.map_err(|e| match e { Fail::Offline => AccessError::Temporary(e.to_string()), _ => AccessError::Denied(e.to_string()) })?;
        let (status, v) = self.post("/functions/v1/access", Some(&t), json!({ "action": "access", "code": code, "device_id": device })).await.map_err(|e| AccessError::Temporary(e.to_string()))?;
        match status { 200 => { let s = |k: &str| v[k].as_str().unwrap_or("").to_string(); Ok((Access { ticket: s("ticket"), server: s("server"), verify_key: proto::key32(&s("verify_key")).map_err(|_| AccessError::Temporary("bad answer from WARLINK".into()))? }, s("network_id"), s("network_name"))) }
            403 => Err(AccessError::Denied(v["denied"].as_str().unwrap_or("Access refused.").into())), 401 => { *self.session.lock().await = None; Err(AccessError::Temporary("Signing in again".into())) } _ => Err(AccessError::Temporary(v["error"].as_str().unwrap_or("WARLINK is not answering.").into())) }
    }
}
