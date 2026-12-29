#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod api;

use api::{Api, Fail};
use serde::Serialize;
use serde_json::{json, Value};
use std::{sync::{Arc, Mutex as Std}, time::{Duration, Instant}};
use tauri::{Emitter, Manager, State};
use tauri_plugin_deep_link::DeepLinkExt;
use tokio::sync::Mutex;
use warlink_engine::{Config, Engine, Status, ADAPTER};

const OLDEST: u32 = 17763; // Windows 10 version 1809

#[cfg(windows)]
pub fn os_name() -> String { let v = windows_version::OsVersion::current(); format!("Windows {} (build {})", if v.build >= 22000 { 11 } else { 10 }, v.build) }
#[cfg(not(windows))]
pub fn os_name() -> String { std::env::consts::OS.into() }

#[cfg(windows)]
fn check_windows() {
    let v = windows_version::OsVersion::current(); if v.build >= OLDEST { return }
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR}; let w = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    unsafe { MessageBoxW(std::ptr::null_mut(), w("WARLINK needs Windows 10 version 1809 or newer, or Windows 11.\n\nRun Windows Update and try again.").as_ptr(), w("WARLINK").as_ptr(), MB_ICONERROR); } std::process::exit(1)
}
#[cfg(not(windows))] fn check_windows() { let _ = OLDEST; }

struct Link { engine: Engine, code: String, name: Arc<Std<String>>, report: tokio::task::JoinHandle<()>, network: Arc<Std<String>>, device: String }
struct App { api: Api, link: Mutex<Option<Link>> }
type Res<T> = Result<T, String>;
fn text(e: Fail) -> String { if matches!(e, Fail::SignedOut) { "SIGNED_OUT".into() } else { e.to_string() } }

#[derive(Serialize)] struct View { code: Option<String>, name: Option<String>, status: Option<Status> }

#[tauri::command] async fn login(app: State<'_, App>, email: String, password: String) -> Res<()> { app.api.login(email.trim(), &password).await.map_err(text) }
#[tauri::command] async fn logout(app: State<'_, App>) -> Res<()> { stop(&app).await; app.api.logout().await; Ok(()) }
#[tauri::command] async fn home(app: State<'_, App>) -> Res<Value> { let (.., email) = app.api.token().await.map_err(text)?; let mut v = app.api.rpc("dashboard", json!({})).await.map_err(text)?; v["email"] = json!(email); Ok(v) }
#[tauri::command] async fn join(app: State<'_, App>, code: String) -> Res<Value> { app.api.rpc("join_network", json!({ "p_code": code })).await.map_err(text) }
#[tauri::command] async fn view(app: State<'_, App>) -> Res<View> { let l = app.link.lock().await; Ok(View { code: l.as_ref().map(|l| l.code.clone()), name: l.as_ref().map(|l| l.name.lock().unwrap().clone()), status: l.as_ref().map(|l| l.engine.status().borrow().clone()) }) }
#[tauri::command] async fn disconnect(app: State<'_, App>) -> Res<()> { stop(&app).await; Ok(()) }
#[tauri::command] fn about() -> Value { json!({ "version": env!("CARGO_PKG_VERSION"), "os": os_name() }) }

#[tauri::command]
async fn connect(handle: tauri::AppHandle, app: State<'_, App>, code: String) -> Res<()> {
    let mut slot = app.link.lock().await; if let Some(l) = slot.take() { finish(&app.api, l).await; }
    let (private_key, device) = app.api.device().await.map_err(text)?; let (name, network) = (Arc::new(Std::new(code.clone())), Arc::new(Std::new(String::new())));
    let (api, c, d, n, id) = (app.api.clone(), code.clone(), device.clone(), name.clone(), network.clone());
    let access = Arc::new(move || { let (api, c, d, n, id) = (api.clone(), c.clone(), d.clone(), n.clone(), id.clone()); Box::pin(async move { let (a, network, title) = api.access(&c, &d).await?; *id.lock().unwrap() = network; *n.lock().unwrap() = title; Ok(a) }) as _ });
    let wintun = handle.path().resource_dir().ok().map(|p| p.join("wintun.dll")).filter(|p| p.exists()).map(|p| p.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let engine = Engine::start(Config { private_key, access, adapter_name: ADAPTER.into(), echo: false, wintun, port: 0 });
    // Tells the website what was measured: at once when something changes, otherwise three times a minute.
    let (mut st, api, id, dev) = (engine.status(), app.api.clone(), network.clone(), device.clone());
    let report = tokio::spawn(async move { let (mut last, mut at) = (String::new(), Instant::now() - Duration::from_secs(60)); loop {
        tokio::time::sleep(Duration::from_secs(2)).await; let s = st.borrow_and_update().clone(); let now = format!("{:?}{:?}{:?}", s.state, s.nat, s.peers.iter().map(|p| (&p.device, p.state, p.path, p.ping_ms.is_some())).collect::<Vec<_>>());
        let net = id.lock().unwrap().clone(); if (now != last || at.elapsed() > Duration::from_secs(20)) && send(&api, &net, &dev, &s).await { last = now; at = Instant::now(); } } });
    *slot = Some(Link { engine, code, name, report, network, device }); Ok(())
}
async fn send(api: &Api, network: &str, device: &str, s: &Status) -> bool {
    if network.is_empty() { return false } let v = serde_json::to_value(s).unwrap_or_default(); let state = match v["state"].as_str() { Some("connected") => "connected", Some("failed") => "failed", Some("disconnected") => "disconnected", _ => "connecting" };
    let peers: Vec<Value> = v["peers"].as_array().into_iter().flatten().map(|p| json!({ "dev": p["device"], "state": p["state"], "path": p["path"], "ping": p["ping_ms"], "jitter": p["jitter_ms"], "loss": p["loss_pct"] })).collect();
    api.rpc("report_status", json!({ "p_network": network, "p_device": device, "p_state": state, "p_nat": v["nat"], "p_peers": peers })).await.is_ok()
}
async fn finish(api: &Api, l: Link) { l.report.abort(); let mut s = l.engine.status().borrow().clone(); l.engine.stop().await; s.state = warlink_engine::State::Disconnected; s.peers.clear(); let n = l.network.lock().unwrap().clone(); let _ = tokio::time::timeout(Duration::from_secs(3), send(api, &n, &l.device, &s)).await; }
async fn stop(app: &App) { if let Some(l) = app.link.lock().await.take() { finish(&app.api, l).await; } }

fn main() {
    check_windows(); let _ = tracing_subscriber::fmt().try_init();
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|a, _, _| { if let Some(w) = a.get_webview_window("main") { let _ = w.unminimize(); let _ = w.set_focus(); } }))
        .plugin(tauri_plugin_deep_link::init()).plugin(tauri_plugin_opener::init())
        .manage(App { api: Api::new(), link: Mutex::new(None) })
        .invoke_handler(tauri::generate_handler![login, logout, home, join, view, connect, disconnect, about, open_site, pending_link])
        .setup(|a| { let h = a.handle().clone(); a.deep_link().on_open_url(move |e| { for u in e.urls() { let _ = h.emit("link", u.to_string()); } }); Ok(()) })
        .build(tauri::generate_context!()).expect("WARLINK could not start")
        .run(|h, e| if let tauri::RunEvent::ExitRequested { api, .. } = e { // close the tunnel before leaving
            let h2 = h.clone(); let busy = tauri::async_runtime::block_on(async { h2.state::<App>().link.lock().await.is_some() });
            if busy { api.prevent_exit(); let h = h.clone(); tauri::async_runtime::spawn(async move { stop(&h.state::<App>()).await; h.exit(0); }); } });
}
#[tauri::command] fn pending_link(h: tauri::AppHandle) -> Option<String> { h.deep_link().get_current().ok().flatten().and_then(|u| u.first().map(|u| u.to_string())) }
#[tauri::command] fn open_site(h: tauri::AppHandle, path: String) -> Res<()> { use tauri_plugin_opener::OpenerExt; if !path.starts_with('/') { return Err("bad path".into()) } h.opener().open_url(format!("{}{path}", option_env!("WARLINK_SITE").unwrap_or("https://warlink-one.vercel.app")), None::<&str>).map_err(|e| e.to_string()) }
