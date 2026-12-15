//! Ручной smoke-тест ядра: локальный SOCKS-сервер → импорт профиля → connect → HTTP через прокси →
//! диагностика мастера → disconnect. Не входит в `cargo test`; запуск: `cargo run --example smoke`.
//! Системный прокси, TUN и реестр не изменяются (systemProxy=false, система только диагностируется).

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use shelbythrone_lib::http;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::AppState;
use shelbythrone_lib::util;

struct Guard {
    state: Option<Arc<AppState>>,
    server: Option<Child>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(st) = &self.state {
            let _ = st.disconnect_blocking();
        }
        if let Some(c) = self.server.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn main() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("smoke");
    let data = base.join("data");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&data).expect("создать каталог данных");

    let mut s = Settings::default();
    s.system_proxy = false;
    s.mixed_port = 21808;
    s.clash_port = 21809;
    s.tun_enabled = false;
    s.scanner_enabled = false;
    s.launch_at_login = false;
    util::write_json(&data.join("settings.json"), &s).expect("settings.json");

    let sb = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("resources")
        .join("cores")
        .join("sing-box.exe");
    let server_cfg = base.join("server.json");
    let server_json = serde_json::json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "upstream", "listen": "127.0.0.1", "listen_port": 21999}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"}
    });
    util::write_json(&server_cfg, &server_json).expect("server.json");
    let mut server_cmd = Command::new(&sb);
    server_cmd
        .arg("run")
        .arg("-c")
        .arg(&server_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    util::apply_no_window(&mut server_cmd);
    let mut server = server_cmd.spawn().expect("запустить upstream sing-box");
    let mut guard = Guard {
        state: None,
        server: None,
    };
    for _ in 0..80 {
        if util::tcp_port_open("127.0.0.1", 21999, 200) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(util::tcp_port_open("127.0.0.1", 21999, 200), "upstream SOCKS-сервер не поднялся");
    guard.server = Some(server);

    std::env::set_var("SHELBY_DATA_DIR", &data);
    let state = AppState::bootstrap().expect("bootstrap");

    let res = state
        .import_share_text_blocking("socks://127.0.0.1:21999#Local upstream")
        .expect("импорт");
    assert_eq!(res.imported, 1, "ожидался 1 профиль: {:?}", res.errors);
    let snap = state.snapshot();
    assert!(snap.active_profile_id.is_some());
    let id = snap.profiles[0].id.clone();
    let t = state.test_profile_blocking(&id);
    println!("test_profile: ok={} latencyMs={:?} err={:?}", t.ok, t.latency_ms, t.error);
    assert!(t.ok);

    state.add_domain_rule_blocking("gstatic.com", None).expect("правило 1");
    state.add_domain_rule_blocking("cloudflare.com", None).expect("правило 2");

    guard.state = Some(state.clone());
    state.connect_blocking().expect("connect");
    let snap = state.snapshot();
    println!(
        "после connect: phase={:?} msg={} mixedPort={} profile={:?} err={:?}",
        snap.status.phase, snap.status.message, snap.status.mixed_port, snap.status.active_profile_name, snap.status.last_error
    );
    assert_eq!(snap.status.phase, CorePhase::Running, "lastError: {:?}", snap.status.last_error);
    assert!(util::tcp_port_open("127.0.0.1", 21808, 500));

    let check = http::get_via_proxy(
        "https://www.gstatic.com/generate_204",
        "http://127.0.0.1:21808",
        Duration::from_secs(10),
    );
    println!("HTTP через прокси: {:?}", check.as_ref().map(|r| r.status).map_err(|e| e.clone()));
    let real_ok = check.map(|r| (200..400).contains(&r.status)).unwrap_or(false);
    println!("сквозной HTTPS-запрос через цепочку sing-box → SOCKS: {}", if real_ok { "OK" } else { "FAILED" });

    state.monitor_tick();
    std::thread::sleep(Duration::from_millis(1200));
    state.monitor_tick();
    let snap2 = state.snapshot();
    println!(
        "статистика: connections={} downloadBytes={} uploadBytes={} downloadRate={}",
        snap2.status.connections, snap2.status.download_bytes, snap2.status.upload_bytes, snap2.status.download_rate
    );

    // Диагностика мастера (без изменений).
    let rep = shelbythrone_lib::doctor::run_doctor(
        &state,
        DoctorOptions { apply_fix: false, allow_tun_fallback: false },
    );
    println!("doctor: verdict={:?} title={} summary={}", rep.verdict, rep.title, rep.summary);
    for st in &rep.steps {
        println!("  [{}] {} — {:?}\n      before: {}\n      after: {}\n      detail: {}", st.id, st.title, st.status, st.before, st.after, st.detail);
    }
    // Починка без системного прокси/TUN: должна быть безопасной (registry не меняется).
    let rep2 = shelbythrone_lib::doctor::run_doctor(
        &state,
        DoctorOptions { apply_fix: true, allow_tun_fallback: false },
    );
    println!("doctor (applyFix=true, без системного прокси): verdict={:?} title={} fixApplied={}", rep2.verdict, rep2.title, rep2.fix_applied);

    state.disconnect_blocking().expect("disconnect");
    let snap3 = state.snapshot();
    println!("после disconnect: phase={:?} msg={}", snap3.status.phase, snap3.status.message);
    assert_eq!(snap3.status.phase, CorePhase::Stopped);
    assert!(!util::tcp_port_open("127.0.0.1", 21808, 300));

    println!("--- последние строки логов ---");
    for l in state.logs(25) {
        println!("{l}");
    }
    drop(guard);
    assert!(real_ok, "HTTPS через локальный прокси не прошёл");
    println!("SMOKE OK");
}
