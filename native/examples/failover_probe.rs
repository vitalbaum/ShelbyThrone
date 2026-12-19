//! QA: живая проверка схемы «основной → резервный → основной» на двух
//! локальных VLESS-серверах. Не запускает GUI и не меняет системный прокси:
//! AppState создаётся напрямую, а серверы и клиент — процессы sing-box.
//!
//! Запуск: `cargo run --release --example failover_probe`.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use shelbythrone_lib::models::*;
use shelbythrone_lib::parse;
use shelbythrone_lib::paths;
use shelbythrone_lib::state::{AppState, CoreRuntime, Inner};
use shelbythrone_lib::util;

const MIXED: u16 = 25808;
const CLASH: u16 = 25809;
const PRIMARY: u16 = 25451;
const RESERVE: u16 = 25452;
const UUID: &str = "11111111-1111-1111-1111-111111111111";

struct Cleanup {
    state: Option<Arc<AppState>>,
    children: Vec<Child>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            state.shutdown();
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn wait_port(port: u16, timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if util::tcp_port_open("127.0.0.1", port, 150) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn start_server(singbox: &Path, config: &Path, log: &Path) -> Child {
    let out = File::create(log).expect("server log");
    let err = out.try_clone().expect("server log clone");
    let mut cmd = Command::new(singbox);
    cmd.arg("run").arg("-c").arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    util::apply_no_window(&mut cmd);
    let child = cmd.spawn().expect("запуск локального VLESS-сервера");
    assert!(wait_port(if config.to_string_lossy().contains("primary") { PRIMARY } else { RESERVE }, Duration::from_secs(8)), "VLESS-сервер не открыл порт");
    child
}

fn vless_profile(link: &str, id: &str, name: &str, primary: bool) -> ProfileInternal {
    let parsed = parse::parse_share_text(link);
    assert!(parsed.errors.is_empty(), "parse errors: {:?}", parsed.errors);
    let p = parsed.profiles.into_iter().next().expect("one VLESS profile");
    let mut rec = ProfileInternal::new(
        id.to_string(), name.to_string(), p.server, p.port, p.config,
        ProfileSource::Import, None, None,
    );
    rec.profile.primary = primary;
    rec
}

fn wait_active(state: &AppState, target: &str, timeout: Duration) -> bool {
    let started = Instant::now();
    let mut last = String::new();
    while started.elapsed() < timeout {
        state.monitor_tick();
        let snap = state.snapshot();
        let now = format!("{:?} / {:?}", snap.status.phase, snap.active_profile_id);
        if now != last {
            println!("  state: {now}");
            last = now;
        }
        if snap.status.phase == CorePhase::Running
            && snap.active_profile_id.as_deref() == Some(target)
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

fn main() {
    let native = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = native.parent().unwrap().to_path_buf();
    let singbox = root.join("resources").join("cores").join("sing-box.exe");
    assert!(singbox.is_file(), "нет {}", singbox.display());
    let qa = root.join("qa").join("failover-probe");
    let _ = fs::remove_dir_all(&qa);
    fs::create_dir_all(&qa).expect("qa dir");
    let data_dir = qa.join("data");
    fs::create_dir_all(&data_dir).expect("data dir");

    let mut cleanup = Cleanup { state: None, children: Vec::new() };
    let mut configs = Vec::new();
    for (name, port) in [("primary", PRIMARY), ("reserve", RESERVE)] {
        let path = qa.join(format!("{name}-server.json"));
        let cfg = json!({
            "log": {"level": "warn", "timestamp": true},
            "inbounds": [{
                "type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": port,
                "users": [{"uuid": UUID, "flow": ""}]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).expect("server config");
        configs.push(path);
    }
    cleanup.children.push(start_server(&singbox, &configs[0], &qa.join("primary.log")));
    cleanup.children.push(start_server(&singbox, &configs[1], &qa.join("reserve.log")));

    let mut settings = Settings::default();
    settings.mode = RouteMode::Full;
    settings.mixed_port = MIXED;
    settings.clash_port = CLASH;
    settings.system_proxy = false;
    settings.tun_enabled = false;
    settings.discord_helper = false;
    settings.launch_at_login = false;
    settings.auto_connect = false;
    settings.auto_switch = true;

    let mut primary = vless_profile(
        &format!("vless://{UUID}@127.0.0.1:{PRIMARY}?encryption=none&security=none&type=tcp#Primary"),
        "primary", "Основной · локальный", true,
    );
    let mut reserve = vless_profile(
        &format!("vless://{UUID}@127.0.0.1:{RESERVE}?encryption=none&security=none&type=tcp#Reserve"),
        "reserve", "Резервный · локальный", false,
    );
    primary.profile.country = Some("RU".into());
    reserve.profile.country = Some("NL".into());

    let state = Arc::new(AppState {
        data_dir: data_dir.clone(),
        resources_dir: root.join("resources"),
        portable: true,
        is_admin: false,
        cores: Mutex::new(CoresInfo {
            sing_box: CoreInfo { name: "sing-box".into(), available: true, version: None, path: Some(singbox.to_string_lossy().to_string()) },
            xray: CoreInfo::default(),
            droute_electron: CoreInfo::default(),
            droute_phoenix: CoreInfo::default(),
        }),
        version: paths::APP_VERSION.to_string(),
        inner: Mutex::new(Inner {
            settings,
            profiles: vec![primary, reserve],
            subscriptions: Vec::new(),
            active_profile_id: Some("primary".into()),
            enabled_rule_sets: Vec::new(),
            domain_rules: Vec::new(),
            app_rules: Vec::new(),
            imported_registry: Vec::new(),
            doctor: None,
            runtime: CoreRuntime::default(),
            rule_sets_revision: 0,
        }),
        op_lock: Mutex::new(()),
        discord_lock: Mutex::new(()),
        shutdown_started: AtomicBool::new(false),
        discord_switching: AtomicBool::new(false),
        rule_sets_cache: Mutex::new((u64::MAX, Vec::new())),
    });
    cleanup.state = Some(state.clone());

    state.connect_blocking().expect("подключение к основному");
    println!("1. Подключено к основному через локальный VLESS");
    // Даём монитору подтвердить живой основной сервер.
    for _ in 0..8 {
        state.monitor_tick();
        if state.snapshot().profiles.iter().any(|p| p.id == "primary" && p.latency_ms.is_some()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(700));
    }
    assert_eq!(state.snapshot().active_profile_id.as_deref(), Some("primary"));

    println!("2. Обрываю основной сервер...");
    cleanup.children[0].kill().expect("kill primary");
    let _ = cleanup.children[0].wait();
    let switched = wait_active(&state, "reserve", Duration::from_secs(35));
    assert!(switched, "не переключился на резерв");
    println!("[PASS] после обрыва активен резервный");

    println!("3. Возвращаю основной сервер...");
    cleanup.children[0] = start_server(&singbox, &configs[0], &qa.join("primary-restarted.log"));
    let recovered = wait_active(&state, "primary", Duration::from_secs(35));
    assert!(recovered, "не вернулся на основной");
    println!("[PASS] после восстановления снова активен основной");

    println!("ИТОГ: основной → резервный → основной — работает.");
}
