//! E2E: локальный Xray XHTTP-сервер → импорт VLESS-ссылки type=xhttp → connect через Xray-помощник
//! (sing-box + xray.exe) → проверка runtime/xray.json (xhttpSettings) → HTTPS через mixed-порт →
//! disconnect. Системный прокси и реестр НЕ используются (systemProxy=false).
//! Запуск: `cargo run --offline --example e2e_local_xhttp`.
//! Данные — `qa/e2e/data_xhttp`, порты mixed=23808, clash=23809, сервер=24445.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use shelbythrone_lib::http;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::AppState;
use shelbythrone_lib::util;
use shelbythrone_lib::win;

const XHTTP_LINK: &str = "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:24445?encryption=none&security=none&type=xhttp&path=%2Fxhttp&mode=auto#Local%20XHTTP";
const MIXED_PORT: u16 = 23808;
const CLASH_PORT: u16 = 23809;
const SERVER_PORT: u16 = 24445;

#[derive(Default)]
struct Checks {
    passed: u32,
    failed: u32,
}

impl Checks {
    fn check(&mut self, name: &str, ok: bool, detail: impl AsRef<str>) {
        let d = detail.as_ref().replace(['\n', '\r'], " ");
        if ok {
            self.passed += 1;
            println!("[PASS] {name} — {d}");
        } else {
            self.failed += 1;
            println!("[FAIL] {name} — {d}");
        }
    }
    fn summary(&self) -> u32 {
        println!("--- ИТОГ: PASS={} FAIL={} ---", self.passed, self.failed);
        self.failed
    }
}

struct Guard {
    state: Option<Arc<AppState>>,
    server: Option<Child>,
    cleaned: bool,
}

impl Guard {
    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        if let Some(st) = &self.state {
            let _ = st.disconnect_blocking();
        }
        if let Some(c) = self.server.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.server = None;
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn read_tail(path: &Path, lines: usize) -> String {
    util::read_tail_lines(path, lines, 256 * 1024).join("\n")
}

fn finish(checks: &mut Checks, guard: &mut Guard) -> ! {
    let failed = checks.summary();
    guard.cleanup();
    let code = if failed == 0 { 0 } else { 1 };
    println!("{}", if code == 0 { "E2E XHTTP OK" } else { "E2E XHTTP FAILED" });
    std::process::exit(code);
}

fn main() {
    let native_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let project_root = native_dir
        .parent()
        .expect("родительская папка проекта")
        .to_path_buf();
    let e2e_dir = project_root.join("qa").join("e2e");
    let _ = std::fs::create_dir_all(&e2e_dir);
    let data_dir = e2e_dir.join("data_xhttp");
    let server_log = e2e_dir.join("server_xhttp.log");

    println!("=== E2E: локальный XHTTP через Xray-помощник (systemProxy=false) ===");
    println!("project_root: {}", project_root.display());
    println!("data_dir: {}", data_dir.display());

    let mut checks = Checks::default();
    let mut guard = Guard {
        state: None,
        server: None,
        cleaned: false,
    };

    if data_dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&data_dir) {
            checks.check("очистка data_xhttp", false, format!("{e}"));
            finish(&mut checks, &mut guard);
        }
    }
    std::fs::create_dir_all(&data_dir).expect("создать data_xhttp");

    let mut s = Settings::default();
    s.mixed_port = MIXED_PORT;
    s.clash_port = CLASH_PORT;
    s.system_proxy = false;
    s.tun_enabled = false;
    s.scanner_enabled = false;
    s.launch_at_login = false;
    util::write_json(&data_dir.join("settings.json"), &s).expect("settings.json");
    println!(
        "settings.json: mixedPort={} clashPort={} systemProxy={} tunEnabled={} scannerEnabled={} launchAtLogin={}",
        s.mixed_port, s.clash_port, s.system_proxy, s.tun_enabled, s.scanner_enabled, s.launch_at_login
    );

    // Локальный Xray XHTTP-сервер (копия вне resources\cores — не путается с нашими ядрами).
    let server_cfg = project_root
        .join("qa")
        .join("tools")
        .join("local-xray-xhttp-server.json");
    let xr = project_root
        .join("resources")
        .join("cores")
        .join("xray.exe");
    let sb = project_root
        .join("resources")
        .join("cores")
        .join("sing-box.exe");
    if !xr.is_file() || !sb.is_file() || !server_cfg.is_file() {
        checks.check(
            "наличие xray.exe, sing-box.exe и local-xray-xhttp-server.json",
            false,
            format!("xray={} sing-box={} config={}", xr.is_file(), sb.is_file(), server_cfg.is_file()),
        );
        finish(&mut checks, &mut guard);
    }
    if util::tcp_port_open("127.0.0.1", SERVER_PORT, 300) {
        println!("ВНИМАНИЕ: порт {SERVER_PORT} уже занят — возможно, локальный Xray-сервер уже запущен.");
    }
    let server_bin_dir = native_dir.join("target").join("e2e-server");
    std::fs::create_dir_all(&server_bin_dir).expect("target/e2e-server");
    let server_bin = server_bin_dir.join("xray.exe");
    if !server_bin.is_file() || std::fs::metadata(&xr).map(|m| m.len()).ok() != std::fs::metadata(&server_bin).map(|m| m.len()).ok() {
        std::fs::copy(&xr, &server_bin).expect("копия xray для локального сервера");
    }
    println!("локальный Xray-сервер: {} (копия вне resources\\cores)", server_bin.display());
    let log_out = std::fs::File::create(&server_log).expect("server_xhttp.log");
    let log_err = log_out.try_clone().expect("server_xhttp.log clone");
    let mut server_cmd = Command::new(&server_bin);
    server_cmd
        .arg("run")
        .arg("-c")
        .arg(&server_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    util::apply_no_window(&mut server_cmd);
    match server_cmd.spawn() {
        Ok(child) => guard.server = Some(child),
        Err(e) => {
            checks.check("запуск локального Xray-сервера", false, format!("{e}"));
            finish(&mut checks, &mut guard);
        }
    }
    let mut server_up = false;
    for _ in 0..100 {
        if util::tcp_port_open("127.0.0.1", SERVER_PORT, 200) {
            server_up = true;
            break;
        }
        if let Some(c) = guard.server.as_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                println!(
                    "локальный Xray-сервер завершился с кодом {:?}: {}",
                    st.code(),
                    read_tail(&server_log, 12)
                );
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    checks.check(
        &format!("локальный Xray-сервер слушает 127.0.0.1:{SERVER_PORT}"),
        server_up,
        read_tail(&server_log, 6),
    );
    if !server_up {
        finish(&mut checks, &mut guard);
    }

    std::env::set_var("SHELBY_DATA_DIR", &data_dir);
    let state = match AppState::bootstrap() {
        Ok(s) => s,
        Err(e) => {
            checks.check("AppState::bootstrap", false, format!("{e}"));
            finish(&mut checks, &mut guard);
        }
    };
    guard.state = Some(state.clone());
    let snap0 = state.snapshot();
    println!(
        "bootstrap: dataDir={} isAdmin={} sing-box={:?} xray={:?}",
        snap0.data_dir, snap0.is_admin, snap0.cores.sing_box.version, snap0.cores.xray.version
    );

    match state.import_share_text_blocking(XHTTP_LINK) {
        Ok(res) => checks.check(
            "импорт XHTTP-ссылки",
            res.imported == 1 && res.failed == 0,
            format!("imported={} failed={} errors={:?}", res.imported, res.failed, res.errors),
        ),
        Err(e) => checks.check("импорт XHTTP-ссылки", false, format!("{e}")),
    }
    let snap1 = state.snapshot();
    match snap1.profiles.first() {
        Some(p) => {
            println!(
                "профиль: id={} name={:?} protocol={} core={:?} server={}:{} transported_xhttp={}",
                p.id,
                p.name,
                p.protocol,
                p.core,
                p.server,
                p.port,
                true
            );
            checks.check(
                "профиль VLESS / core=xray / 127.0.0.1:24445",
                p.protocol == "vless" && p.core == CoreKind::Xray && p.server == "127.0.0.1" && p.port == SERVER_PORT,
                format!("protocol={} core={:?} server={}:{}", p.protocol, p.core, p.server, p.port),
            );
        }
        None => checks.check("в snapshot есть профиль", false, "profiles пуст"),
    }
    let profile_id = snap1.profiles.first().map(|p| p.id.clone()).unwrap_or_default();
    match state.set_active_profile_blocking(Some(profile_id.clone())) {
        Ok(()) => {
            let active = state.snapshot().active_profile_id;
            checks.check(
                "set_active_profile_blocking",
                active.as_deref() == Some(profile_id.as_str()),
                format!("activeProfileId={:?}", active),
            );
        }
        Err(e) => checks.check("set_active_profile_blocking", false, format!("{e}")),
    }
    // В selected-режиме без правил трафик mixed-порта пошёл бы direct — направляем gstatic.com в proxy
    // (proxy = socks-мост в Xray-помощник).
    for domain in ["gstatic.com", "cloudflare.com"] {
        match state.add_domain_rule_blocking(domain, None) {
            Ok(()) => println!("добавлено доменное правило: {domain} → proxy (selected)"),
            Err(e) => println!("не удалось добавить правило {domain}: {e}"),
        }
    }

    println!("--- connect_blocking() ---");
    match state.connect_blocking() {
        Ok(()) => checks.check("connect_blocking (Xray-профиль)", true, "OK"),
        Err(e) => checks.check("connect_blocking (Xray-профиль)", false, format!("ОШИБКА: {e}")),
    }
    let snap2 = state.snapshot();
    println!(
        "после connect: phase={:?} message={:?} activeProfileId={:?} activeProfileName={:?} systemProxyApplied={} tunActive={} lastError={:?}",
        snap2.status.phase,
        snap2.status.message,
        snap2.status.active_profile_id,
        snap2.status.active_profile_name,
        snap2.status.system_proxy_applied,
        snap2.status.tun_active,
        snap2.status.last_error
    );
    if let Some(le) = &snap2.status.last_error {
        println!("status.lastError полностью:\n{le}");
    }
    checks.check(
        "phase == Running",
        snap2.status.phase == CorePhase::Running,
        format!("phase={:?} message={:?}", snap2.status.phase, snap2.status.message),
    );
    checks.check(
        &format!("TCP 127.0.0.1:{MIXED_PORT} открыт"),
        util::tcp_port_open("127.0.0.1", MIXED_PORT, 500),
        "TCP connect",
    );

    // ===== Xray-помощник: процесс =====
    let protected = state.protected_core_pids();
    let mut pids_info: Vec<String> = Vec::new();
    let mut xray_helper_running = false;
    let mut singbox_running = false;
    for pid in &protected {
        let path = win::process_path(*pid).unwrap_or_default();
        let lower = path.replace('/', "\\").to_ascii_lowercase();
        if lower.ends_with("\\xray.exe") {
            xray_helper_running = true;
        }
        if lower.ends_with("\\sing-box.exe") {
            singbox_running = true;
        }
        pids_info.push(format!("PID {pid}: {}", if path.is_empty() { "?".to_string() } else { path }));
    }
    println!("защищённые процессы ядер: {:?}", pids_info);
    checks.check(
        "Xray-помощник запущен (xray.exe среди процессов ядра)",
        xray_helper_running,
        format!("protected PIDs={protected:?}; {}", pids_info.join("; ")),
    );
    checks.check(
        "sing-box запущен (sing-box.exe среди процессов ядра)",
        singbox_running,
        format!("protected PIDs={protected:?}"),
    );

    // ===== runtime/xray.json =====
    let xray_cfg_path = data_dir.join("runtime").join("xray.json");
    let xray_cfg_text = std::fs::read_to_string(&xray_cfg_path).unwrap_or_default();
    let xray_cfg: Value = serde_json::from_str(&xray_cfg_text).unwrap_or(Value::Null);
    let xray_socks_port = xray_cfg
        .pointer("/inbounds/0/port")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    println!(
        "runtime/xray.json: network={:?} xhttpSettings={} path={:?} mode={:?} socksPort={}",
        xray_cfg.pointer("/outbounds/0/streamSettings/network"),
        xray_cfg
            .pointer("/outbounds/0/streamSettings/xhttpSettings")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "нет".to_string()),
        xray_cfg.pointer("/outbounds/0/streamSettings/xhttpSettings/path"),
        xray_cfg.pointer("/outbounds/0/streamSettings/xhttpSettings/mode"),
        xray_socks_port
    );
    checks.check(
        "runtime/xray.json существует и непуст",
        !xray_cfg_text.is_empty() && xray_cfg.is_object(),
        format!("{} байт", xray_cfg_text.len()),
    );
    checks.check(
        "runtime/xray.json: streamSettings.network=xhttp, xhttpSettings.path=/xhttp, mode=auto",
        xray_cfg.pointer("/outbounds/0/streamSettings/network").and_then(|v| v.as_str()) == Some("xhttp")
            && xray_cfg.pointer("/outbounds/0/streamSettings/xhttpSettings/path").and_then(|v| v.as_str()) == Some("/xhttp")
            && xray_cfg.pointer("/outbounds/0/streamSettings/xhttpSettings/mode").and_then(|v| v.as_str()) == Some("auto"),
        format!("network={:?}", xray_cfg.pointer("/outbounds/0/streamSettings/network")),
    );
    checks.check(
        "runtime/xray.json: SOCKS-inbound на 127.0.0.1:<port> и порт слушается",
        xray_socks_port > 0
            && xray_cfg.pointer("/inbounds/0/protocol").and_then(|v| v.as_str()) == Some("socks")
            && xray_cfg.pointer("/inbounds/0/listen").and_then(|v| v.as_str()) == Some("127.0.0.1")
            && util::tcp_port_open("127.0.0.1", xray_socks_port, 300),
        format!("socksPort={xray_socks_port}"),
    );
    // sing-box должен ходить в Xray через socks-outbound.
    let sb_cfg_path = data_dir.join("runtime").join("sing-box.json");
    let sb_cfg: Value = std::fs::read_to_string(&sb_cfg_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let proxy_socks_port = sb_cfg
        .get("outbounds")
        .and_then(|o| o.as_array())
        .and_then(|a| a.iter().find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy")))
        .and_then(|o| o.get("server_port"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    println!(
        "runtime/sing-box.json: proxy outbound type={:?} server_port={}",
        sb_cfg
            .get("outbounds")
            .and_then(|o| o.as_array())
            .and_then(|a| a.iter().find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy")))
            .and_then(|o| o.get("type")),
        proxy_socks_port
    );
    checks.check(
        "sing-box proxy-outbound — socks на порт Xray-помощника",
        proxy_socks_port > 0 && proxy_socks_port == xray_socks_port,
        format!("socksPortXray={xray_socks_port} socksPortSingBox={proxy_socks_port}"),
    );
    let xray_log = data_dir.join("logs").join("xray.log");
    checks.check(
        "logs/xray.log создан Xray-помощником",
        xray_log.is_file(),
        format!("{} ({} байт)", xray_log.display(), std::fs::metadata(&xray_log).map(|m| m.len()).unwrap_or(0)),
    );

    // ===== HTTPS через mixed-порт (sing-box → socks → Xray → XHTTP-сервер) =====
    println!("--- HTTPS https://www.gstatic.com/generate_204 через mixed-порт {MIXED_PORT} ---");
    match http::get_via_proxy(
        "https://www.gstatic.com/generate_204",
        &format!("http://127.0.0.1:{MIXED_PORT}"),
        Duration::from_secs(15),
    ) {
        Ok(resp) => {
            println!("HTTP через mixed-порт: статус {}", resp.status);
            checks.check(
                "HTTPS 204 через mixed-порт (XHTTP через Xray-помощник)",
                resp.status == 204,
                format!("status={}", resp.status),
            );
        }
        Err(e) => checks.check(
            "HTTPS 204 через mixed-порт (XHTTP через Xray-помощник)",
            false,
            format!("ошибка запроса: {e}"),
        ),
    }
    let core_log = data_dir.join("logs").join("core.log");
    let tail = read_tail(&core_log, 600);
    let socks_count = tail.matches("outbound/socks").count();
    println!("--- строки core.log про socks-мост (найдено {socks_count}) ---");
    for l in tail
        .lines()
        .filter(|l| l.contains("www.gstatic.com") || l.contains("outbound/socks"))
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        println!("  {l}");
    }
    checks.check(
        "трафик пошёл через socks-мост в Xray (outbound/socks в core.log)",
        socks_count > 0,
        format!("строк с outbound/socks: {socks_count}"),
    );

    // ===== disconnect =====
    println!("--- disconnect_blocking() ---");
    match state.disconnect_blocking() {
        Ok(()) => println!("disconnect_blocking: OK"),
        Err(e) => println!("disconnect_blocking: ошибка: {e}"),
    }
    let snap3 = state.snapshot();
    checks.check(
        "phase == Stopped после disconnect",
        snap3.status.phase == CorePhase::Stopped,
        format!("phase={:?} message={:?}", snap3.status.phase, snap3.status.message),
    );
    checks.check(
        &format!("порт {MIXED_PORT} закрыт после disconnect"),
        !util::tcp_port_open("127.0.0.1", MIXED_PORT, 400),
        "TCP connect",
    );
    checks.check(
        "SOCKS-порт Xray-помощника закрыт после disconnect",
        xray_socks_port == 0 || !util::tcp_port_open("127.0.0.1", xray_socks_port, 400),
        format!("socksPort={xray_socks_port}"),
    );
    let after_pids: Vec<u32> = state.protected_core_pids();
    let xray_still = after_pids
        .iter()
        .any(|pid| win::process_path(*pid).map(|p| p.to_ascii_lowercase().ends_with("\\xray.exe")).unwrap_or(false));
    let singbox_still = after_pids
        .iter()
        .any(|pid| win::process_path(*pid).map(|p| p.to_ascii_lowercase().ends_with("\\sing-box.exe")).unwrap_or(false));
    checks.check(
        "процессы ядер остановлены (xray.exe и sing-box.exe не числятся среди процессов ядра)",
        !xray_still && !singbox_still,
        format!("protectedPids={after_pids:?}"),
    );

    // Для информации: локальный Xray-сервер ещё работает (его остановит guard).
    println!("--- последние строки логов (app+core) ---");
    for l in state.logs(25) {
        println!("{l}");
    }

    finish(&mut checks, &mut guard);
}
