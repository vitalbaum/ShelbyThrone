//! E2E (резервный режим без системного прокси): локальный VLESS-сервер → импорт → connect →
//! HTTPS через mixed-порт → мастер (диагностика и «починка» без TUN) → disconnect.
//! Реестр HKCU не читается и не изменяется (systemProxy=false), поэтому пример работает и в
//! средах, где процессам запрещён доступ к Internet Settings.
//! Запуск: `cargo run --offline --example e2e_local_vless_noproxy`.
//! Данные — `qa/e2e/data_vless_noproxy`, порты mixed=24808, clash=24809, сервер=24443.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use shelbythrone_lib::doctor;
use shelbythrone_lib::http;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::AppState;
use shelbythrone_lib::util;

const VLESS_LINK: &str = "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:24443?encryption=none&security=none&type=tcp#Local%20VLESS";
const MIXED_PORT: u16 = 24808;
const CLASH_PORT: u16 = 24809;
const SERVER_PORT: u16 = 24443;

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

fn print_report(tag: &str, rep: &DoctorReport) {
    println!(
        "[{tag}] verdict={:?} fixApplied={} systemProxyConfigured={} inboundReachable={} realRequestOk={} tunFallbackActive={}",
        rep.verdict, rep.fix_applied, rep.system_proxy_configured, rep.inbound_reachable, rep.real_request_ok, rep.tun_fallback_active
    );
    println!("[{tag}] title: {}", rep.title);
    println!("[{tag}] summary: {}", rep.summary);
    for st in &rep.steps {
        println!("  [{}] {} — {:?}\n      before: {}\n      after: {}\n      detail: {}", st.id, st.title, st.status, st.before, st.after, st.detail);
    }
}

fn finish(checks: &mut Checks, guard: &mut Guard) -> ! {
    let failed = checks.summary();
    guard.cleanup();
    let code = if failed == 0 { 0 } else { 1 };
    println!("{}", if code == 0 { "E2E VLESS NOPROXY OK" } else { "E2E VLESS NOPROXY FAILED" });
    std::process::exit(code);
}

fn main() {
    let native_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let project_root = native_dir.parent().expect("project root").to_path_buf();
    let e2e_dir = project_root.join("qa").join("e2e");
    let _ = std::fs::create_dir_all(&e2e_dir);
    let data_dir = e2e_dir.join("data_vless_noproxy");
    let server_log = e2e_dir.join("server_vless_noproxy.log");

    println!("=== E2E (без системного прокси): локальный VLESS → mixed-порт → мастер ===");
    let mut checks = Checks::default();
    let mut guard = Guard { state: None, server: None, cleaned: false };

    if data_dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&data_dir) {
            checks.check("очистка data_vless_noproxy", false, format!("{e}"));
            finish(&mut checks, &mut guard);
        }
    }
    std::fs::create_dir_all(&data_dir).expect("data_vless_noproxy");

    let mut s = Settings::default();
    s.mixed_port = MIXED_PORT;
    s.clash_port = CLASH_PORT;
    s.system_proxy = false;
    s.tun_enabled = false;
    s.scanner_enabled = false;
    s.launch_at_login = false;
    util::write_json(&data_dir.join("settings.json"), &s).expect("settings.json");
    println!("settings.json: mixedPort={MIXED_PORT} clashPort={CLASH_PORT} systemProxy=false tunEnabled=false scannerEnabled=false launchAtLogin=false");

    let server_cfg = project_root.join("qa").join("tools").join("local-vless-server.json");
    let sb = project_root.join("resources").join("cores").join("sing-box.exe");
    if !sb.is_file() || !server_cfg.is_file() {
        checks.check("наличие sing-box.exe и local-vless-server.json", false, format!("sing-box={} config={}", sb.is_file(), server_cfg.is_file()));
        finish(&mut checks, &mut guard);
    }
    let server_bin_dir = native_dir.join("target").join("e2e-server");
    std::fs::create_dir_all(&server_bin_dir).expect("target/e2e-server");
    let server_bin = server_bin_dir.join("sing-box.exe");
    if !server_bin.is_file() {
        std::fs::copy(&sb, &server_bin).expect("копия sing-box для локального сервера");
    }
    println!("локальный VLESS-сервер: {} (копия вне resources\\cores)", server_bin.display());
    let preexisting = util::tcp_port_open("127.0.0.1", SERVER_PORT, 300);
    let mut server_up = preexisting;
    if preexisting {
        println!("ВНИМАНИЕ: порт {SERVER_PORT} уже занят — используем уже запущенный локальный VLESS-сервер.");
    } else {
        let log_out = std::fs::File::create(&server_log).expect("server_vless_noproxy.log");
        let log_err = log_out.try_clone().expect("server log clone");
        let mut server_cmd = Command::new(&server_bin);
        server_cmd.arg("run").arg("-c").arg(&server_cfg).stdin(Stdio::null()).stdout(Stdio::from(log_out)).stderr(Stdio::from(log_err));
        util::apply_no_window(&mut server_cmd);
        match server_cmd.spawn() {
            Ok(child) => guard.server = Some(child),
            Err(e) => {
                checks.check("запуск локального VLESS-сервера", false, format!("{e}"));
                finish(&mut checks, &mut guard);
            }
        }
        for _ in 0..100 {
            if util::tcp_port_open("127.0.0.1", SERVER_PORT, 200) {
                server_up = true;
                break;
            }
            if let Some(c) = guard.server.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    println!("локальный VLESS-сервер завершился с кодом {:?}: {}", st.code(), read_tail(&server_log, 10));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    checks.check(&format!("локальный VLESS-сервер слушает 127.0.0.1:{SERVER_PORT}"), server_up, read_tail(&server_log, 6));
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

    match state.import_share_text_blocking(VLESS_LINK) {
        Ok(res) => checks.check("импорт VLESS-ссылки", res.imported == 1 && res.failed == 0, format!("imported={} failed={} errors={:?}", res.imported, res.failed, res.errors)),
        Err(e) => checks.check("импорт VLESS-ссылки", false, format!("{e}")),
    }
    let snap1 = state.snapshot();
    match snap1.profiles.first() {
        Some(p) => {
            println!("профиль: id={} name={:?} protocol={} core={:?} server={}:{}", p.id, p.name, p.protocol, p.core, p.server, p.port);
            checks.check("профиль VLESS / sing-box / 127.0.0.1:24443", p.protocol == "vless" && p.core == CoreKind::SingBox && p.server == "127.0.0.1" && p.port == SERVER_PORT, format!("protocol={} core={:?} server={}:{}", p.protocol, p.core, p.server, p.port));
        }
        None => checks.check("в snapshot есть профиль", false, "profiles пуст"),
    }
    let profile_id = snap1.profiles.first().map(|p| p.id.clone()).unwrap_or_default();
    match state.set_active_profile_blocking(Some(profile_id.clone())) {
        Ok(()) => checks.check("set_active_profile_blocking", state.snapshot().active_profile_id.as_deref() == Some(profile_id.as_str()), format!("activeProfileId={:?}", state.snapshot().active_profile_id)),
        Err(e) => checks.check("set_active_profile_blocking", false, format!("{e}")),
    }
    for domain in ["gstatic.com", "cloudflare.com"] {
        match state.add_domain_rule_blocking(domain, None) {
            Ok(()) => println!("добавлено доменное правило: {domain} → proxy (selected)"),
            Err(e) => println!("не удалось добавить правило {domain}: {e}"),
        }
    }

    println!("--- connect_blocking() ---");
    match state.connect_blocking() {
        Ok(()) => checks.check("connect_blocking", true, "OK"),
        Err(e) => checks.check("connect_blocking", false, format!("ОШИБКА: {e}")),
    }
    let snap2 = state.snapshot();
    println!(
        "после connect: phase={:?} message={:?} activeProfileName={:?} systemProxyApplied={} tunActive={} lastError={:?}",
        snap2.status.phase, snap2.status.message, snap2.status.active_profile_name, snap2.status.system_proxy_applied, snap2.status.tun_active, snap2.status.last_error
    );
    if let Some(le) = &snap2.status.last_error {
        println!("status.lastError полностью:\n{le}");
    }
    checks.check("phase == Running", snap2.status.phase == CorePhase::Running, format!("phase={:?}", snap2.status.phase));
    checks.check(&format!("TCP 127.0.0.1:{MIXED_PORT} открыт"), util::tcp_port_open("127.0.0.1", MIXED_PORT, 500), "TCP connect");
    checks.check("status.systemProxyApplied == false (systemProxy=false)", !snap2.status.system_proxy_applied, format!("systemProxyApplied={}", snap2.status.system_proxy_applied));

    // HTTPS через mixed-порт (sing-box → VLESS-профиль → локальный VLESS-сервер → direct).
    println!("--- HTTPS https://www.gstatic.com/generate_204 через mixed-порт {MIXED_PORT} ---");
    match http::get_via_proxy("https://www.gstatic.com/generate_204", &format!("http://127.0.0.1:{MIXED_PORT}"), Duration::from_secs(15)) {
        Ok(resp) => {
            println!("HTTP через mixed-порт: статус {}", resp.status);
            checks.check("HTTPS 204 через mixed-порт (VLESS)", resp.status == 204, format!("status={}", resp.status));
        }
        Err(e) => checks.check("HTTPS 204 через mixed-порт (VLESS)", false, format!("ошибка запроса: {e}")),
    }
    let core_log = data_dir.join("logs").join("core.log");
    let tail = read_tail(&core_log, 600);
    let vless_count = tail.matches("outbound/vless").count();
    println!("--- строки core.log про VLESS (найдено {vless_count}) ---");
    for l in tail.lines().filter(|l| l.contains("www.gstatic.com") || l.contains("outbound/vless")).rev().take(8).collect::<Vec<_>>().into_iter().rev() {
        println!("  {l}");
    }
    checks.check("запрос прошёл через VLESS-профиль (outbound/vless в core.log)", vless_count > 0, format!("строк с outbound/vless: {vless_count}"));
    let sb_cfg: serde_json::Value = std::fs::read_to_string(data_dir.join("runtime").join("sing-box.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(serde_json::Value::Null);
    let proxy_out = sb_cfg.get("outbounds").and_then(|o| o.as_array()).and_then(|a| a.iter().find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy")));
    checks.check(
        "runtime/sing-box.json: proxy outbound = vless на 127.0.0.1:24443",
        proxy_out.and_then(|o| o.get("type")).and_then(|v| v.as_str()) == Some("vless")
            && proxy_out.and_then(|o| o.get("server")).and_then(|v| v.as_str()) == Some("127.0.0.1")
            && proxy_out.and_then(|o| o.get("server_port")).and_then(|v| v.as_u64()) == Some(SERVER_PORT as u64),
        format!("proxy={:?}", proxy_out.map(|o| o.get("type").cloned())),
    );

    // ===== мастер: только диагностика =====
    println!("--- run_proxy_doctor(applyFix=false, allowTunFallback=false) ---");
    let rep_diag = doctor::run_doctor(&state, DoctorOptions { apply_fix: false, allow_tun_fallback: false });
    print_report("диагностика", &rep_diag);
    checks.check("мастер (диагностика): verdict Ok", rep_diag.verdict == DoctorVerdict::Ok && !rep_diag.fix_applied, format!("verdict={:?} fixApplied={} title={:?}", rep_diag.verdict, rep_diag.fix_applied, rep_diag.title));
    checks.check("мастер (диагностика): inboundReachable=true", rep_diag.inbound_reachable, format!("inboundReachable={}", rep_diag.inbound_reachable));
    checks.check("мастер (диагностика): realRequestOk=true", rep_diag.real_request_ok, format!("realRequestOk={}", rep_diag.real_request_ok));
    checks.check("мастер (диагностика): systemProxyConfigured=false (systemProxy выключен)", !rep_diag.system_proxy_configured, format!("systemProxyConfigured={}", rep_diag.system_proxy_configured));

    // ===== мастер: починка без TUN и без системного прокси (реестр не трогается) =====
    println!("--- run_proxy_doctor(applyFix=true, allowTunFallback=false) ---");
    let rep_fix = doctor::run_doctor(&state, DoctorOptions { apply_fix: true, allow_tun_fallback: false });
    print_report("починка", &rep_fix);
    checks.check("мастер (починка): verdict Ok, fixApplied=false", rep_fix.verdict == DoctorVerdict::Ok && !rep_fix.fix_applied, format!("verdict={:?} fixApplied={}", rep_fix.verdict, rep_fix.fix_applied));
    checks.check("мастер (починка): realRequestOk=true", rep_fix.real_request_ok, format!("realRequestOk={}", rep_fix.real_request_ok));
    checks.check("мастер (починка): TUN-резерв не активирован", !rep_fix.tun_fallback_active, format!("tunFallbackActive={}", rep_fix.tun_fallback_active));

    // ===== disconnect =====
    println!("--- disconnect_blocking() ---");
    match state.disconnect_blocking() {
        Ok(()) => println!("disconnect_blocking: OK"),
        Err(e) => println!("disconnect_blocking: ошибка: {e}"),
    }
    let snap3 = state.snapshot();
    checks.check("phase == Stopped после disconnect", snap3.status.phase == CorePhase::Stopped, format!("phase={:?}", snap3.status.phase));
    checks.check(&format!("порт {MIXED_PORT} закрыт после disconnect"), !util::tcp_port_open("127.0.0.1", MIXED_PORT, 400), "TCP connect");
    checks.check("процессы ядер остановлены", state.protected_core_pids().is_empty(), format!("protectedPids={:?}", state.protected_core_pids()));

    println!("--- последние строки логов (app+core) ---");
    for l in state.logs(18) {
        println!("{l}");
    }

    finish(&mut checks, &mut guard);
}
