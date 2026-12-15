//! E2E: локальный VLESS-сервер (sing-box) → импорт ссылки → connect → РЕАЛЬНЫЙ системный прокси HKCU →
//! HTTPS-запрос через прокси, взятый из реестра → мастер (диагностика и починка) → disconnect →
//! проверка восстановления реестра. Запуск: `cargo run --offline --example e2e_local_vless`.
//!
//! Данные — `qa/e2e/data_vless` (очищается), порты mixed=22808, clash=22809, сервер=24443.
//! При любой панике guard останавливает ядро, убивает сервер и возвращает системный прокси.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use shelbythrone_lib::doctor;
use shelbythrone_lib::http;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::AppState;
use shelbythrone_lib::system_proxy::{self, ProxySnapshot};
use shelbythrone_lib::util;

const VLESS_LINK: &str = "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:24443?encryption=none&security=none&type=tcp#Local%20VLESS";
const MIXED_PORT: u16 = 22808;
const CLASH_PORT: u16 = 22809;
const SERVER_PORT: u16 = 24443;
const OUR_SERVER: &str = "127.0.0.1:22808";

// ---------------------------------------------------------------------------
// Проверки
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Guard: восстановление при любом завершении
// ---------------------------------------------------------------------------

struct Guard {
    state: Option<Arc<AppState>>,
    server: Option<Child>,
    baseline: Option<ProxySnapshot>,
    data_dir: PathBuf,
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
        // Страховка: если в реестре всё ещё наш прокси — вернуть прежние значения.
        if let Some(base) = &self.baseline {
            let mut cur = system_proxy::current().ok();
            if let Some(c) = &cur {
                if c.is_our_server(OUR_SERVER) {
                    let _ = system_proxy::restore(&self.data_dir);
                    cur = system_proxy::current().ok();
                }
            }
            match &cur {
                Some(c) if c.is_our_server(OUR_SERVER) => {
                    eprintln!("[guard] библиотека не восстановила прокси — возвращаю исходные значения напрямую");
                    direct_restore_baseline(base);
                    cur = system_proxy::current().ok();
                }
                _ => {}
            }
            match &cur {
                Some(c) if c == base => eprintln!("[guard] системный прокси соответствует исходному состоянию"),
                Some(c) => eprintln!(
                    "[guard] ВНИМАНИЕ: системный прокси отличается от исходного: сейчас ProxyEnable={:?} ProxyServer={:?}, было ProxyEnable={:?} ProxyServer={:?}",
                    c.proxy_enable, c.proxy_server, base.proxy_enable, base.proxy_server
                ),
                None => eprintln!("[guard] не удалось прочитать системный прокси"),
            }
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

/// Прямая запись исходного снимка прокси (крайняя страховка, только если в реестре всё ещё наш прокси).
fn direct_restore_baseline(base: &ProxySnapshot) {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ};
    use winreg::{RegKey, RegValue};
    let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_READ | KEY_WRITE)
    else {
        return;
    };
    fn set_dw(key: &RegKey, name: &str, v: u32) {
        let _ = key.set_raw_value(
            name,
            &RegValue {
                bytes: v.to_le_bytes().to_vec(),
                vtype: REG_DWORD,
            },
        );
    }
    fn set_sz(key: &RegKey, name: &str, v: &str) {
        let bytes: Vec<u8> = v
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let _ = key.set_raw_value(
            name,
            &RegValue {
                bytes,
                vtype: REG_SZ,
            },
        );
    }
    fn del(key: &RegKey, name: &str) {
        let _ = key.delete_value(name);
    }
    match base.proxy_enable {
        Some(v) => set_dw(&key, "ProxyEnable", v),
        None => del(&key, "ProxyEnable"),
    }
    match &base.proxy_server {
        Some(v) => set_sz(&key, "ProxyServer", v),
        None => del(&key, "ProxyServer"),
    }
    match &base.proxy_override {
        Some(v) => set_sz(&key, "ProxyOverride", v),
        None => del(&key, "ProxyOverride"),
    }
    match &base.auto_config_url {
        Some(v) => set_sz(&key, "AutoConfigURL", v),
        None => del(&key, "AutoConfigURL"),
    }
    system_proxy::notify_wininet();
}

// ---------------------------------------------------------------------------
// Вспомогательные функции
// ---------------------------------------------------------------------------

fn read_tail(path: &Path, lines: usize) -> String {
    util::read_tail_lines(path, lines, 256 * 1024).join("\n")
}

fn print_report(tag: &str, rep: &DoctorReport) {
    println!(
        "[{tag}] id={} verdict={:?} fixApplied={} systemProxyConfigured={} inboundReachable={} realRequestOk={} tunFallbackAvailable={} tunFallbackActive={}",
        rep.id,
        rep.verdict,
        rep.fix_applied,
        rep.system_proxy_configured,
        rep.inbound_reachable,
        rep.real_request_ok,
        rep.tun_fallback_available,
        rep.tun_fallback_active
    );
    println!("[{tag}] title: {}", rep.title);
    println!("[{tag}] summary: {}", rep.summary);
    for st in &rep.steps {
        println!(
            "  [{}] {} — {:?}\n      before: {}\n      after: {}\n      detail: {}",
            st.id, st.title, st.status, st.before, st.after, st.detail
        );
    }
    println!("[{tag}] technicalLog ({} строк):", rep.technical_log.len());
    for l in &rep.technical_log {
        println!("    {l}");
    }
}

/// HTTPS-запрос через системный прокси, адрес которого взят ИЗ РЕЕСТРА (не хардкод mixed-порта).
fn https_via_registry_proxy() -> Result<(u16, String, u64), String> {
    let reg = system_proxy::current()?;
    if !reg.enabled() {
        return Err("системный прокси выключен (ProxyEnable=0)".to_string());
    }
    let server = reg
        .proxy_server
        .clone()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "в реестре не задан ProxyServer".to_string())?;
    // Наш формат — host:port; для per-protocol строки берём http=...
    let server = if server.contains('=') {
        server
            .split(';')
            .find_map(|p| p.strip_prefix("http=").or_else(|| p.strip_prefix("https=")))
            .unwrap_or(server.as_str())
            .to_string()
    } else {
        server
    };
    let proxy_url = format!("http://{server}");
    let t0 = Instant::now();
    let resp = http::get_via_proxy(
        "https://www.gstatic.com/generate_204",
        &proxy_url,
        Duration::from_secs(12),
    )?;
    Ok((resp.status, proxy_url, t0.elapsed().as_millis() as u64))
}

fn finish(checks: &mut Checks, guard: &mut Guard) -> ! {
    let failed = checks.summary();
    guard.cleanup();
    let code = if failed == 0 { 0 } else { 1 };
    println!("{}", if code == 0 { "E2E OK" } else { "E2E FAILED" });
    std::process::exit(code);
}

// ---------------------------------------------------------------------------
// Сценарий
// ---------------------------------------------------------------------------

fn main() {
    let native_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let project_root = native_dir
        .parent()
        .expect("родительская папка проекта")
        .to_path_buf();
    let e2e_dir = project_root.join("qa").join("e2e");
    let _ = std::fs::create_dir_all(&e2e_dir);
    let data_dir = e2e_dir.join("data_vless");
    let server_log = e2e_dir.join("server_vless.log");

    println!("=== E2E: локальный VLESS + реальный системный прокси + мастер ===");
    println!("project_root: {}", project_root.display());
    println!("data_dir: {}", data_dir.display());

    let mut checks = Checks::default();
    let baseline = system_proxy::current();
    match &baseline {
        Ok(b) => println!("исходный системный прокси: {}", b.human()),
        Err(e) => println!("исходный системный прокси: ОШИБКА ЧТЕНИЯ: {e}"),
    }
    let mut guard = Guard {
        state: None,
        server: None,
        baseline: baseline.as_ref().ok().cloned(),
        data_dir: data_dir.clone(),
        cleaned: false,
    };

    // Чистим каталог данных.
    if data_dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&data_dir) {
            checks.check("очистка data_vless", false, format!("{e}"));
            finish(&mut checks, &mut guard);
        }
    }
    std::fs::create_dir_all(&data_dir).expect("создать data_vless");

    // Настройки как требует сценарий.
    let mut s = Settings::default();
    s.mixed_port = MIXED_PORT;
    s.clash_port = CLASH_PORT;
    s.system_proxy = true;
    s.tun_enabled = false;
    s.scanner_enabled = false;
    s.launch_at_login = false;
    util::write_json(&data_dir.join("settings.json"), &s).expect("settings.json");
    println!(
        "settings.json: mixedPort={} clashPort={} systemProxy={} tunEnabled={} scannerEnabled={} launchAtLogin={}",
        s.mixed_port, s.clash_port, s.system_proxy, s.tun_enabled, s.scanner_enabled, s.launch_at_login
    );

    // Локальный VLESS-сервер sing-box.
    let server_cfg = project_root
        .join("qa")
        .join("tools")
        .join("local-vless-server.json");
    let sb = project_root
        .join("resources")
        .join("cores")
        .join("sing-box.exe");
    if !sb.is_file() || !server_cfg.is_file() {
        checks.check(
            "наличие sing-box.exe и local-vless-server.json",
            false,
            format!("sing-box={} config={}", sb.is_file(), server_cfg.is_file()),
        );
        finish(&mut checks, &mut guard);
    }
    // Локальный сервер запускаем из копии вне resources\cores: иначе мастер воспримет его
    // как «осиротевший процесс нашего ядра» и при починке (applyFix=true) завершит.
    let server_bin_dir = native_dir.join("target").join("e2e-server");
    std::fs::create_dir_all(&server_bin_dir).expect("target/e2e-server");
    let server_bin = server_bin_dir.join("sing-box.exe");
    if !server_bin.is_file() {
        std::fs::copy(&sb, &server_bin).expect("копия sing-box для локального сервера");
    }
    println!("локальный сервер: {} (копия sing-box вне resources\\cores)", server_bin.display());
    let preexisting = util::tcp_port_open("127.0.0.1", SERVER_PORT, 300);
    let mut server_up = preexisting;
    if preexisting {
        println!("ВНИМАНИЕ: порт {SERVER_PORT} уже занят — используем уже запущенный локальный VLESS-сервер.");
    } else {
        let log_out = std::fs::File::create(&server_log).expect("server_vless.log");
        let log_err = log_out.try_clone().expect("server_vless.log clone");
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
                checks.check("запуск локального VLESS-сервера", false, format!("{e}"));
                finish(&mut checks, &mut guard);
            }
        }
        for _ in 0..100 {
            if util::tcp_port_open("127.0.0.1", SERVER_PORT, 200) {
                server_up = true;
                break;
            }
            // сервер мог упасть
            if let Some(c) = guard.server.as_mut() {
                if let Ok(Some(st)) = c.try_wait() {
                    println!("локальный VLESS-сервер завершился с кодом {:?}: {}", st.code(), read_tail(&server_log, 10));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    checks.check(
        &format!("локальный VLESS-сервер слушает 127.0.0.1:{SERVER_PORT}"),
        server_up,
        read_tail(&server_log, 6),
    );
    if !server_up {
        finish(&mut checks, &mut guard);
    }

    // Данные приложения — только эта папка.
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
        "bootstrap: dataDir={} resourcesDir={} portable={} isAdmin={}",
        snap0.data_dir, snap0.resources_dir, snap0.portable, snap0.is_admin
    );
    println!(
        "ядра: sing-box available={} version={:?}; xray available={} version={:?}",
        snap0.cores.sing_box.available, snap0.cores.sing_box.version, snap0.cores.xray.available, snap0.cores.xray.version
    );

    // Импорт VLESS-ссылки.
    match state.import_share_text_blocking(VLESS_LINK) {
        Ok(res) => checks.check(
            "импорт VLESS-ссылки",
            res.imported == 1 && res.failed == 0,
            format!("imported={} failed={} errors={:?}", res.imported, res.failed, res.errors),
        ),
        Err(e) => checks.check("импорт VLESS-ссылки", false, format!("{e}")),
    }
    let snap1 = state.snapshot();
    match snap1.profiles.first() {
        Some(p) => {
            println!(
                "профиль: id={} name={:?} protocol={} core={:?} server={}:{} latencyMs={:?} source={:?}",
                p.id, p.name, p.protocol, p.core, p.server, p.port, p.latency_ms, p.source
            );
            checks.check(
                "профиль VLESS / sing-box / 127.0.0.1:24443",
                p.protocol == "vless" && p.core == CoreKind::SingBox && p.server == "127.0.0.1" && p.port == SERVER_PORT,
                format!("protocol={} core={:?} server={}:{}", p.protocol, p.core, p.server, p.port),
            );
        }
        None => checks.check("в snapshot есть профиль", false, "profiles пуст"),
    }
    let profile_id = snap1.profiles.first().map(|p| p.id.clone()).unwrap_or_default();

    // Явно выбираем профиль.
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
    let _ = state.test_profile_blocking(&profile_id);
    let tested = state.snapshot().profiles.first().map(|p| (p.latency_ms, p.tested_at)).unwrap_or((None, None));
    println!("test_profile: latencyMs={:?} testedAt={:?}", tested.0, tested.1);

    // В режиме selected (по умолчанию) без правил трафик mixed-порта пошёл бы напрямую.
    // Добавляем доменные правила, чтобы проверочные запросы шли именно через VLESS-профиль.
    for domain in ["gstatic.com", "cloudflare.com"] {
        match state.add_domain_rule_blocking(domain, None) {
            Ok(()) => println!("добавлено доменное правило: {domain} → proxy (selected)"),
            Err(e) => println!("не удалось добавить правило {domain}: {e}"),
        }
    }

    // ===== connect =====
    println!("--- connect_blocking() ---");
    match state.connect_blocking() {
        Ok(()) => checks.check("connect_blocking", true, "OK"),
        Err(e) => checks.check("connect_blocking", false, format!("ОШИБКА: {e}")),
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
        "status.systemProxyApplied == true",
        snap2.status.system_proxy_applied,
        format!("systemProxyApplied={}", snap2.status.system_proxy_applied),
    );
    checks.check(
        &format!("TCP 127.0.0.1:{MIXED_PORT} открыт"),
        util::tcp_port_open("127.0.0.1", MIXED_PORT, 500),
        "TCP connect",
    );
    println!(
        "core.json: {}; xray.json: {}",
        data_dir.join("runtime").join("sing-box.json").display(),
        data_dir.join("runtime").join("xray.json").display()
    );

    // ===== реестр HKCU после connect =====
    let reg_after_connect = system_proxy::current();
    match &reg_after_connect {
        Ok(r) => {
            println!("--- реестр HKCU Internet Settings после connect ---");
            println!("ProxyEnable={:?} ProxyServer={:?}", r.proxy_enable, r.proxy_server);
            println!("ProxyOverride={:?}", r.proxy_override);
            println!("AutoConfigURL={:?}", r.auto_config_url);
            checks.check("реестр: ProxyEnable=1", r.enabled(), format!("ProxyEnable={:?}", r.proxy_enable));
            checks.check(
                &format!("реестр: ProxyServer={OUR_SERVER}"),
                r.proxy_server.as_deref() == Some(OUR_SERVER),
                format!("ProxyServer={:?}", r.proxy_server),
            );
            let ov = r.proxy_override.clone().unwrap_or_default().to_ascii_lowercase();
            let required = ["localhost", "127.*", "<local>", "10.*", "192.168.*", "172.16.*", "172.31.*", "*.local"];
            let missing: Vec<&str> = required.iter().copied().filter(|x| !ov.contains(x)).collect();
            checks.check(
                "реестр: ProxyOverride содержит локальные исключения",
                missing.is_empty(),
                format!("missing={:?}; ProxyOverride={}", missing, util::truncate_chars(&ov, 180)),
            );
            checks.check(
                "реестр: AutoConfigURL очищен на время работы",
                r.auto_config_url.is_none(),
                format!("AutoConfigURL={:?}", r.auto_config_url),
            );
        }
        Err(e) => checks.check("чтение реестра после connect", false, format!("{e}")),
    }

    // ===== реальный HTTPS через системный прокси (адрес берём из реестра) =====
    println!("--- HTTPS https://www.gstatic.com/generate_204 через системный прокси ---");
    match https_via_registry_proxy() {
        Ok((status, proxy_url, ms)) => {
            println!("запрос через прокси из реестра {proxy_url}: HTTP {status} за {ms} мс");
            checks.check(
                "HTTPS 204 через системный прокси (адрес из реестра)",
                status == 204,
                format!("status={status}, {ms} мс, proxy={proxy_url}"),
            );
        }
        Err(e) => checks.check("HTTPS 204 через системный прокси (адрес из реестра)", false, format!("{e}")),
    }
    if let Some(ps) = reg_after_connect.as_ref().ok().and_then(|r| r.proxy_server.clone()) {
        match Command::new("curl.exe")
            .args([
                "-sS",
                "-o",
                "NUL",
                "-w",
                "%{http_code}",
                "--max-time",
                "20",
                "-x",
                ps.as_str(),
                "https://www.gstatic.com/generate_204",
            ])
            .output()
        {
            Ok(out) => {
                let code = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                println!(
                    "curl.exe -x {ps}: http_code={code} exit={:?} stderr={}",
                    out.status.code(),
                    util::truncate_chars(&err, 200)
                );
                checks.check(
                    "curl.exe через системный прокси вернул 204",
                    code == "204",
                    format!("http_code={code}"),
                );
            }
            Err(e) => println!("curl.exe не запустился ({e}) — дополнительная проверка пропущена"),
        }
    }

    // Убеждаемся, что трафик реально шёл через VLESS-профиль.
    let core_log = data_dir.join("logs").join("core.log");
    let tail = read_tail(&core_log, 600);
    let vless_count = tail.matches("outbound/vless").count();
    println!("--- строки core.log про VLESS (найдено {vless_count}) ---");
    for l in tail
        .lines()
        .filter(|l| l.contains("www.gstatic.com") || l.contains("outbound/vless"))
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        println!("  {l}");
    }
    checks.check(
        "запрос прошёл через VLESS-профиль (outbound/vless в core.log)",
        vless_count > 0,
        format!("строк с outbound/vless: {vless_count}"),
    );

    // ===== мастер: только диагностика =====
    println!("--- run_proxy_doctor(applyFix=false, allowTunFallback=false) ---");
    let reg_before_diag = system_proxy::current();
    let rep_diag = doctor::run_doctor(
        &state,
        DoctorOptions {
            apply_fix: false,
            allow_tun_fallback: false,
        },
    );
    print_report("диагностика", &rep_diag);
    let reg_after_diag = system_proxy::current();
    checks.check(
        "мастер (диагностика): verdict Ok|Fixed|Partial, fixApplied=false",
        matches!(rep_diag.verdict, DoctorVerdict::Ok | DoctorVerdict::Fixed | DoctorVerdict::Partial)
            && !rep_diag.fix_applied,
        format!("verdict={:?} fixApplied={} title={:?}", rep_diag.verdict, rep_diag.fix_applied, rep_diag.title),
    );
    checks.check(
        "мастер (диагностика): systemProxyConfigured=true",
        rep_diag.system_proxy_configured,
        format!("systemProxyConfigured={}", rep_diag.system_proxy_configured),
    );
    checks.check(
        "мастер (диагностика): inboundReachable=true",
        rep_diag.inbound_reachable,
        format!("inboundReachable={}", rep_diag.inbound_reachable),
    );
    checks.check(
        "мастер (диагностика): realRequestOk=true",
        rep_diag.real_request_ok,
        format!("realRequestOk={}", rep_diag.real_request_ok),
    );
    checks.check(
        "мастер (диагностика) не менял реестр",
        reg_before_diag == reg_after_diag,
        format!(
            "до: ProxyEnable={:?} ProxyServer={:?}; после: ProxyEnable={:?} ProxyServer={:?}",
            reg_before_diag.as_ref().ok().and_then(|r| r.proxy_enable),
            reg_before_diag.as_ref().ok().and_then(|r| r.proxy_server.clone()),
            reg_after_diag.as_ref().ok().and_then(|r| r.proxy_enable),
            reg_after_diag.as_ref().ok().and_then(|r| r.proxy_server.clone())
        ),
    );

    // ===== мастер: починка (без TUN-резерва) =====
    println!("--- run_proxy_doctor(applyFix=true, allowTunFallback=false) ---");
    let rep_fix = doctor::run_doctor(
        &state,
        DoctorOptions {
            apply_fix: true,
            allow_tun_fallback: false,
        },
    );
    print_report("починка", &rep_fix);
    checks.check(
        "мастер (починка): verdict Ok|Fixed",
        matches!(rep_fix.verdict, DoctorVerdict::Ok | DoctorVerdict::Fixed),
        format!("verdict={:?} fixApplied={} title={:?}", rep_fix.verdict, rep_fix.fix_applied, rep_fix.title),
    );
    checks.check(
        "мастер (починка): systemProxyConfigured=true",
        rep_fix.system_proxy_configured,
        format!("systemProxyConfigured={}", rep_fix.system_proxy_configured),
    );
    checks.check(
        "мастер (починка): inboundReachable=true",
        rep_fix.inbound_reachable,
        format!("inboundReachable={}", rep_fix.inbound_reachable),
    );
    checks.check(
        "мастер (починка): realRequestOk=true",
        rep_fix.real_request_ok,
        format!("realRequestOk={}", rep_fix.real_request_ok),
    );
    checks.check(
        "мастер (починка): TUN-резерв не активирован (allowTunFallback=false)",
        !rep_fix.tun_fallback_active,
        format!(
            "tunFallbackAvailable={} tunFallbackActive={}",
            rep_fix.tun_fallback_available, rep_fix.tun_fallback_active
        ),
    );
    let reg_after_fix = system_proxy::current();
    checks.check(
        "после мастера системный прокси всё ещё наш",
        reg_after_fix
            .as_ref()
            .map(|r| r.is_our_server(OUR_SERVER))
            .unwrap_or(false),
        format!("{:?}", reg_after_fix.as_ref().ok().map(|r| r.proxy_server.clone())),
    );
    match https_via_registry_proxy() {
        Ok((status, proxy_url, ms)) => {
            println!("повторный HTTPS через {proxy_url}: HTTP {status} за {ms} мс");
            checks.check(
                "после мастера HTTPS 204 через системный прокси",
                status == 204,
                format!("status={status}, {ms} мс"),
            );
        }
        Err(e) => checks.check("после мастера HTTPS 204 через системный прокси", false, format!("{e}")),
    }

    // ===== disconnect и восстановление =====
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
    let reg_after = system_proxy::current();
    match (&baseline, &reg_after) {
        (Ok(b), Ok(a)) => {
            println!("реестр после disconnect: {}", a.human());
            checks.check(
                "системный прокси восстановлен к исходному состоянию",
                a == b,
                format!(
                    "было: ProxyEnable={:?} ProxyServer={:?} ProxyOverride={:?} AutoConfigURL={:?}; стало: ProxyEnable={:?} ProxyServer={:?} ProxyOverride={:?} AutoConfigURL={:?}",
                    b.proxy_enable, b.proxy_server, b.proxy_override, b.auto_config_url,
                    a.proxy_enable, a.proxy_server, a.proxy_override, a.auto_config_url
                ),
            );
        }
        (_, Err(e)) => checks.check("чтение реестра после disconnect", false, format!("{e}")),
        (Err(e), _) => println!("исходное состояние реестра не прочитано: {e}"),
    }
    let backup_active = system_proxy::load_backup(&data_dir)
        .map(|b| b.active)
        .unwrap_or(false);
    checks.check(
        "резервная копия прокси не активна",
        !backup_active,
        format!("system_proxy_backup.json active={backup_active}"),
    );

    println!("--- последние строки логов (app+core) ---");
    for l in state.logs(25) {
        println!("{l}");
    }

    // Guard.cleanup() также повторно остановит ядро/сервер (идемпотентно).
    finish(&mut checks, &mut guard);
}
