//! Мастер диагностики и починки системного прокси (CONTRACT.md §7).
//! Шаги: права/окружение → порты и осиротевшие процессы → системный прокси → починка →
//! проверка (TCP + реальный HTTP(S) через локальный прокси) → TUN-резерв.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::http;
use crate::models::*;
use crate::state::AppState;
use crate::system_proxy::{self, ProxySnapshot};
use crate::util;
use crate::win;

fn tl(log: &mut Vec<String>, msg: &str) {
    let t = util::fmt_time(now_ms());
    let hms = t.split(' ').nth(1).unwrap_or(&t);
    log.push(format!("{hms} {msg}"));
}

fn step(
    id: &str,
    title: &str,
    status: DoctorStepStatus,
    before: String,
    after: String,
    detail: String,
) -> DoctorStep {
    DoctorStep {
        id: id.to_string(),
        title: title.to_string(),
        status,
        before,
        after,
        detail,
    }
}

fn mask_proxy_value(v: &str) -> String {
    // Скрываем userinfo, если в значении есть учётные данные.
    match v.split_once('@') {
        Some((_, rest)) => format!("***@{rest}"),
        None => v.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Windows-помощники
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn user_env_value(name: &str) -> Option<String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey("Environment").ok()?;
    key.get_value::<String, _>(name).ok()
}

#[cfg(not(windows))]
fn user_env_value(_name: &str) -> Option<String> {
    None
}

#[cfg(windows)]
fn delete_user_env_value(name: &str) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
        .map_err(|e| format!("Не удалось открыть переменные пользователя: {e}"))?;
    match key.delete_value(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(2) => Ok(()),
        Err(e) => Err(format!("Не удалось удалить переменную {name}: {e}")),
    }
}

#[cfg(not(windows))]
fn delete_user_env_value(_name: &str) -> Result<(), String> {
    Err("Переменные окружения Windows доступны только в Windows.".to_string())
}

#[cfg(windows)]
fn broadcast_env_change() {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    let wide: Vec<u16> = std::ffi::OsStr::new("Environment")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut result: usize = 0;
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        );
    }
}

#[cfg(not(windows))]
fn broadcast_env_change() {}

#[cfg(windows)]
fn collect_policies() -> Vec<String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    let path = r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut out: Vec<String> = Vec::new();
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) {
        if let Ok(v) = k.get_value::<u32, _>("ProxySettingsPerUser") {
            if v == 0 {
                out.push("политика ProxySettingsPerUser=0: прокси задаётся для всех пользователей".to_string());
            }
        }
        if let Ok(v) = k.get_value::<u32, _>("ProxyEnable") {
            if v == 0 {
                out.push("политика запрещает использование прокси (ProxyEnable=0)".to_string());
            }
        }
        if let Ok(s) = k.get_value::<String, _>("ProxyServer") {
            if !s.trim().is_empty() {
                out.push(format!("политика задаёт ProxyServer={}", util::truncate_chars(s.trim(), 80)));
            }
        }
        if let Ok(s) = k.get_value::<String, _>("AutoConfigURL") {
            if !s.trim().is_empty() {
                out.push(format!("политика задаёт AutoConfigURL={}", util::truncate_chars(s.trim(), 80)));
            }
        }
    }
    if let Ok(k) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_READ) {
        if let Ok(v) = k.get_value::<u32, _>("ProxyEnable") {
            if v == 0 {
                out.push("пользовательская политика запрещает прокси (ProxyEnable=0)".to_string());
            }
        }
        if let Ok(s) = k.get_value::<String, _>("ProxyServer") {
            if !s.trim().is_empty() {
                out.push(format!("политика задаёт ProxyServer={}", util::truncate_chars(s.trim(), 80)));
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn collect_policies() -> Vec<String> {
    Vec::new()
}

fn winhttp_proxy_info() -> (String, String) {
    match util::run_cmd(
        std::path::Path::new("netsh"),
        &["winhttp", "show", "proxy"],
        Duration::from_secs(6),
    ) {
        Ok(out) => {
            let text = if out.stdout.trim().is_empty() {
                out.stderr.clone()
            } else {
                out.stdout.clone()
            };
            let lines: Vec<String> = text
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let joined = lines.join(" | ");
            let lower = joined.to_ascii_lowercase();
            let summary = if lower.contains("direct access")
                || lower.contains("прямой доступ")
                || lower.contains("no proxy server")
            {
                "WinHTTP: прямой доступ (без прокси)".to_string()
            } else if let Some(pos) = lines
                .iter()
                .position(|l| l.to_ascii_lowercase().contains("proxy server"))
            {
                let v = lines.get(pos + 1).cloned().unwrap_or_default();
                format!("WinHTTP: прокси {}", util::truncate_chars(&v, 100))
            } else {
                format!("WinHTTP: {}", util::truncate_chars(&joined, 160))
            };
            (summary, joined)
        }
        Err(e) => (
            format!("WinHTTP: не удалось проверить ({})", util::truncate_chars(&e, 100)),
            e,
        ),
    }
}

fn parse_local_proxy(value: &str) -> Option<(String, u16)> {
    let v = value.trim().trim_matches('"');
    let mut rest = v;
    for scheme in [
        "http://", "https://", "socks5h://", "socks5://", "socks4://", "socks://",
    ] {
        if let Some(r) = rest.strip_prefix(scheme) {
            rest = r;
            break;
        }
    }
    let rest = rest.split('/').next().unwrap_or(rest);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().ok()?),
        None => return None,
    };
    let hl = host.to_ascii_lowercase();
    if hl == "localhost" || hl == "127.0.0.1" || hl == "::1" || hl == "0.0.0.0" {
        Some((host.to_string(), port))
    } else {
        None
    }
}

struct EnvFinding {
    scope: &'static str,
    name: String,
    value: String,
    host: String,
    port: u16,
}

fn env_backup_path(state: &AppState) -> std::path::PathBuf {
    state.data_dir.join("doctor_env_backup.json")
}

fn backup_removed_env(state: &AppState, removed: &[EnvFinding]) {
    if removed.is_empty() {
        return;
    }
    let path = env_backup_path(state);
    let mut existing: Vec<serde_json::Value> = util::read_json::<Vec<serde_json::Value>>(&path).unwrap_or_default();
    for r in removed {
        existing.push(serde_json::json!({
            "name": r.name,
            "scope": r.scope,
            "value": r.value,
            "removedAt": now_ms(),
        }));
    }
    if let Err(e) = util::write_json(&path, &existing) {
        state.log("warn", &format!("Не удалось сохранить резервную копию переменных окружения: {e}"));
    }
}

// ---------------------------------------------------------------------------
// Проверка HTTP через локальный прокси
// ---------------------------------------------------------------------------

struct HttpCheck {
    ok: bool,
    status: Option<u16>,
    url: String,
    ms: u64,
    error: Option<String>,
}

fn check_http_via_proxy(port: u16, tlog: &mut Vec<String>) -> HttpCheck {
    let urls = [
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
    ];
    let proxy_url = format!("http://127.0.0.1:{port}");
    let mut last_err = String::new();
    for url in urls {
        let t0 = Instant::now();
        match http::get_via_proxy(url, &proxy_url, Duration::from_secs(6)) {
            Ok(resp) => {
                let ms = t0.elapsed().as_millis() as u64;
                tl(
                    tlog,
                    &format!("HTTP через локальный прокси {url}: статус {}, {ms} мс", resp.status),
                );
                if (200..400).contains(&resp.status) {
                    return HttpCheck {
                        ok: true,
                        status: Some(resp.status),
                        url: url.to_string(),
                        ms,
                        error: None,
                    };
                }
                last_err = format!("{url} вернул HTTP {}", resp.status);
            }
            Err(e) => {
                let e = util::truncate_chars(&e, 220);
                tl(tlog, &format!("HTTP через локальный прокси {url}: ошибка {e}"));
                last_err = e;
            }
        }
    }
    HttpCheck {
        ok: false,
        status: None,
        url: String::new(),
        ms: 0,
        error: Some(last_err),
    }
}

fn pac_problem(url: &str) -> Option<String> {
    let u = url.trim();
    if u.is_empty() {
        return None;
    }
    if u.starts_with("http://") || u.starts_with("https://") {
        match http::get(u, Duration::from_secs(3), None) {
            Ok(r) if (200..400).contains(&r.status) => Some(
                "активен PAC (AutoConfigURL) — он может переопределять системный прокси; при починке будет очищен с сохранением резервной копии"
                    .to_string(),
            ),
            Ok(r) => Some(format!(
                "битый AutoConfigURL: сервер PAC вернул HTTP {}",
                r.status
            )),
            Err(e) => Some(format!(
                "битый AutoConfigURL: PAC недоступен ({})",
                util::truncate_chars(&e, 120)
            )),
        }
    } else if let Some(rest) = u.strip_prefix("file://") {
        let p = rest.trim_start_matches('/');
        if std::path::Path::new(p).exists() || std::path::Path::new(rest).exists() {
            Some("активен локальный PAC-файл — он может переопределять системный прокси".to_string())
        } else {
            Some("битый AutoConfigURL: PAC-файл не найден".to_string())
        }
    } else {
        Some("битый AutoConfigURL: некорректный адрес PAC".to_string())
    }
}

// ---------------------------------------------------------------------------
// Мастер
// ---------------------------------------------------------------------------

pub fn run_doctor(state: &Arc<AppState>, options: DoctorOptions) -> DoctorReport {
    let _op = state.lock_op();
    let started_at = now_ms();
    let apply = options.apply_fix;
    let mut settings = state.current_settings();
    let is_admin = state.is_admin;
    let mut steps: Vec<DoctorStep> = Vec::new();
    let mut tlog: Vec<String> = Vec::new();
    let cores = state.cores.lock().unwrap_or_else(|e| e.into_inner()).clone();
    tl(
        &mut tlog,
        &format!(
            "Старт мастера: applyFix={apply}, allowTunFallback={}, администратор={is_admin}",
            options.allow_tun_fallback
        ),
    );

    // ===== Шаг 1. Права и окружение =====
    let env_names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];
    let mut findings: Vec<EnvFinding> = Vec::new();
    {
        for name in env_names {
            if let Ok(v) = std::env::var(name) {
                let v = v.trim().to_string();
                if v.is_empty() {
                    continue;
                }
                if let Some((host, port)) = parse_local_proxy(&v) {
                    if !util::tcp_port_open("127.0.0.1", port, 300) {
                        findings.push(EnvFinding {
                            scope: "процесс",
                            name: name.to_string(),
                            value: v.clone(),
                            host,
                            port,
                        });
                    }
                }
            }
            if let Some(v) = user_env_value(name) {
                let v = v.trim().to_string();
                if v.is_empty() {
                    continue;
                }
                if let Some((host, port)) = parse_local_proxy(&v) {
                    if !util::tcp_port_open("127.0.0.1", port, 300) {
                        findings.push(EnvFinding {
                            scope: "пользователь",
                            name: name.to_string(),
                            value: v.clone(),
                            host,
                            port,
                        });
                    }
                }
            }
        }
    }
    let proc_env_desc: Vec<String> = env_names
        .iter()
        .map(|n| match std::env::var(n) {
            Ok(v) if !v.trim().is_empty() => format!("{n}={}", mask_proxy_value(&util::truncate_chars(v.trim(), 80))),
            _ => format!("{n}=не задана"),
        })
        .collect();
    let user_env_desc: Vec<String> = env_names
        .iter()
        .map(|n| match user_env_value(n) {
            Some(v) if !v.trim().is_empty() => format!("{n}={}", mask_proxy_value(&util::truncate_chars(v.trim(), 80))),
            _ => format!("{n}=не задана"),
        })
        .collect();
    let (winhttp_summary, winhttp_detail) = winhttp_proxy_info();
    let policies = collect_policies();
    tl(&mut tlog, &format!("Процесс: {}", proc_env_desc.join(", ")));
    tl(&mut tlog, &format!("Пользователь: {}", user_env_desc.join(", ")));
    tl(&mut tlog, &format!("{winhttp_summary}; детали: {}", util::truncate_chars(&winhttp_detail, 300)));
    if !policies.is_empty() {
        tl(&mut tlog, &format!("Политики: {}", policies.join("; ")));
    }
    let env_before = format!(
        "Права: {}; переменные процесса: {}; переменные пользователя: {}; {}; политики: {}",
        if is_admin { "администратор" } else { "обычный пользователь" },
        proc_env_desc.join(", "),
        user_env_desc.join(", "),
        winhttp_summary,
        if policies.is_empty() { "не обнаружены".to_string() } else { policies.join("; ") }
    );
    let mut env_removed: Vec<EnvFinding> = Vec::new();
    let mut env_detail: Vec<String> = Vec::new();
    for f in &findings {
        env_detail.push(format!(
            "{} {} → {}:{} (порт не отвечает)",
            f.scope, f.name, f.host, f.port
        ));
    }
    let mut env_status = DoctorStepStatus::Ok;
    let env_after;
    if !findings.is_empty() {
        if apply {
            backup_removed_env(state, &findings);
            let mut remaining: Vec<&EnvFinding> = Vec::new();
            for f in &findings {
                let res = if f.scope == "процесс" {
                    std::env::remove_var(&f.name);
                    Ok(())
                } else {
                    delete_user_env_value(&f.name)
                };
                match res {
                    Ok(()) => {
                        env_removed.push(EnvFinding {
                            scope: f.scope,
                            name: f.name.clone(),
                            value: f.value.clone(),
                            host: f.host.clone(),
                            port: f.port,
                        });
                        tl(&mut tlog, &format!("Удалена мёртвая proxy-переменная: {} {}", f.scope, f.name));
                    }
                    Err(e) => {
                        remaining.push(f);
                        env_detail.push(format!("Не удалось удалить {} {}: {e}", f.scope, f.name));
                    }
                }
            }
            broadcast_env_change();
            if remaining.is_empty() {
                env_status = DoctorStepStatus::Fixed;
                env_after = format!(
                    "Очищены мёртвые локальные proxy-переменные (с резервной копией): {}",
                    env_removed.iter().map(|f| format!("{} {}", f.scope, f.name)).collect::<Vec<_>>().join(", ")
                );
            } else {
                env_status = DoctorStepStatus::Fixed;
                env_after = format!(
                    "Очищено часть переменных: {}; не удалось удалить: {}",
                    env_removed.iter().map(|f| format!("{} {}", f.scope, f.name)).collect::<Vec<_>>().join(", "),
                    remaining.iter().map(|f| format!("{} {}", f.scope, f.name)).collect::<Vec<_>>().join(", ")
                );
            }
        } else {
            env_status = DoctorStepStatus::Issue;
            env_after = format!(
                "Найдены мёртвые локальные proxy-переменные: {}. Запустите мастера с исправлением, чтобы очистить их.",
                findings.iter().map(|f| format!("{} {}", f.scope, f.name)).collect::<Vec<_>>().join(", ")
            );
        }
    } else {
        env_after = "Мёртвых локальных proxy-переменных нет.".to_string();
    }
    if env_status == DoctorStepStatus::Ok && !policies.is_empty() {
        env_status = DoctorStepStatus::Issue;
        env_detail.push(format!("Политики ограничивают управление прокси: {}", policies.join("; ")));
    }
    if !is_admin {
        env_detail.push("TUN и изменение машинных политик требуют прав администратора.".to_string());
    }
    if !cores.sing_box.available {
        env_detail.push("sing-box.exe не найден в resources/cores — подключение невозможно.".to_string());
        if env_status == DoctorStepStatus::Ok {
            env_status = DoctorStepStatus::Issue;
        }
    }
    if cores.xray.available == false {
        env_detail.push("xray.exe не найден — профили XHTTP/Xray работать не будут.".to_string());
    }
    steps.push(step(
        "env",
        "Права и окружение",
        env_status,
        env_before,
        env_after,
        env_detail.join("; "),
    ));

    // ===== Шаг 2. Порты и зависшие процессы =====
    let phase_before = state.runtime_phase();
    let running_before = phase_before == CorePhase::Running;
    let mixed_port = settings.mixed_port;
    let clash_port = settings.clash_port;
    let mixed_busy_before = util::port_busy(mixed_port, settings.allow_lan);
    let clash_busy_before = util::port_busy(clash_port, false);
    let protected = state.protected_core_pids();
    let orphans_before = win::find_owned_core_processes(&state.cores_dir(), &protected);
    let ports_before = format!(
        "mixed 127.0.0.1:{} — {}; Clash API :{} — {}; {}; процессов ядер из нашей папки cores: {}",
        mixed_port,
        if running_before {
            "порт нашего запущенного ядра".to_string()
        } else if mixed_busy_before {
            "занят другим процессом".to_string()
        } else {
            "свободен".to_string()
        },
        clash_port,
        if running_before {
            "порт нашего запущенного ядра".to_string()
        } else if clash_busy_before {
            "занят другим процессом".to_string()
        } else {
            "свободен".to_string()
        },
        if running_before { "ядро запущено" } else { "ядро не запущено" },
        orphans_before.len()
    );
    let mut orphans_killed: Vec<String> = Vec::new();
    let mut ports_changed = false;
    let mut port_problem = false;
    let mut step2_detail: Vec<String> = Vec::new();
    for o in &orphans_before {
        step2_detail.push(format!("Найден процесс ядра из нашей папки: {} (PID {}, {})", o.name, o.pid, util::truncate_chars(&o.path, 120)));
    }
    if apply {
        if !orphans_before.is_empty() {
            orphans_killed = win::kill_owned_core_processes(&state.cores_dir(), &protected);
            for k in &orphans_killed {
                tl(&mut tlog, &format!("Завершён осиротевший процесс ядра: {k}"));
            }
        }
        // Если ядро не запущено, порты не должны быть заняты чужими процессами.
        if !running_before {
            let mut new_settings = settings.clone();
            let mixed_busy_after = util::port_busy(new_settings.mixed_port, new_settings.allow_lan);
            if mixed_busy_after {
                if let Some(p) = util::find_free_port(&[new_settings.clash_port]) {
                    tl(&mut tlog, &format!("Порт mixed {} занят — выбран свободный {p}", new_settings.mixed_port));
                    new_settings.mixed_port = p;
                    ports_changed = true;
                } else {
                    port_problem = true;
                }
            }
            let clash_busy_after = util::port_busy(new_settings.clash_port, false);
            if clash_busy_after {
                if let Some(p) = util::find_free_port(&[new_settings.mixed_port]) {
                    tl(&mut tlog, &format!("Порт Clash API {} занят — выбран свободный {p}", new_settings.clash_port));
                    new_settings.clash_port = p;
                    ports_changed = true;
                } else {
                    port_problem = true;
                }
            }
            if ports_changed {
                settings = new_settings;
                if let Err(e) = state.set_settings_raw(&settings) {
                    step2_detail.push(format!("Не удалось сохранить новые порты: {e}"));
                    port_problem = true;
                }
            }
        }
    } else if !running_before {
        if mixed_busy_before || clash_busy_before {
            port_problem = true;
            step2_detail.push("Порт(ы) заняты другим процессом — при починке будет выбран свободный порт.".to_string());
        }
    }
    if !orphans_before.is_empty() && !apply {
        step2_detail.push("Найдены свои осиротевшие процессы ядер — при починке они будут завершены.".to_string());
    }
    let ports_after = format!(
        "mixed :{}; Clash API :{}; завершено своих процессов: {}; {}",
        settings.mixed_port,
        settings.clash_port,
        orphans_killed.len(),
        if ports_changed { "порты изменены" } else { "порты без изменений" }
    );
    let step2_status = if port_problem {
        DoctorStepStatus::Issue
    } else if !orphans_killed.is_empty() || ports_changed {
        DoctorStepStatus::Fixed
    } else {
        DoctorStepStatus::Ok
    };
    steps.push(step(
        "ports",
        "Порты и зависшие процессы",
        step2_status,
        ports_before,
        ports_after,
        step2_detail.join("; "),
    ));

    // ===== Шаг 3. Системный прокси: диагностика =====
    let proxy_unsupported = !cfg!(windows);
    let current_proxy: ProxySnapshot = if proxy_unsupported {
        ProxySnapshot::default()
    } else {
        system_proxy::current().unwrap_or_default()
    };
    let our_server = system_proxy::our_server(settings.mixed_port);
    let mut proxy_issues: Vec<String> = Vec::new();
    if proxy_unsupported {
        proxy_issues.push("Системный прокси поддерживается только в Windows.".to_string());
    } else if settings.tun_enabled {
        if current_proxy.is_our_server(&our_server) {
            proxy_issues.push("TUN включён, но в реестре остался наш системный прокси — он не нужен.".to_string());
        }
    } else if settings.system_proxy {
        if !current_proxy.enabled() {
            proxy_issues.push("Системный прокси выключен (ProxyEnable=0), хотя должен быть включён.".to_string());
        } else if current_proxy.proxy_server.as_deref() != Some(our_server.as_str()) {
            let srv = current_proxy.proxy_server.clone().unwrap_or_default();
            if let Some((_, port)) = parse_local_proxy(&srv) {
                if !util::tcp_port_open("127.0.0.1", port, 300) {
                    proxy_issues.push(format!("Системный прокси указывает на неработающий локальный порт {srv}."));
                } else {
                    proxy_issues.push(format!("Системный прокси указывает на {srv} вместо {our_server}."));
                }
            } else {
                proxy_issues.push(format!("Системный прокси указывает на {} вместо {our_server}.", if srv.is_empty() { "—".to_string() } else { srv }));
            }
        }
        let ov = current_proxy.proxy_override.clone().unwrap_or_default().to_ascii_lowercase();
        let parts: Vec<&str> = ov.split(';').map(|s| s.trim()).collect();
        let required = ["<local>", "localhost", "127.*", "10.*", "172.16.*", "172.31.*", "192.168.*", "*.local"];
        let missing: Vec<&str> = required.iter().copied().filter(|r| !parts.contains(r)).collect();
        if !missing.is_empty() {
            proxy_issues.push(format!("В ProxyOverride не хватает локальных исключений: {}.", missing.join(", ")));
        }
        if let Some(pac) = &current_proxy.auto_config_url {
            if let Some(p) = pac_problem(pac) {
                proxy_issues.push(format!("PAC: {p}."));
            }
        }
        if !policies.is_empty() {
            proxy_issues.push(format!("Политики могут переопределять прокси: {}.", policies.join("; ")));
        }
    } else if current_proxy.is_our_server(&our_server) {
        proxy_issues.push("В реестре остался наш системный прокси, хотя в настройках он выключен.".to_string());
    }
    let step3_before = if proxy_unsupported {
        "Системный прокси недоступен вне Windows.".to_string()
    } else {
        current_proxy.human()
    };
    tl(&mut tlog, &format!("Системный прокси до починки: {}", step3_before));
    let step3_after = if proxy_issues.is_empty() {
        "Проблем с системным прокси не найдено.".to_string()
    } else {
        format!("Найдено проблем: {} — {}", proxy_issues.len(), proxy_issues.join(" "))
    };
    let step3_status = if proxy_unsupported {
        DoctorStepStatus::Skipped
    } else if proxy_issues.is_empty() {
        DoctorStepStatus::Ok
    } else {
        DoctorStepStatus::Issue
    };
    steps.push(step(
        "system-proxy",
        "Системный прокси",
        step3_status,
        step3_before,
        step3_after,
        proxy_issues.join("; "),
    ));

    // ===== Шаг 4. Починка =====
    let mut core_error: Option<String> = None;
    let mut proxy_error: Option<String> = None;
    let mut did_change = !env_removed.is_empty() || !orphans_killed.is_empty() || ports_changed;
    let mut fix_detail: Vec<String> = Vec::new();
    if !apply {
        steps.push(step(
            "fix",
            "Починка",
            DoctorStepStatus::Skipped,
            "Режим только диагностики.".to_string(),
            "Изменения не вносились.".to_string(),
            "Запустите мастера с включённой починкой, чтобы применить исправления (порты, системный прокси, ядро, TUN-резерв).".to_string(),
        ));
    } else {
        // 4.1. Ядро
        let active_before = {
            let inner = state.lock_inner();
            inner.active_profile().cloned()
        };
        let need_core = !running_before || !orphans_killed.is_empty() || ports_changed;
        if need_core {
            let _ = state.stop_core_locked(false);
            match state.start_core_locked(true) {
                Ok(()) => {
                    fix_detail.push("Ядро запущено.".to_string());
                }
                Err(e) => {
                    tl(&mut tlog, &format!("Не удалось запустить ядро с профилем: {}", util::truncate_chars(&e, 500)));
                    if active_before.is_some() {
                        // Пробуем поднять хотя бы локальный inbound без VPN-профиля.
                        let saved_selection = {
                            let inner = state.lock_inner();
                            inner.active_profile_id.clone()
                        };
                        {
                            let mut inner = state.lock_inner();
                            inner.active_profile_id = None;
                        }
                        let res2 = state.start_core_locked(true);
                        {
                            let mut inner = state.lock_inner();
                            inner.active_profile_id = saved_selection;
                            let _ = state.save_state_locked(&inner);
                        }
                        match res2 {
                            Ok(()) => {
                                core_error = Some(e.clone());
                                fix_detail.push("Профиль не запустился — поднят только локальный inbound без VPN (проверьте профиль/сервер).".to_string());
                            }
                            Err(e2) => {
                                core_error = Some(e);
                                fix_detail.push(format!("Ядро не запустилось: {}", util::truncate_chars(&e2, 400)));
                            }
                        }
                    } else {
                        core_error = Some(e);
                        fix_detail.push("Не удалось поднять локальный inbound (sing-box).".to_string());
                    }
                }
            }
        }
        did_change = did_change || (need_core && core_error.is_none());

        // 4.2. Системный прокси
        if !proxy_unsupported {
            let core_running_now = state.core_running();
            let desired_proxy = !settings.tun_enabled && settings.system_proxy && core_running_now;
            let mut applied = false;
            if desired_proxy {
                match system_proxy::apply(&state.data_dir, settings.mixed_port) {
                    Ok(_) => {
                        applied = true;
                        tl(&mut tlog, &format!("Системный прокси прописан: 127.0.0.1:{}", settings.mixed_port));
                    }
                    Err(e) => {
                        proxy_error = Some(e.clone());
                        fix_detail.push(format!("Не удалось применить системный прокси: {e}"));
                        tl(&mut tlog, &format!("Ошибка применения системного прокси: {e}"));
                    }
                }
            } else {
                match system_proxy::restore(&state.data_dir) {
                    Ok(out) => {
                        if out != system_proxy::RestoreOutcome::NoBackup {
                            tl(&mut tlog, &format!("Системный прокси: {}", out.describe()));
                        }
                        if !settings.tun_enabled && settings.system_proxy && !core_running_now {
                            fix_detail.push("Системный прокси не выставлялся: локальное ядро не запущено.".to_string());
                        }
                    }
                    Err(e) => {
                        proxy_error = Some(e.clone());
                        fix_detail.push(format!("Не удалось восстановить прежний системный прокси: {e}"));
                    }
                }
            }
            {
                let mut inner = state.lock_inner();
                inner.runtime.system_proxy_applied = applied;
            }
        }
        let proxy_after_fix: ProxySnapshot = if proxy_unsupported {
            ProxySnapshot::default()
        } else {
            system_proxy::current().unwrap_or_default()
        };
        let proxy_changed_now = proxy_after_fix != current_proxy;
        did_change = did_change || proxy_changed_now;
        if !proxy_changed_now && proxy_issues.is_empty() {
            fix_detail.push("Системный прокси уже был настроен верно.".to_string());
        }
        let fix_status = if core_error.is_some() || proxy_error.is_some() {
            DoctorStepStatus::Issue
        } else if did_change {
            DoctorStepStatus::Fixed
        } else {
            DoctorStepStatus::Ok
        };
        let fix_before = format!(
            "Ядро: {}; системный прокси: {}; порты: {};",
            if running_before { "запущено" } else { "не запущено" },
            if proxy_issues.is_empty() { "проблем не найдено".to_string() } else { format!("{} проблем(ы)", proxy_issues.len()) },
            if ports_changed { "изменены" } else { "без изменений" }
        );
        let fix_after = if fix_status == DoctorStepStatus::Ok {
            "Исправлять было нечего — конфигурация уже корректна.".to_string()
        } else if fix_status == DoctorStepStatus::Fixed {
            format!("Исправления применены: {}", if did_change { "ядро/прокси/порты/переменные" } else { "—" })
        } else {
            format!("Часть исправлений не удалась: {}", fix_detail.join("; "))
        };
        steps.push(step(
            "fix",
            "Починка",
            fix_status,
            fix_before,
            fix_after,
            fix_detail.join("; "),
        ));
    }

    // ===== Шаг 5. Проверка после фикса =====
    let (active_running, tun_active_now) = {
        let inner = state.lock_inner();
        (inner.runtime.active_profile_id.is_some(), inner.runtime.tun_active)
    };
    let inbound_reachable = util::tcp_port_open("127.0.0.1", settings.mixed_port, 800);
    let mut real_request_ok = false;
    let mut verify_note = String::new();
    let mut verify_detail: Vec<String> = Vec::new();
    tl(&mut tlog, &format!("TCP 127.0.0.1:{} — {}", settings.mixed_port, if inbound_reachable { "доступен" } else { "недоступен" }));
    if inbound_reachable {
        if active_running {
            let check = check_http_via_proxy(settings.mixed_port, &mut tlog);
            if check.ok {
                real_request_ok = true;
                verify_note = format!(
                    "HTTP(S) через локальный прокси: {} вернул {} за {} мс",
                    check.url,
                    check.status.unwrap_or(0),
                    check.ms
                );
            } else {
                verify_note = format!(
                    "HTTP(S)-запрос через локальный прокси не прошёл: {}",
                    check.error.unwrap_or_else(|| "неизвестная ошибка".to_string())
                );
                verify_detail.push(verify_note.clone());
            }
        } else {
            verify_note = "VPN-профиль не подключён — сквозная проверка через VPN не выполнялась (локальный inbound отвечает).".to_string();
            verify_detail.push(verify_note.clone());
        }
    } else {
        verify_note = "Локальный mixed-порт не отвечает.".to_string();
        verify_detail.push(verify_note.clone());
        // Уточняем причину из состояния ядра.
        let le = { state.lock_inner().runtime.last_error.clone() };
        if let Some(e) = le {
            verify_detail.push(format!("Ошибка ядра: {}", util::truncate_chars(&e, 400)));
        }
    }
    let step5_status = if inbound_reachable && real_request_ok {
        DoctorStepStatus::Ok
    } else if inbound_reachable {
        DoctorStepStatus::Issue
    } else {
        DoctorStepStatus::Failed
    };
    let step5_before = format!(
        "Проверка localhost:{}; профиль: {}; TUN: {}",
        settings.mixed_port,
        if active_running { "подключён" } else { "не подключён" },
        if tun_active_now { "активен" } else { "выключен" }
    );
    let step5_after = if inbound_reachable && real_request_ok {
        format!("TCP: доступен; {verify_note}")
    } else {
        format!("TCP: {}; {verify_note}", if inbound_reachable { "доступен" } else { "недоступен" })
    };
    steps.push(step(
        "verify",
        "Проверка после фикса",
        step5_status,
        step5_before,
        step5_after,
        verify_detail.join("; "),
    ));

    // ===== Шаг 6. TUN-резерв =====
    let profile_exists = {
        let inner = state.lock_inner();
        inner.active_profile().is_some()
    };
    let tun_fallback_available =
        cfg!(windows) && is_admin && cores.sing_box.available && profile_exists;
    let mut tun_fallback_active = false;
    let mut step6_status = DoctorStepStatus::Skipped;
    let mut step6_before = String::new();
    let mut step6_after = String::new();
    let mut step6_detail = String::new();
    let want_tun = apply
        && options.allow_tun_fallback
        && settings.tun_fallback
        && !real_request_ok
        && !tun_active_now;
    if tun_active_now {
        step6_before = "TUN уже активен.".to_string();
        step6_after = "TUN-резерв не потребовался.".to_string();
    } else if !want_tun {
        step6_before = format!(
            "TUN-резерв: {}; {}",
            if tun_fallback_available { "доступен" } else { "недоступен" },
            if real_request_ok { "проверка через прокси прошла" } else if !apply { "режим только диагностики" } else { "не требуется" }
        );
        step6_after = "TUN-резерв не потребовался.".to_string();
        if !real_request_ok && apply && !options.allow_tun_fallback {
            step6_detail = "TUN-резерв не запрошен (allowTunFallback=false).".to_string();
        } else if !real_request_ok && apply && !settings.tun_fallback {
            step6_detail = "TUN-страховка отключена в настройках (tunFallback=false).".to_string();
        }
    } else if !cfg!(windows) {
        step6_before = "TUN-резерв недоступен вне Windows.".to_string();
        step6_after = "Пропущено.".to_string();
    } else if !is_admin {
        step6_status = DoctorStepStatus::Issue;
        step6_before = "TUN-резерв доступен только с правами администратора.".to_string();
        step6_after = "Для TUN-страховки нужен запуск приложения от администратора.".to_string();
        step6_detail = "Нажмите «Перезапустить от администратора» и повторите проверку.".to_string();
        tl(&mut tlog, "TUN-резерв невозможен: нет прав администратора");
    } else if !profile_exists {
        step6_before = "Нет активного VPN-профиля.".to_string();
        step6_after = "TUN-резерв без профиля не даст VPN-подключения — пропущено.".to_string();
    } else if !cores.sing_box.available {
        step6_status = DoctorStepStatus::Issue;
        step6_before = "sing-box.exe не найден.".to_string();
        step6_after = "TUN-резерв невозможен: нет ядра sing-box.".to_string();
    } else {
        // Пробуем поднять TUN и перепроверить.
        step6_before = "Прокси-проверка не прошла; пробуем TUN-резерв (нужны права администратора).".to_string();
        let old_tun = settings.tun_enabled;
        settings.tun_enabled = true;
        if let Err(e) = state.set_settings_raw(&settings) {
            tl(&mut tlog, &format!("Не удалось сохранить настройку TUN: {e}"));
        }
        tl(&mut tlog, "TUN-резерв: включаем TUN и перезапускаем ядро");
        let _ = state.stop_core_locked(false);
        let start_res = state.start_core_locked(true);
        let mut tun_test_ok = false;
        let mut tun_note = String::new();
        match &start_res {
            Ok(()) => {
                // При TUN системный прокси не нужен.
                let _ = system_proxy::restore(&state.data_dir);
                {
                    let mut inner = state.lock_inner();
                    inner.runtime.system_proxy_applied = false;
                }
                let reach2 = util::tcp_port_open("127.0.0.1", settings.mixed_port, 800);
                if reach2 {
                    let check = check_http_via_proxy(settings.mixed_port, &mut tlog);
                    if check.ok {
                        tun_test_ok = true;
                        real_request_ok = true;
                        tun_note = format!(
                            "TUN включён; проверочный HTTP-запрос через прокси прошёл ({} за {} мс).",
                            check.url, check.ms
                        );
                    } else {
                        tun_note = format!(
                            "TUN включён, но проверочный запрос не прошёл: {}",
                            check.error.unwrap_or_else(|| "неизвестная ошибка".to_string())
                        );
                    }
                } else {
                    tun_note = "TUN включён, но локальный mixed-порт не отвечает.".to_string();
                }
            }
            Err(e) => {
                tun_note = format!("Не удалось запустить ядро с TUN: {}", util::truncate_chars(e, 300));
            }
        }
        if tun_test_ok {
            tun_fallback_active = true;
            did_change = true;
            step6_status = DoctorStepStatus::Fixed;
            step6_after = tun_note.clone();
            step6_detail = format!("Трафик переведён на TUN; системный прокси отключён и прежние настройки восстановлены.");
        } else {
            // Откатываем TUN, чтобы не оставить пользователя без интернета.
            settings.tun_enabled = old_tun;
            let _ = state.set_settings_raw(&settings);
            let _ = state.stop_core_locked(false);
            let restored = state.start_core_locked(true);
            let mut detail = tun_note.clone();
            if let Err(e) = restored {
                detail.push_str(&format!("; возврат к обычному режиму не удался: {}", util::truncate_chars(&e, 200)));
            }
            step6_status = DoctorStepStatus::Failed;
            step6_after = format!("TUN-резерв не помог; настройки возвращены: {}", util::truncate_chars(&tun_note, 300));
            step6_detail = detail;
            tl(&mut tlog, &format!("TUN-резерв не помог: {}", util::truncate_chars(&tun_note, 300)));
        }
    }
    steps.push(step(
        "tun-fallback",
        "TUN-резерв",
        step6_status,
        step6_before,
        step6_after,
        step6_detail,
    ));

    // ===== Итоги =====
    let final_inbound = util::tcp_port_open("127.0.0.1", settings.mixed_port, 800);
    let inbound_reachable = final_inbound;
    let final_proxy: ProxySnapshot = if cfg!(windows) {
        system_proxy::current().unwrap_or_default()
    } else {
        ProxySnapshot::default()
    };
    let our_server = system_proxy::our_server(settings.mixed_port);
    let system_proxy_configured =
        cfg!(windows) && final_proxy.enabled() && final_proxy.proxy_server.as_deref() == Some(our_server.as_str());
    let fix_applied = steps.iter().any(|s| s.status == DoctorStepStatus::Fixed);
    let any_problem = steps.iter().any(|s| {
        matches!(
            s.status,
            DoctorStepStatus::Issue | DoctorStepStatus::Failed
        )
    });
    let verdict = if !apply {
        if any_problem {
            DoctorVerdict::Diagnosed
        } else if real_request_ok && inbound_reachable {
            DoctorVerdict::Ok
        } else {
            DoctorVerdict::Diagnosed
        }
    } else if real_request_ok && inbound_reachable {
        if fix_applied {
            DoctorVerdict::Fixed
        } else {
            DoctorVerdict::Ok
        }
    } else if inbound_reachable {
        DoctorVerdict::Partial
    } else {
        DoctorVerdict::Failed
    };
    let core_err_text = core_error
        .as_ref()
        .map(|e| util::truncate_chars(e, 400))
        .unwrap_or_default();
    let (title, summary) = match verdict {
        DoctorVerdict::Ok => {
            let summary = if tun_fallback_active || tun_active_now {
                "TUN и локальный прокси настроены, проверочный запрос через VPN прошёл.".to_string()
            } else if system_proxy_configured {
                "Системный прокси и локальный прокси настроены, проверочный запрос через VPN прошёл."
                    .to_string()
            } else if !settings.system_proxy {
                "Локальный прокси настроен, проверочный запрос через VPN прошёл. Системный прокси отключён настройками."
                    .to_string()
            } else {
                "Локальный прокси настроен, проверочный запрос через VPN прошёл.".to_string()
            };
            ("Всё работает".to_string(), summary)
        }
        DoctorVerdict::Fixed => (
            if tun_fallback_active {
                "Подключение восстановлено через TUN".to_string()
            } else {
                "Подключение восстановлено".to_string()
            },
            if tun_fallback_active {
                "Мастер исправил найденные проблемы и включил TUN-страховку; проверочный запрос через прокси прошёл.".to_string()
            } else {
                "Мастер исправил найденные проблемы; проверочный запрос через прокси прошёл.".to_string()
            },
        ),
        DoctorVerdict::Partial => {
            let reason = if !profile_exists {
                "Локальный прокси работает, системный прокси настроен. VPN-профиль не выбран, поэтому сквозная проверка через VPN не выполнялась — подключите профиль и повторите проверку.".to_string()
            } else if core_error.is_some() {
                format!(
                    "Не удалось запустить ядро с выбранным профилем: {core_err_text} Локальный inbound при этом работает; проверьте профиль и сервер."
                )
            } else {
                format!(
                    "Локальный прокси работает, но проверочный HTTP-запрос через VPN не прошёл: {}",
                    util::truncate_chars(&verify_note, 300)
                )
            };
            (format!("Прокси настроен, но VPN-проверка не прошла"), reason)
        }
        DoctorVerdict::Failed => (
            "Не удалось починить подключение".to_string(),
            format!(
                "Локальный прокси недоступен: {}{}",
                util::truncate_chars(&verify_note, 300),
                if core_err_text.is_empty() { String::new() } else { format!(" Ошибка ядра: {core_err_text}") }
            ),
        ),
        DoctorVerdict::Diagnosed => (
            if any_problem {
                "Диагностика завершена: найдены проблемы".to_string()
            } else {
                "Диагностика завершена".to_string()
            },
            if any_problem {
                format!(
                    "Найдено шагов с замечаниями: {}. Запустите мастера с починкой, чтобы исправить их.{}",
                    steps
                        .iter()
                        .filter(|s| matches!(s.status, DoctorStepStatus::Issue | DoctorStepStatus::Failed))
                        .map(|s| s.title.clone())
                        .collect::<Vec<_>>()
                        .join(", "),
                    if !real_request_ok {
                        " Сквозная проверка через прокси не прошла."
                    } else {
                        ""
                    }
                )
            } else {
                "Проблем не найдено; для сквозной проверки подключите профиль."
                    .to_string()
            },
        ),
    };
    let mut technical_log = tlog;
    tl(
        &mut technical_log,
        &format!(
            "Итог: verdict={:?}, fixApplied={fix_applied}, inboundReachable={inbound_reachable}, realRequestOk={real_request_ok}, tunFallbackActive={tun_fallback_active}, systemProxyConfigured={system_proxy_configured}, elapsed={} мс",
            verdict,
            started_at_to_elapsed(started_at)
        ),
    );
    let report = DoctorReport {
        id: uuid::Uuid::new_v4().to_string(),
        started_at,
        finished_at: now_ms(),
        verdict,
        title,
        summary,
        steps,
        fix_applied,
        system_proxy_configured,
        inbound_reachable,
        real_request_ok,
        tun_fallback_available,
        tun_fallback_active,
        technical_log,
    };
    state.set_doctor_report(report.clone());
    state.log(
        "info",
        &format!(
            "Мастер диагностики: {:?} — {}; исправления: {}, проверка через прокси: {}",
            report.verdict, report.title, report.fix_applied, report.real_request_ok
        ),
    );
    report
}

fn started_at_to_elapsed(started_at: u64) -> u64 {
    now_ms().saturating_sub(started_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_proxy_parsing() {
        assert_eq!(parse_local_proxy("http://127.0.0.1:8888"), Some(("127.0.0.1".into(), 8888)));
        assert_eq!(parse_local_proxy("localhost:8080"), Some(("localhost".into(), 8080)));
        assert_eq!(parse_local_proxy("socks5://127.0.0.1:1080/"), Some(("127.0.0.1".into(), 1080)));
        assert_eq!(parse_local_proxy("http://10.0.0.1:3128"), None);
        assert_eq!(parse_local_proxy("http://user:pass@127.0.0.1:3128"), Some(("127.0.0.1".into(), 3128)));
        assert_eq!(parse_local_proxy("not-a-proxy"), None);
    }

    #[test]
    fn masking_credentials() {
        assert_eq!(mask_proxy_value("http://user:pass@127.0.0.1:8888"), "***@127.0.0.1:8888");
        assert_eq!(mask_proxy_value("127.0.0.1:8888"), "127.0.0.1:8888");
    }
}
