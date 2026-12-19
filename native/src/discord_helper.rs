//! Встроенный помощник для голоса Discord.
//!
//! Discord Electron (обычный Stable/PTB/Canary) загружает `DWrite.dll` из своей
//! папки. Мы кладём туда force-proxy и настраиваем его на локальный SOCKS5
//! `discord-helper.exe`. Помощник не использует TUN и не меняет системный прокси.
//! Discord Phoenix (включая Sunbird) намеренно не затрагивается: для него нужен
//! отдельный механизм, который появится после официального релиза Phoenix.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::models::Settings;
use crate::util;

const DW_BYTES: &[u8] = include_bytes!("../assets/discord-proxy/DWrite.dll");
const FP_BYTES: &[u8] = include_bytes!("../assets/discord-proxy/force-proxy.dll");

pub struct InstallReport {
    pub folders: usize,
    pub installed: usize,
    pub errors: Vec<String>,
}

/// Порты: (порт SOCKS-помощника Discord, порт отдельного proxy-inbound в основном ядре).
pub fn ports(settings: &Settings) -> (u16, u16) {
    let mut base = 20810u16;
    loop {
        if base <= 65533
            && base != settings.mixed_port
            && base != settings.clash_port
            && base + 1 != settings.mixed_port
            && base + 1 != settings.clash_port
        {
            return (base, base + 1);
        }
        if base > 65533 {
            return (20810, 20811);
        }
        base = base.saturating_add(2);
    }
}

fn has_electron_exe(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let name = e.file_name().to_string_lossy().to_lowercase();
        matches!(name.as_str(), "discord.exe" | "discordptb.exe" | "discordcanary.exe")
    })
}

/// Папки `app` / `app-*` обычного Discord (Electron). Sunbird/Phoenix пропускаем:
/// у них `app` с другим клиентом, а новый Phoenix не грузит локальные DLL.
pub fn discord_dirs() -> Vec<PathBuf> {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(local) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let root_name = entry.file_name().to_string_lossy().to_lowercase();
        if !root_name.starts_with("discord") {
            continue;
        }
        let root = entry.path();
        if !root.is_dir() {
            continue;
        }
        // Sunbird/Phoenix installs live under DiscordPhoenix (or a custom root with
        // Phoenix markers). They must not receive Electron proxy files.
        if root_name.contains("phoenix") {
            continue;
        }
        let Ok(subs) = fs::read_dir(&root) else {
            continue;
        };
        for sub in subs.flatten() {
            let p = sub.path();
            if !p.is_dir() {
                continue;
            }
            let name = sub.file_name().to_string_lossy().to_lowercase();
            if !(name == "app" || name.starts_with("app-")) {
                continue;
            }
            // Sunbird/Phoenix: отдельный app-каталог или характерные файлы.
            if p.join("DiscordPhoenixSetup.exe").is_file()
                || (p.join("DiscordHook.dll").is_file() && p.join("discord_media_core.dll").is_file())
            {
                continue;
            }
            if has_electron_exe(&p) {
                out.push(p);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<bool, String> {
    if let Ok(old) = fs::read(path) {
        if old == bytes {
            return Ok(false);
        }
    }
    util::atomic_write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(true)
}

fn proxy_txt(port: u16) -> String {
    format!("SOCKS5_PROXY_ADDRESS=127.0.0.1\nSOCKS5_PROXY_PORT={port}\n")
}

/// Нужно ли поднимать локальный SOCKS-помощник. Пока droute внедрён в
/// Discord, помощник обязан существовать независимо от тумблера и от того,
/// открыто ли окно ShelbyThrone: иначе Weave получит `connection refused`
/// на 127.0.0.1:20810. При выключенном VPN помощник сам пускает трафик
/// напрямую, поэтому дружит с роутерным VPN и другими способами выхода.
pub fn helper_required(setting_enabled: bool, droute_installed: bool) -> bool {
    setting_enabled || droute_installed
}

/// Установить/обновить force-proxy и proxy.txt в папки обычного Discord.
pub fn install(settings: &Settings) -> InstallReport {
    let port = ports(settings).0;
    let dirs = discord_dirs();
    let mut report = InstallReport {
        folders: dirs.len(),
        installed: 0,
        errors: Vec::new(),
    };
    for dir in dirs {
        let mut ok = true;
        if let Err(e) = write_if_changed(&dir.join("DWrite.dll"), DW_BYTES) {
            report.errors.push(format!("{}: DWrite.dll: {e}", dir.display()));
            ok = false;
        }
        if let Err(e) = write_if_changed(&dir.join("force-proxy.dll"), FP_BYTES) {
            report.errors.push(format!("{}: force-proxy.dll: {e}", dir.display()));
            ok = false;
        }
        if let Err(e) = write_if_changed(&dir.join("proxy.txt"), proxy_txt(port).as_bytes()) {
            report.errors.push(format!("{}: proxy.txt: {e}", dir.display()));
            ok = false;
        }
        if ok {
            report.installed += 1;
        }
    }
    report
}

/// Удалить установленные помощником файлы Electron-Discord.
pub fn uninstall() -> InstallReport {
    let dirs = discord_dirs();
    let mut report = InstallReport {
        folders: dirs.len(),
        installed: 0,
        errors: Vec::new(),
    };
    for dir in dirs {
        let mut ok = true;
        for name in ["DWrite.dll", "force-proxy.dll", "proxy.txt"] {
            let p = dir.join(name);
            if !p.exists() {
                continue;
            }
            if name == "proxy.txt" {
                if let Ok(txt) = fs::read_to_string(&p) {
                    if !txt.contains("SOCKS5_PROXY_ADDRESS=127.0.0.1") {
                        continue;
                    }
                }
            } else if name == "DWrite.dll" {
                if let Ok(old) = fs::read(&p) {
                    if old != DW_BYTES {
                        continue;
                    }
                }
            } else if name == "force-proxy.dll" {
                if let Ok(old) = fs::read(&p) {
                    if old != FP_BYTES {
                        continue;
                    }
                }
            }
            if let Err(e) = fs::remove_file(&p) {
                report.errors.push(format!("{}: {name}: {e}", dir.display()));
                ok = false;
            }
        }
        if ok {
            report.installed += 1;
        }
    }
    report
}

fn pid_path(data_dir: &Path) -> PathBuf {
    data_dir.join("discord-helper.pid")
}

fn args_path(data_dir: &Path) -> PathBuf {
    data_dir.join("discord-helper.args")
}

fn helper_pid(data_dir: &Path) -> Option<u32> {
    fs::read_to_string(pid_path(data_dir))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn normalized_process_path(path: &str) -> String {
    path.replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .to_lowercase()
}

fn expected_helper_path(resources_dir: &Path) -> String {
    let expected = resources_dir.join("cores").join("discord-helper.exe");
    let expected = expected.canonicalize().unwrap_or(expected);
    normalized_process_path(&expected.to_string_lossy())
}

fn process_is_our_helper(pid: u32, resources_dir: &Path) -> bool {
    let expected = expected_helper_path(resources_dir);
    crate::win::process_path(pid)
        .map(|p| normalized_process_path(&p) == expected)
        .unwrap_or(false)
}

/// Остановить фоновый SOCKS-помощник по PID-файлу.
pub fn stop_helper(data_dir: &Path, resources_dir: &Path) {
    if let Some(pid) = helper_pid(data_dir) {
        if process_is_our_helper(pid, resources_dir) {
            let _ = crate::win::terminate_pid(pid);
        }
    }
    // PID-файл мог быть уже удалён. Добиваем только процесс, запущенный из
    // ресурсов именно этого экземпляра ShelbyThrone (не из соседней копии).
    let expected = expected_helper_path(resources_dir);
    for pid in crate::win::process_ids_named("discord-helper.exe") {
        if pid != std::process::id()
            && crate::win::process_path(pid)
                .map(|p| normalized_process_path(&p) == expected)
                .unwrap_or(false)
        {
            let _ = crate::win::terminate_pid(pid);
        }
    }
    let _ = fs::remove_file(pid_path(data_dir));
    let _ = fs::remove_file(args_path(data_dir));
}

/// Убрать помощники, оставшиеся от аварийно завершившейся копии приложения.
/// Вызывается только когда других экземпляров ShelbyThrone уже нет.
pub fn kill_orphan_helpers() -> usize {
    let mut killed = 0usize;
    let me = std::process::id();
    for pid in crate::win::process_ids_named("discord-helper.exe") {
        if pid == me {
            continue;
        }
        let Some(path) = crate::win::process_path(pid) else {
            continue;
        };
        let lower = path.replace('/', "\\").to_lowercase();
        if lower.contains("\\shelbythrone") && lower.ends_with("\\cores\\discord-helper.exe") {
            if crate::win::terminate_pid(pid) {
                killed += 1;
            }
        }
    }
    killed
}

fn wait_port_closed(port: u16, limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if !util::tcp_port_open("127.0.0.1", port, 80) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    !util::tcp_port_open("127.0.0.1", port, 80)
}

fn ensure_helper_process(
    settings: &Settings,
    data_dir: &Path,
    resources_dir: &Path,
) -> Result<(), String> {
    let (helper_port, vpn_port) = ports(settings);
    let expected = format!("{helper_port} {vpn_port}");
    let old_args = fs::read_to_string(args_path(data_dir)).unwrap_or_default();
    if old_args.trim() != expected {
        stop_helper(data_dir, resources_dir);
        if !wait_port_closed(helper_port, Duration::from_millis(1500)) {
            return Err(format!(
                "Не удалось остановить старый SOCKS-помощник Discord на порту {helper_port}."
            ));
        }
    }
    if util::tcp_port_open("127.0.0.1", helper_port, 200) {
        return Ok(());
    }
    let relay = resources_dir.join("cores").join("discord-helper.exe");
    if !relay.is_file() {
        return Err("discord-helper.exe не найден для помощника Discord.".to_string());
    }
    let runtime = data_dir.join("runtime");
    let _ = fs::create_dir_all(&runtime);
    let log_dir = data_dir.join("logs");
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("discord-helper.log");
    let mut cmd = Command::new(&relay);
    cmd.arg("--listen")
        .arg(helper_port.to_string())
        .arg("--vpn")
        .arg(vpn_port.to_string())
        .arg("--log")
        .arg(&log_path)
        .current_dir(&runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    util::apply_no_window(&mut cmd);
    let child = cmd.spawn().map_err(|e| format!("Не удалось запустить помощник Discord: {e}"))?;
    let pid = child.id();
    let _ = fs::write(pid_path(data_dir), pid.to_string());
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        if util::tcp_port_open("127.0.0.1", helper_port, 100) {
            let _ = fs::write(args_path(data_dir), expected.as_bytes());
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let tail = fs::read_to_string(&log_path)
        .map(|s| s.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"))
        .unwrap_or_default();
    Err(format!(
        "Помощник Discord не открыл порт {helper_port} за 2.5 с.{}",
        if tail.trim().is_empty() { String::new() } else { format!("\n{tail}") }
    ))
}

/// Убрать файлы старого force-proxy, оставшиеся от ShelbyThrone 1.0.
pub fn cleanup_legacy() -> usize {
    uninstall().installed
}

/// Запустить локальный SOCKS-шлюз, через который droute отправляет Discord.
/// Сами файлы Discord теперь меняет только droute (см. `discord_droute`).
pub fn ensure(settings: &Settings, data_dir: &Path, resources_dir: &Path) -> Result<String, String> {
    if let Ok(exe) = std::env::current_exe() {
        let _ = crate::autostart::discord_helper_autostart(true, &exe);
    }
    ensure_helper_process(settings, data_dir, resources_dir)?;
    let msg = "SOCKS-шлюз для droute запущен".to_string();
    self::log(data_dir, &msg);
    Ok(msg)
}

/// Выключить локальный SOCKS-шлюз и убрать старые файлы force-proxy.
pub fn disable(data_dir: &Path, _resources_dir: &Path) -> String {
    stop_helper(data_dir, _resources_dir);
    if let Ok(exe) = std::env::current_exe() {
        let _ = crate::autostart::discord_helper_autostart(false, &exe);
    }
    let report = uninstall();
    let mut parts = vec![format!("старые файлы Discord: очищено папок {}", report.installed)];
    if !report.errors.is_empty() {
        parts.push(format!(
            "не удалось удалить (закройте Discord): {}",
            report.errors.iter().take(3).cloned().collect::<Vec<_>>().join("; ")
        ));
    }
    let msg = parts.join("; ");
    self::log(data_dir, &msg);
    msg
}

fn log(data_dir: &Path, msg: &str) {
    util::app_log(data_dir, "info", &format!("Помощник Discord: {msg}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_do_not_collide_with_main_ports() {
        let mut s = Settings::default();
        s.mixed_port = 20810;
        s.clash_port = 20811;
        let (helper, vpn) = ports(&s);
        assert!(helper != 20810 && helper != 20811);
        assert!(vpn != 20810 && vpn != 20811);
        assert_eq!(vpn, helper + 1);
    }

    #[test]
    fn helper_stays_required_while_droute_is_installed() {
        // Тумблер выключен, но droute ещё не снят (например, Discord был
        // открыт при выключении): помощник должен работать, иначе Discord
        // останется с прокси на закрытый порт.
        assert!(helper_required(false, true));
        // Обычный включённый режим.
        assert!(helper_required(true, true));
        assert!(helper_required(true, false));
        // Интеграции нет — держать фоновый порт незачем.
        assert!(!helper_required(false, false));
    }
}
