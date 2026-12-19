//! Локальный SOCKS5-шлюз Discord.
//!
//! `discord-helper.exe` принимает SOCKS5 от собственной DLL, загруженной в
//! процессы Discord, и отправляет TCP/UDP через основной VPN-inbound sing-box.
//! Если VPN сейчас не поднят, шлюз использует обычное прямое соединение.
//! Он нужен только при включённой опции «Discord через VPN» и останавливается
//! при её выключении и при выходе из ShelbyThrone.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::models::Settings;
use crate::util;

/// Порты: (порт локального SOCKS5-шлюза, порт отдельного proxy-inbound ядра).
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

fn helper_processes(resources_dir: &Path) -> Vec<u32> {
    let expected = expected_helper_path(resources_dir);
    crate::win::process_ids_named("discord-helper.exe")
        .into_iter()
        .filter(|pid| *pid != std::process::id())
        .filter(|pid| {
            crate::win::process_path(*pid)
                .map(|p| normalized_process_path(&p) == expected)
                .unwrap_or(false)
        })
        .collect()
}

/// Остановить фоновый SOCKS5-шлюз по PID-файлу и дождаться его выхода.
pub fn stop_helper(data_dir: &Path, resources_dir: &Path) {
    if let Some(pid) = helper_pid(data_dir) {
        if process_is_our_helper(pid, resources_dir) {
            let _ = crate::win::terminate_pid(pid);
        }
    }
    // PID-файл мог остаться от другой копии. Добиваем только процесс,
    // запущенный из ресурсов именно этого экземпляра ShelbyThrone.
    for pid in helper_processes(resources_dir) {
        let _ = crate::win::terminate_pid(pid);
    }
    let deadline = Instant::now() + Duration::from_millis(2000);
    while !helper_processes(resources_dir).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(30));
    }
    let _ = fs::remove_file(pid_path(data_dir));
    let _ = fs::remove_file(args_path(data_dir));
}

/// Убрать старый автозапуск фонового помощника ShelbyThrone 1.1.4.
/// Начиная с 1.1.5 помощник живёт только пока открыт сам ShelbyThrone.
pub fn clear_autostart() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь ShelbyThrone: {e}"))?;
    crate::autostart::discord_helper_autostart(false, &exe)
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
) -> Result<u16, String> {
    let (helper_port, vpn_port) = ports(settings);
    let expected = format!("{helper_port} {vpn_port}");
    let old_args = fs::read_to_string(args_path(data_dir)).unwrap_or_default();
    if old_args.trim() != expected {
        stop_helper(data_dir, resources_dir);
        if !wait_port_closed(helper_port, Duration::from_millis(1500)) {
            return Err(format!(
                "Не удалось остановить старый SOCKS5-шлюз Discord на порту {helper_port}."
            ));
        }
    }
    if util::tcp_port_open("127.0.0.1", helper_port, 200) {
        return Ok(helper_port);
    }
    let relay = resources_dir.join("cores").join("discord-helper.exe");
    if !relay.is_file() {
        return Err("не найден discord-helper.exe для локального шлюза Discord.".to_string());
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
    let child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить локальный шлюз Discord: {e}"))?;
    let pid = child.id();
    let _ = fs::write(pid_path(data_dir), pid.to_string());
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        if util::tcp_port_open("127.0.0.1", helper_port, 100) {
            let _ = fs::write(args_path(data_dir), expected.as_bytes());
            return Ok(helper_port);
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    let tail = fs::read_to_string(&log_path)
        .map(|s| {
            s.lines()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    Err(format!(
        "Шлюз Discord не открыл порт {helper_port} за 2.5 с.{}",
        if tail.trim().is_empty() {
            String::new()
        } else {
            format!("\n{tail}")
        }
    ))
}

/// Поднять/обновить локальный SOCKS5-шлюз и вернуть его порт.
pub fn ensure(settings: &Settings, data_dir: &Path, resources_dir: &Path) -> Result<u16, String> {
    let port = ensure_helper_process(settings, data_dir, resources_dir)?;
    Ok(port)
}

/// Полностью убрать локальный SOCKS5-шлюз и его старый автозапуск.
pub fn disable(data_dir: &Path, resources_dir: &Path) -> Result<String, String> {
    stop_helper(data_dir, resources_dir);
    let mut errors = Vec::new();
    if let Err(e) = clear_autostart() {
        errors.push(e);
    }
    if !helper_processes(resources_dir).is_empty() {
        errors.push("локальный шлюз Discord всё ещё запущен".to_string());
    }
    let msg = "локальный шлюз Discord остановлен".to_string();
    log(data_dir, &msg);
    if errors.is_empty() {
        Ok(msg)
    } else {
        Err(format!("{}; {}", msg, util::truncate_chars(&errors.join("; "), 700)))
    }
}

fn log(data_dir: &Path, msg: &str) {
    util::app_log(data_dir, "info", &format!("Discord-шлюз: {msg}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Settings;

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
}
