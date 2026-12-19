//! Общие утилиты: атомарная запись, логи, время, base64, запуск команд с таймаутом.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::paths;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static LOG_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Время в миллисекундах Unix.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "YYYY-MM-DD HH:MM:SS" в UTC.
pub fn fmt_time(ms: u64) -> String {
    let secs = ms / 1000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Локальное время "YYYY-MM-DD HH:MM:SS" (как в логах sing-box/Xray). На не-Windows — UTC.
pub fn fmt_local_time(ms: u64) -> String {
    #[cfg(windows)]
    {
        let _ = ms;
        let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe {
            windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st);
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
    #[cfg(not(windows))]
    {
        fmt_time(ms)
    }
}

/// Разбор "YYYY-MM-DD HH:MM:SS" (или "YYYY/MM/DD HH:MM:SS") → секунды Unix. Нужен для сортировки логов.
pub fn parse_time_secs(s: &str) -> Option<i64> {
    // Ищем шаблон 19 символов: 4-2-2 2:2:2 (допускаем '/' в дате — формат Xray).
    let bytes = s.as_bytes();
    for i in 0..bytes.len().saturating_sub(18) {
        let c = &s[i..i + 19];
        let b = c.as_bytes();
        if (b[4] == b'-' || b[4] == b'/')
            && (b[7] == b'-' || b[7] == b'/')
            && (b[10] == b' ' || b[10] == b'T')
            && b[13] == b':'
            && b[16] == b':'
        {
            let num = |a: usize, b2: usize| c.get(a..b2).and_then(|x| x.parse::<i64>().ok());
            if let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) =
                (num(0, 4), num(5, 7), num(8, 10), num(11, 13), num(14, 16), num(17, 19))
            {
                return Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se);
            }
        }
    }
    None
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// ---------------------------------------------------------------------------
// Атомарная запись / JSON
// ---------------------------------------------------------------------------

pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("Не удалось сериализовать данные: {e}"))?;
    atomic_write(path, &text).map_err(|e| format!("Не удалось записать {}: {e}", path.display()))
}

pub fn write_text(path: &Path, text: &str) -> Result<(), String> {
    atomic_write(path, text.as_bytes()).map_err(|e| format!("Не удалось записать {}: {e}", path.display()))
}

/// Атомарная запись бинарных данных (обновление `.srs`-списков).
pub fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write(path, bytes).map_err(|e| format!("Не удалось записать {}: {e}", path.display()))
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

// ---------------------------------------------------------------------------
// Логи приложения
// ---------------------------------------------------------------------------

/// Дозапись в <data>/logs/app.log с простой ротацией (2 МБ). Секреты сюда не передавать.
pub fn app_log(data_dir: &Path, level: &str, message: &str) {
    let message = message.replace(['\r', '\n'], " ");
    let line = format!("[{}] [{}] {}\n", fmt_local_time(now_ms()), level, message);
    let _guard = LOG_LOCK.lock();
    let path = paths::app_log_path(data_dir);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 2 * 1024 * 1024 {
            let old = path.with_extension("log.1");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&path, &old);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
    #[cfg(debug_assertions)]
    {
        eprintln!("{}", line.trim_end());
    }
}

/// Последние `max_lines` строк файла (читаем хвост, не более max_bytes).
pub fn read_tail_lines(path: &Path, max_lines: usize, max_bytes: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes as u64);
    if start > 0 {
        let _ = f.seek(SeekFrom::Start(start));
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
    if start > 0 && !lines.is_empty() {
        // Первая строка может быть обрезана посередине.
        lines.remove(0);
    }
    if lines.len() > max_lines {
        lines.split_off(lines.len() - max_lines)
    } else {
        lines
    }
}

// ---------------------------------------------------------------------------
// Строки / base64 / id
// ---------------------------------------------------------------------------

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Декодирование base64 в любом варианте (standard/URL-safe, с паддингом и без).
pub fn b64_decode_any(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let normalized = cleaned.replace('-', "+").replace('_', "/");
    let trimmed = normalized.trim_end_matches('=');
    let pad = (4 - trimmed.len() % 4) % 4;
    let padded = format!("{}{}", trimmed, "=".repeat(pad));
    base64::engine::general_purpose::STANDARD.decode(padded).ok()
}

pub fn short_hash(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    let out = h.finalize();
    let mut hex = String::with_capacity(24);
    for b in out.iter().take(6) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn slugify(s: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if ch.is_ascii_alphabetic() || !ch.is_ascii() {
            // не-ASCII буквы транслитерируем как есть в нижнем регистре, если это буквы
            if ch.is_alphabetic() {
                for lower in ch.to_lowercase() {
                    if lower.is_alphanumeric() {
                        out.push(lower);
                        last_dash = false;
                    }
                }
            } else if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.chars().count() >= max_len {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

/// Простая проверка доменного имени (не URL, без пробелов).
pub fn is_domain_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.starts_with('.') || s.ends_with('.') {
        return false;
    }
    if s.contains("://") || s.contains('/') || s.contains(' ') || s.contains('*') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' || !c.is_ascii())
}

// ---------------------------------------------------------------------------
// Запуск внешних команд
// ---------------------------------------------------------------------------

pub struct CmdOutput {
    pub success: bool,
    pub timed_out: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn combined_tail(&self, max_lines: usize) -> String {
        let mut lines: Vec<&str> = Vec::new();
        lines.extend(self.stderr.lines());
        lines.extend(self.stdout.lines());
        let n = lines.len();
        if n > max_lines {
            lines = lines.split_off(n - max_lines);
        }
        lines.join("\n")
    }
}

fn spawn_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

/// Запуск команды без консольного окна, с таймаутом. stdout/stderr читаются в потоках (без дедлока пайпов).
pub fn run_cmd(program: &Path, args: &[&str], timeout: Duration) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn_no_window(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить {}: {e}", program.display()))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let read_pipe = |pipe: Option<std::process::ChildStdout>| -> String {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    };
    let read_err_pipe = |pipe: Option<std::process::ChildStderr>| -> String {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).to_string()
    };
    let h_out = std::thread::spawn(move || read_pipe(stdout_pipe));
    let h_err = std::thread::spawn(move || read_err_pipe(stderr_pipe));
    let start = Instant::now();
    let mut timed_out = false;
    let mut code: Option<i32> = None;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                code = st.code();
                break;
            }
            Ok(None) => {}
            Err(_) => break,
        }
        if start.elapsed() > timeout {
            timed_out = true;
            let _ = child.kill();
            if let Ok(st) = child.wait() {
                code = st.code();
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let stdout = h_out.join().unwrap_or_default();
    let stderr = h_err.join().unwrap_or_default();
    Ok(CmdOutput {
        success: !timed_out && code == Some(0),
        timed_out,
        code,
        stdout,
        stderr,
    })
}

/// Запуск с созданием фонового процесса без консоли (для ядер).
pub fn apply_no_window(cmd: &mut Command) {
    spawn_no_window(cmd);
}

// ---------------------------------------------------------------------------
// Сеть
// ---------------------------------------------------------------------------

/// IP-адрес сервера для установления соединения (IPv4 предпочтительнее).
///
/// В TUN-режиме DNS самой системы заворачивается в тот же туннель. Если
/// прокси-ядру для подключения к серверу нужно заново разрешить его доменное
/// имя, получается замкнутый круг: DNS идёт через прокси, а прокси не может
/// подключиться к серверу без DNS. Поэтому адрес сервера фиксируется до
/// запуска TUN. TLS SNI и Host при этом остаются доменными (их передаёт
/// профиль), меняется только адрес TCP-соединения.
pub fn resolve_server_ip(host: &str, port: u16) -> Option<std::net::IpAddr> {
    use std::net::ToSocketAddrs;

    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    let mut ipv6 = None;
    for addr in (host, port).to_socket_addrs().ok()? {
        let ip = addr.ip();
        if ip.is_ipv4() {
            return Some(ip);
        }
        if ipv6.is_none() {
            ipv6 = Some(ip);
        }
    }
    ipv6
}

/// TCP-подключение к host:port с таймаутом. Возвращает (успех, задержка в мс, ошибка).
pub fn tcp_connect(host: &str, port: u16, timeout: Duration) -> (bool, u64, Option<String>) {
    use std::net::{TcpStream, ToSocketAddrs};
    let start = Instant::now();
    let addrs = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(e) => return (false, start.elapsed().as_millis() as u64, Some(format!("DNS: {e}"))),
    };
    if addrs.is_empty() {
        return (
            false,
            start.elapsed().as_millis() as u64,
            Some("DNS не вернул адресов".to_string()),
        );
    }
    let mut last_err = String::new();
    for addr in addrs {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining.max(Duration::from_millis(50))) {
            Ok(_stream) => return (true, start.elapsed().as_millis() as u64, None),
            Err(e) => last_err = e.to_string(),
        }
    }
    (
        false,
        start.elapsed().as_millis() as u64,
        Some(if last_err.is_empty() {
            "таймаут".to_string()
        } else {
            last_err
        }),
    )
}

pub fn tcp_port_open(host: &str, port: u16, timeout_ms: u64) -> bool {
    tcp_connect(host, port, Duration::from_millis(timeout_ms)).0
}

/// Свободный локальный порт (bind 127.0.0.1:0), не пересекающийся с avoid.
pub fn find_free_port(avoid: &[u16]) -> Option<u16> {
    for _ in 0..50 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let port = listener.local_addr().ok()?.port();
        if !avoid.contains(&port) && port >= 1024 {
            return Some(port);
        }
    }
    None
}

pub fn port_busy(port: u16, allow_lan: bool) -> bool {
    let host = if allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    match std::net::TcpListener::bind((host, port)) {
        Ok(_) => false,
        Err(_) => true,
    }
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn os_name() -> String {
    if cfg!(windows) {
        "windows".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

pub fn sanitize_dns_server(s: &str) -> String {
    let t = s.trim();
    let t = t.strip_prefix("https://").unwrap_or(t);
    let t = t.strip_prefix("tls://").unwrap_or(t);
    let t = t.strip_prefix("udp://").unwrap_or(t);
    let t = t.strip_prefix("tcp://").unwrap_or(t);
    let t = t.split('/').next().unwrap_or(t);
    t.trim().to_string()
}
