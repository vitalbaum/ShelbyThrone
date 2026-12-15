//! Windows-специфичные вещи: таблица TCP, осиротевшие процессы ядер, повышение прав.
//! На не-Windows — безопасные заглушки.

use std::path::Path;

#[derive(Debug, Clone)]
pub struct TcpConn {
    pub remote_ip: String,
    pub remote_port: u16,
    pub pid: u32,
    pub state: u32,
}

#[derive(Debug, Clone)]
pub struct OwnedProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[cfg(windows)]
mod imp {
    use super::{OwnedProcess, TcpConn};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE,
    };

    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    /// Полный путь процесса по PID (через QueryFullProcessImageNameW).
    pub fn process_path(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return None;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(h);
            if ok != 0 && size > 0 {
                Some(String::from_utf16_lossy(&buf[..size as usize]))
            } else {
                None
            }
        }
    }

    pub fn terminate_pid(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 1) != 0;
            CloseHandle(h);
            ok
        }
    }

    fn snapshot_processes() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let name = from_wide(&pe.szExeFile);
                    if !name.is_empty() {
                        out.push((pe.th32ProcessID, name));
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    /// Уникальные запущенные процессы с полным путём к .exe (для «диспетчера задач»).
    pub fn running_processes() -> Vec<(String, Option<String>)> {
        let mut out: Vec<(String, Option<String>)> = Vec::new();
        for (pid, name) in snapshot_processes() {
            let Some(path) = process_path(pid) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower == "shelbythrone.exe"
                || lower == "sing-box.exe"
                || lower == "xray.exe"
                || lower == "system"
                || lower == "idle"
                || lower == "registry"
            {
                continue;
            }
            if out.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                continue;
            }
            out.push((name, Some(path)));
        }
        out.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        out
    }

    /// PID всех процессов с указанным именем exe (без пути).
    pub fn process_ids_named(name: &str) -> Vec<u32> {
        snapshot_processes()
            .into_iter()
            .filter(|(_, n)| n.eq_ignore_ascii_case(name))
            .map(|(pid, _)| pid)
            .collect()
    }

    fn normalize_path(p: &str) -> String {
        p.replace('/', "\\").to_lowercase()
    }

    fn path_in_dir(file: &str, dir: &str) -> bool {
        let f = normalize_path(file);
        let mut d = normalize_path(dir);
        if !d.ends_with('\\') {
            d.push('\\');
        }
        f.starts_with(&d)
    }

    /// Процессы sing-box.exe / xray.exe, запущенные из нашей папки cores (кроме защищённых PID).
    pub fn find_owned_core_processes(cores_dir: &Path, protect_pids: &[u32]) -> Vec<OwnedProcess> {
        let me = std::process::id();
        let dir = cores_dir.to_string_lossy().to_string();
        let dir_canon = std::fs::canonicalize(cores_dir)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| dir.clone());
        let mut out = Vec::new();
        for (pid, name) in snapshot_processes() {
            if pid == me || protect_pids.contains(&pid) {
                continue;
            }
            let lname = name.to_ascii_lowercase();
            if lname != "sing-box.exe" && lname != "xray.exe" {
                continue;
            }
            if let Some(path) = process_path(pid) {
                if path_in_dir(&path, &dir) || path_in_dir(&path, &dir_canon) {
                    out.push(OwnedProcess { pid, name, path });
                }
            }
        }
        out
    }

    /// Завершить найденные наши процессы ядер. Возвращает список завершённых "name (PID N)".
    pub fn kill_owned_core_processes(cores_dir: &Path, protect_pids: &[u32]) -> Vec<String> {
        let mut killed = Vec::new();
        for p in find_owned_core_processes(cores_dir, protect_pids) {
            if terminate_pid(p.pid) {
                killed.push(format!("{} (PID {})", p.name, p.pid));
            }
        }
        killed
    }

    #[repr(C)]
    struct Row4 {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        pid: u32,
    }

    #[repr(C)]
    struct Row6 {
        local_addr: [u8; 16],
        local_scope: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope: u32,
        remote_port: u32,
        state: u32,
        pid: u32,
    }

    fn read_table(af: u32, _row_size: usize) -> Vec<u8> {
        let mut size: u32 = 0;
        // Первый вызов — узнать необходимый размер буфера.
        let ret = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                5, /* TCP_TABLE_OWNER_PID_ALL */
                0,
            )
        };
        if ret != 122 /* ERROR_INSUFFICIENT_BUFFER */ || size == 0 {
            return Vec::new();
        }
        for _ in 0..3 {
            let mut aligned = vec![0u64; (size as usize + 7) / 8 + 1];
            let ret2 = unsafe {
                GetExtendedTcpTable(
                    aligned.as_mut_ptr() as *mut c_void,
                    &mut size,
                    0,
                    af,
                    5,
                    0,
                )
            };
            if ret2 == 0 {
                let bytes = unsafe {
                    std::slice::from_raw_parts(aligned.as_ptr() as *const u8, (size as usize).min(aligned.len() * 8))
                };
                return bytes.to_vec();
            }
            if ret2 != 122 {
                return Vec::new();
            }
        }
        Vec::new()
    }

    fn parse4(buf: &[u8]) -> Vec<TcpConn> {
        let mut out = Vec::new();
        if buf.len() < 4 {
            return out;
        }
        let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        for i in 0..n {
            let off = 4 + i * size_of::<Row4>();
            if off + size_of::<Row4>() > buf.len() {
                break;
            }
            let row: Row4 = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Row4) };
            if row.state != 5 /* ESTABLISHED */ && row.state != 3 /* SYN_SENT */ {
                continue;
            }
            let ip = std::net::Ipv4Addr::from(row.remote_addr.to_ne_bytes()).to_string();
            let port = u16::from_be((row.remote_port & 0xffff) as u16);
            if port == 0 || ip == "0.0.0.0" {
                continue;
            }
            out.push(TcpConn {
                remote_ip: ip,
                remote_port: port,
                pid: row.pid,
                state: row.state,
            });
        }
        out
    }

    fn parse6(buf: &[u8]) -> Vec<TcpConn> {
        let mut out = Vec::new();
        if buf.len() < 4 {
            return out;
        }
        let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        for i in 0..n {
            let off = 4 + i * size_of::<Row6>();
            if off + size_of::<Row6>() > buf.len() {
                break;
            }
            let row: Row6 = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Row6) };
            if row.state != 5 && row.state != 3 {
                continue;
            }
            let ip = std::net::Ipv6Addr::from(row.remote_addr).to_string();
            let port = u16::from_be((row.remote_port & 0xffff) as u16);
            if port == 0 || ip == "::" {
                continue;
            }
            out.push(TcpConn {
                remote_ip: ip,
                remote_port: port,
                pid: row.pid,
                state: row.state,
            });
        }
        out
    }

    /// Исходящие TCP-соединения (ESTABLISHED/SYN_SENT), IPv4 и IPv6.
    pub fn tcp_outbound_connections() -> Vec<TcpConn> {
        let mut out = Vec::new();
        let b4 = read_table(2 /* AF_INET */, size_of::<Row4>());
        out.extend(parse4(&b4));
        let b6 = read_table(23 /* AF_INET6 */, size_of::<Row6>());
        out.extend(parse6(&b6));
        out
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    use super::{OwnedProcess, TcpConn};
    use std::path::Path;

    pub fn process_path(_pid: u32) -> Option<String> {
        None
    }
    pub fn find_owned_core_processes(
        _cores_dir: &Path,
        _protect_pids: &[u32],
    ) -> Vec<OwnedProcess> {
        Vec::new()
    }
    pub fn kill_owned_core_processes(_cores_dir: &Path, _protect_pids: &[u32]) -> Vec<String> {
        Vec::new()
    }
    pub fn tcp_outbound_connections() -> Vec<TcpConn> {
        Vec::new()
    }
    pub fn running_processes() -> Vec<(String, Option<String>)> {
        Vec::new()
    }
    pub fn process_ids_named(_name: &str) -> Vec<u32> {
        Vec::new()
    }
    pub fn terminate_pid(_pid: u32) -> bool {
        false
    }
}

#[cfg(not(windows))]
pub use imp::*;

/// Запуск elevated-копии через ShellExecuteW("runas"). Возвращает Err с кодом ошибки.
#[cfg(windows)]
pub fn shell_execute_runas(exe: &Path, args: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide_os(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }
    fn wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let verb = wide_str("runas");
    let file = wide_os(exe);
    let params = wide_str(args);
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = rc as isize;
    if code > 32 {
        Ok(())
    } else {
        let hint = match code {
            5 => "запрос отклонён (отказано в доступе или отменён UAC)",
            2 => "файл не найден",
            3 => "путь не найден",
            _ => "не удалось запустить процесс",
        };
        Err(format!("Не удалось перезапустить приложение от имени администратора: {hint} (код {code})."))
    }
}

#[cfg(not(windows))]
pub fn shell_execute_runas(_exe: &Path, _args: &str) -> Result<(), String> {
    Err("Перезапуск с правами администратора поддерживается только в Windows.".to_string())
}

/// Вывод `ipconfig /displaydns` — кэш DNS Windows (для сопоставления IP → домен в сканере).
/// Запускается без консольного окна; при ошибке возвращается пустая строка.
#[cfg(windows)]
pub fn ipconfig_displaydns() -> String {
    let mut cmd = std::process::Command::new("ipconfig");
    cmd.arg("/displaydns");
    crate::util::apply_no_window(&mut cmd);
    match cmd.output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    }
}

#[cfg(not(windows))]
pub fn ipconfig_displaydns() -> String {
    String::new()
}
