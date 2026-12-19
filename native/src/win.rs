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

/// Запущенная программа для «Диспетчера задач» в разделе «Правила → Приложения».
/// Одна строка на имя exe: несколько копий одного приложения объединяются.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub name: String,
    pub path: String,
    /// Заголовок видимого окна (если оно есть) — помогает узнать программу без пути.
    pub title: String,
    pub instances: u32,
}

#[cfg(windows)]
mod imp {
    use super::{OwnedProcess, RunningProcess, TcpConn};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::NetworkManagement::IpHelper::GetExtendedTcpTable;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible,
    };

    #[repr(C)]
    struct FixedFileInfoHead {
        signature: u32,
        struct_version: u32,
        file_version_ms: u32,
        file_version_ls: u32,
    }

    /// Версия из PE-ресурса VERSIONINFO в виде `major.minor.build.revision`.
    /// Нужна droute для каталогов `phoenix-<версия>`: у Sunbird такой каталог
    /// может называться просто `app`, и мы подбираем настоящее имя версии.
    pub fn file_version(path: &Path) -> Option<String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let mut handle = 0u32;
            let size = GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle);
            if size == 0 {
                return None;
            }
            let mut data = vec![0u8; size as usize];
            if GetFileVersionInfoW(wide.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
                return None;
            }
            let root: Vec<u16> = "\\".encode_utf16().chain(std::iter::once(0)).collect();
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let mut len = 0u32;
            if VerQueryValueW(data.as_ptr().cast(), root.as_ptr(), &mut ptr, &mut len) == 0
                || ptr.is_null()
                || len < size_of::<FixedFileInfoHead>() as u32
            {
                return None;
            }
            let info = std::ptr::read_unaligned(ptr.cast::<FixedFileInfoHead>());
            if info.signature != 0xFEEF_04BD {
                return None;
            }
            Some(format!(
                "{}.{}.{}.{}",
                (info.file_version_ms >> 16) & 0xffff,
                info.file_version_ms & 0xffff,
                (info.file_version_ls >> 16) & 0xffff,
                info.file_version_ls & 0xffff
            ))
        }
    }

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

    unsafe extern "system" fn enum_window_title(
        hwnd: windows_sys::Win32::Foundation::HWND,
        lparam: windows_sys::Win32::Foundation::LPARAM,
    ) -> windows_sys::Win32::Foundation::BOOL {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let written = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if written <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&buf[..written as usize])
            .trim()
            .to_string();
        if title.is_empty() {
            return 1;
        }
        let titles = &mut *(lparam as *mut HashMap<u32, String>);
        // У процесса может быть несколько видимых окон. Для карточки выбираем
        // самое информативное название, а не первый попавшийся служебный диалог.
        if titles.get(&pid).map_or(true, |old| title.chars().count() > old.chars().count()) {
            titles.insert(pid, title);
        }
        1
    }

    fn visible_window_titles() -> HashMap<u32, String> {
        let mut titles: HashMap<u32, String> = HashMap::new();
        unsafe {
            EnumWindows(
                Some(enum_window_title),
                &mut titles as *mut HashMap<u32, String> as isize,
            );
        }
        titles
    }

    fn collect_running_processes<F>(
        snapshot: Vec<(u32, String)>,
        titles: &HashMap<u32, String>,
        mut path_of: F,
    ) -> Vec<RunningProcess>
    where
        F: FnMut(u32) -> Option<String>,
    {
        let mut grouped: HashMap<String, RunningProcess> = HashMap::new();
        for (pid, name) in snapshot {
            let lower = name.to_ascii_lowercase();
            // Собственные ядра и помощники не должны попадать в пользовательский
            // список приложений: их маршрут задаёт сам ShelbyThrone.
            if matches!(
                lower.as_str(),
                "shelbythrone.exe"
                    | "shelbythrone-updater.exe"
                    | "discord-helper.exe"
                    | "sing-box.exe"
                    | "xray.exe"
                    | "droute.exe"
                    | "system"
                    | "idle"
                    | "registry"
                    | "memcompression"
                    | "secure system"
            ) {
                continue;
            }
            let Some(path) = path_of(pid) else {
                continue;
            };
            if path.trim().is_empty() {
                continue;
            }
            let title = titles.get(&pid).cloned().unwrap_or_default();
            if let Some(existing) = grouped.get_mut(&lower) {
                existing.instances = existing.instances.saturating_add(1);
                if existing.title.is_empty() && !title.is_empty() {
                    existing.title = title;
                }
            } else {
                grouped.insert(
                    lower,
                    RunningProcess {
                        name,
                        path,
                        title,
                        instances: 1,
                    },
                );
            }
        }
        let mut out: Vec<RunningProcess> = grouped.into_values().collect();
        out.sort_by(|a, b| {
            // Программы с видимыми окнами — наверху, затем фоновые процессы.
            // Внутри группы — по понятному названию, а не по имени exe.
            let a_name = if a.title.is_empty() { &a.name } else { &a.title };
            let b_name = if b.title.is_empty() { &b.name } else { &b.title };
            a.title
                .is_empty()
                .cmp(&b.title.is_empty())
                .then_with(|| a_name.to_lowercase().cmp(&b_name.to_lowercase()))
        });
        out
    }

    /// Запущенные программы для «Диспетчера задач»: по одной строке на exe.
    /// Дубликаты одного приложения объединяются, в строке сохраняется число копий.
    pub fn running_processes() -> Vec<RunningProcess> {
        let titles = visible_window_titles();
        collect_running_processes(snapshot_processes(), &titles, process_path)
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

    /// Дождаться выхода старого процесса после подтверждения UAC. Нужно, чтобы
    /// новый экземпляр не столкнулся с ещё работающими ядром и системным прокси.
    pub fn wait_for_process_exit(pid: u32, timeout: std::time::Duration) -> bool {
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            // Процесса уже нет либо доступ к нему не получен. В обоих случаях
            // ждать бессмысленно — новый экземпляр продолжит запуск сам.
            return true;
        }
        let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
        let result = unsafe { WaitForSingleObject(handle, millis) };
        unsafe { CloseHandle(handle) };
        result == WAIT_OBJECT_0
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn task_manager_groups_copies_and_keeps_window_titles() {
            let snapshot = vec![
                (10, "Discord.exe".to_string()),
                (11, "discord.exe".to_string()),
                (12, "notepad.exe".to_string()),
                (13, "sing-box.exe".to_string()),
                (14, "protected.exe".to_string()),
            ];
            let titles = HashMap::from([
                (10, "Discord".to_string()),
                (11, "Discord — личные сообщения".to_string()),
            ]);
            let processes = collect_running_processes(snapshot, &titles, |pid| {
                (pid != 14).then(|| format!("C:\\Apps\\{pid}.exe"))
            });
            assert_eq!(processes.len(), 2);
            let discord = processes
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case("discord.exe"))
                .unwrap();
            assert_eq!(discord.instances, 2);
            assert!(discord.title.starts_with("Discord"));
            assert!(!processes.iter().any(|p| p.name == "sing-box.exe"));
            // Программа с видимым окном должна быть выше фоновой.
            assert_eq!(processes[0].name, "Discord.exe");
        }

        #[test]
        fn task_manager_deduplicates_case_insensitively() {
            let snapshot = vec![
                (20, "Game.exe".to_string()),
                (21, "GAME.EXE".to_string()),
            ];
            let processes = collect_running_processes(snapshot, &HashMap::new(), |_| {
                Some("C:\\Game\\game.exe".to_string())
            });
            assert_eq!(processes.len(), 1);
            assert_eq!(processes[0].instances, 2);
            assert!(processes[0].title.is_empty());
        }

        #[test]
        fn live_task_manager_lists_real_programs() {
            let processes = running_processes();
            assert!(!processes.is_empty(), "в Windows должна найтись хотя бы одна программа");
            assert!(processes.iter().all(|p| !p.name.is_empty() && !p.path.is_empty()));
            assert!(processes.iter().all(|p| !p.name.eq_ignore_ascii_case("shelbythrone.exe")));
            assert!(processes.iter().all(|p| p.instances >= 1));
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    use super::{OwnedProcess, RunningProcess, TcpConn};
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
    pub fn running_processes() -> Vec<RunningProcess> {
        Vec::new()
    }
    pub fn process_ids_named(_name: &str) -> Vec<u32> {
        Vec::new()
    }
    pub fn terminate_pid(_pid: u32) -> bool {
        false
    }
    pub fn file_version(_path: &Path) -> Option<String> {
        None
    }
    pub fn wait_for_process_exit(_pid: u32, _timeout: std::time::Duration) -> bool {
        true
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
