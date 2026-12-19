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
    pub instances: u32,
}

/// Один процесс с полным путём. Нужен для поиска любых исполняемых файлов
/// Discord, в том числе переименованных и установленных вне LocalAppData.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[cfg(windows)]
mod imp {
    use super::{OwnedProcess, ProcessEntry, RunningProcess, TcpConn};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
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

    #[repr(C)]
    struct FixedFileInfoHead {
        signature: u32,
        struct_version: u32,
        file_version_ms: u32,
        file_version_ls: u32,
    }

    /// Версия из PE-ресурса VERSIONINFO в виде `major.minor.build.revision`.
    /// Версия из PE-ресурса VERSIONINFO; полезна для диагностики установленных
    /// клиентов Discord.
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

    fn collect_running_processes<F>(
        snapshot: Vec<(u32, String)>,
        mut path_of: F,
    ) -> Vec<RunningProcess>
    where
        F: FnMut(u32) -> Option<String>,
    {
        let mut grouped: HashMap<String, RunningProcess> = HashMap::new();
        for (pid, name) in snapshot {
            let lower = name.to_ascii_lowercase();
            // Только настоящие исполняемые файлы. Псевдопроцессы вроде System
            // и Idle не являются .exe и не должны попадаться среди приложений.
            if !lower.ends_with(".exe") {
                continue;
            }
            // Собственные ядра и помощники не должны попадать в пользовательский
            // список приложений: их маршрут задаёт сам ShelbyThrone.
            if matches!(
                lower.as_str(),
                "shelbythrone.exe"
                    | "shelbythrone-updater.exe"
                    | "discord-helper.exe"
                    | "sing-box.exe"
                    | "xray.exe"
                    | "system"
            ) {
                continue;
            }
            let Some(path) = path_of(pid) else {
                continue;
            };
            if path.trim().is_empty() {
                continue;
            }
            if let Some(existing) = grouped.get_mut(&lower) {
                existing.instances = existing.instances.saturating_add(1);
            } else {
                grouped.insert(
                    lower,
                    RunningProcess {
                        name,
                        path,
                        instances: 1,
                    },
                );
            }
        }
        let mut out: Vec<RunningProcess> = grouped.into_values().collect();
        // Только имена исполняемых файлов, без заголовков окон и без
        // эвристического деления на «главные» и фоновые процессы.
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        out
    }

    /// Запущенные программы для «Диспетчера задач»: по одной строке на exe.
    /// Дубликаты одного приложения объединяются, в строке сохраняется число копий.
    pub fn running_processes() -> Vec<RunningProcess> {
        collect_running_processes(snapshot_processes(), process_path)
    }

    pub fn process_entries() -> Vec<ProcessEntry> {
        snapshot_processes()
            .into_iter()
            .filter_map(|(pid, name)| {
                let path = process_path(pid)?;
                Some(ProcessEntry { pid, name, path })
            })
            .collect()
    }

    /// Top-level visible windows in Z order. The window owner is a better
    /// hint for the client the user actually uses than every installed
    /// Discord variant.
    pub fn visible_window_pids() -> Vec<u32> {
        use windows_sys::Win32::Foundation::{HWND, LPARAM};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible,
        };
        unsafe extern "system" fn collect(hwnd: HWND, lparam: LPARAM) -> i32 {
            unsafe {
                if IsWindowVisible(hwnd) == 0 || GetWindowTextLengthW(hwnd) == 0 {
                    return 1;
                }
                let mut pid = 0u32;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid != 0 {
                    let pids = &mut *(lparam as *mut Vec<u32>);
                    pids.push(pid);
                }
            }
            1
        }
        let mut pids: Vec<u32> = Vec::new();
        unsafe {
            EnumWindows(Some(collect), &mut pids as *mut Vec<u32> as LPARAM);
        }
        pids
    }

    /// PID окна, которое пользователь действительно держал активным.
    /// `visible_window_pids()` перечисляет окна в Z-порядке, но не говорит,
    /// какое из нескольких клиентов Discord было в фокусе — этого мало для
    /// надёжного выбора при перезапуске.
    pub fn foreground_window_pid() -> Option<u32> {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowThreadProcessId,
        };
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        (pid != 0).then_some(pid)
    }

    /// Полный путь загруженного в процесс модуля с указанным именем.
    /// Нужен, чтобы отличить Sunbird (загружает свой `phoenix.dll` в обычный
    /// процесс Discord Phoenix) от оригинального Phoenix.
    pub fn module_path(pid: u32, module_name: &str) -> Option<PathBuf> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
            TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        };
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut me: MODULEENTRY32W = std::mem::zeroed();
            me.dwSize = size_of::<MODULEENTRY32W>() as u32;
            let mut found = None;
            if Module32FirstW(snap, &mut me) != 0 {
                loop {
                    let name = from_wide(&me.szModule);
                    if name.eq_ignore_ascii_case(module_name) {
                        let path = from_wide(&me.szExePath);
                        if !path.is_empty() {
                            found = Some(PathBuf::from(path));
                        }
                        break;
                    }
                    if Module32NextW(snap, &mut me) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }

    /// Загружен ли модуль с таким именем в указанный процесс.
    pub fn is_module_loaded(pid: u32, module_name: &str) -> bool {
        module_path(pid, module_name).is_some()
    }

    /// Загрузить DLL в уже запущенный процесс через CreateRemoteThread(LoadLibraryW).
    pub fn inject_dll(pid: u32, dll: &Path) -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows_sys::Win32::System::Memory::{
            VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
        };
        use windows_sys::Win32::System::Threading::{
            CreateRemoteThread, GetExitCodeThread, OpenProcess, WaitForSingleObject,
            PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
            PROCESS_VM_WRITE,
        };

        if !dll.is_file() {
            return Err(format!("не найден {}", dll.display()));
        }
        unsafe {
            let wide: Vec<u16> = dll
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let bytes = wide.len() * 2;
            let process = OpenProcess(
                PROCESS_CREATE_THREAD
                    | PROCESS_VM_OPERATION
                    | PROCESS_VM_WRITE
                    | PROCESS_QUERY_INFORMATION,
                0,
                pid,
            );
            if process.is_null() {
                let e = std::io::Error::last_os_error();
                return Err(format!("OpenProcess({pid}): {e}"));
            }
            let remote = VirtualAllocEx(
                process,
                ptr::null(),
                bytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            if remote.is_null() {
                let e = std::io::Error::last_os_error();
                CloseHandle(process);
                return Err(format!("VirtualAllocEx({pid}): {e}"));
            }
            let mut written = 0usize;
            let ok = WriteProcessMemory(
                process,
                remote,
                wide.as_ptr().cast(),
                bytes,
                &mut written,
            );
            if ok == 0 || written != bytes {
                let e = std::io::Error::last_os_error();
                VirtualFreeEx(process, remote, 0, MEM_RELEASE);
                CloseHandle(process);
                return Err(format!("WriteProcessMemory({pid}): {e}"));
            }
            let kernel = "kernel32.dll"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>();
            let kmod = GetModuleHandleW(kernel.as_ptr());
            let proc = GetProcAddress(kmod, b"LoadLibraryW\0".as_ptr());
            let Some(proc) = proc else {
                VirtualFreeEx(process, remote, 0, MEM_RELEASE);
                CloseHandle(process);
                return Err("GetProcAddress(LoadLibraryW): не найдено".to_string());
            };
            let thread = CreateRemoteThread(
                process,
                ptr::null(),
                0,
                Some(std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
                >(proc)),
                remote,
                0,
                ptr::null_mut(),
            );
            if thread.is_null() {
                let e = std::io::Error::last_os_error();
                VirtualFreeEx(process, remote, 0, MEM_RELEASE);
                CloseHandle(process);
                return Err(format!("CreateRemoteThread({pid}): {e}"));
            }
            let waited = WaitForSingleObject(thread, 8000);
            let mut exit_code = 0u32;
            let got_exit = GetExitCodeThread(thread, &mut exit_code);
            WaitForSingleObject(thread, 0);
            CloseHandle(thread);
            VirtualFreeEx(process, remote, 0, MEM_RELEASE);
            CloseHandle(process);
            if waited != 0 {
                return Err(format!("LoadLibraryW({pid}) не завершился вовремя"));
            }
            if got_exit == 0 || exit_code == 0 {
                return Err(format!(
                    "LoadLibraryW({pid}) вернул 0 (ошибка WinAPI {})",
                    GetLastError()
                ));
            }
            Ok(())
        }
    }

    /// Запустить exe приостановленным и поставить загрузку DLL в локальную
    /// очередь APC его главного потока. APC выполняются загрузчиком до точки
    /// входа, поэтому наша DLL успевает перехватить точку входа и инициализирует
    /// хуки вне loader lock раньше всего кода приложения. Это тот же нативный
    /// приём, который использует Droute, но здесь он часть собственного
    /// лаунчера ShelbyThrone.
    pub fn launch_suspended_injected(exe: &Path, dll: &Path) -> Result<u32, String> {
        launch_suspended_injected_modules(exe, &[dll.to_path_buf()])
    }

    pub fn launch_suspended_injected_modules(exe: &Path, modules: &[PathBuf]) -> Result<u32, String> {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
        use windows_sys::Win32::System::LibraryLoader::{
            GetModuleHandleW, GetProcAddress,
        };
        use windows_sys::Win32::System::Memory::{
            VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
        };
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, QueueUserAPC, ResumeThread, TerminateProcess, CREATE_SUSPENDED,
            PROCESS_INFORMATION, STARTUPINFOW,
        };

        if !exe.is_file() {
            return Err(format!("не найден {}", exe.display()));
        }
        if modules.is_empty() {
            return Err("не указаны загружаемые модули".to_string());
        }
        for module in modules {
            if !module.is_file() {
                return Err(format!("не найден модуль {}", module.display()));
            }
        }
        let exe_wide: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut command: Vec<u16> = format!("\"{}\"", exe.display())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cwd = exe.parent().unwrap_or_else(|| Path::new("."));
        let cwd_wide: Vec<u16> = cwd
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessW(
                exe_wide.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_SUSPENDED,
                ptr::null(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            );
            if ok == 0 {
                return Err(format!(
                    "CreateProcessW({}): {}",
                    exe.display(),
                    std::io::Error::last_os_error()
                ));
            }
            let pid = pi.dwProcessId;
            let kernel: Vec<u16> = "kernel32.dll"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let kmod = GetModuleHandleW(kernel.as_ptr());
            let load_library = if kmod.is_null() {
                None
            } else {
                GetProcAddress(kmod, b"LoadLibraryW\0".as_ptr())
            };
            let mut failure: Option<String> = None;
            if let Some(load_library) = load_library {
                let callback: unsafe extern "system" fn(usize) =
                    std::mem::transmute(load_library);
                for module in modules {
                    let path: Vec<u16> = module
                        .as_os_str()
                        .encode_wide()
                        .chain(std::iter::once(0))
                        .collect();
                    let bytes = path.len() * 2;
                    let remote = VirtualAllocEx(
                        pi.hProcess,
                        ptr::null(),
                        bytes,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    );
                    if remote.is_null() {
                        failure = Some(format!(
                            "VirtualAllocEx({pid}) для {}: {}",
                            module.display(),
                            std::io::Error::last_os_error()
                        ));
                        break;
                    }
                    let mut written = 0usize;
                    if WriteProcessMemory(
                        pi.hProcess,
                        remote,
                        path.as_ptr().cast(),
                        bytes,
                        &mut written,
                    ) == 0
                        || written != bytes
                    {
                        failure = Some(format!(
                            "WriteProcessMemory({pid}) для {}: {}",
                            module.display(),
                            std::io::Error::last_os_error()
                        ));
                        break;
                    }
                    if QueueUserAPC(Some(callback), pi.hThread, remote as usize) == 0 {
                        failure = Some(format!(
                            "QueueUserAPC({pid}) для {}: {}",
                            module.display(),
                            std::io::Error::last_os_error()
                        ));
                        break;
                    }
                    // The APC owns the remote path until the loader executes it.
                    // The allocation lives only as long as this child process.
                }
            } else {
                failure = Some("GetProcAddress(LoadLibraryW): не найдено".to_string());
            }
            if failure.is_none() && ResumeThread(pi.hThread) == u32::MAX {
                failure = Some(format!(
                    "ResumeThread({pid}): {}",
                    std::io::Error::last_os_error()
                ));
            }
            if let Some(error) = failure {
                let _ = TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return Err(format!("{}: {error}", exe.display()));
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            Ok(pid)
        }
    }

    /// Убрать оставшиеся после падения/перезапуска Wintun-адаптеры ShelbyThrone.
    /// Wintun при занятом имени переименовывает старый адаптер в «ShelbyThrone N».
    /// Чистим только свои имена, чтобы новый TUN всегда назывался ровно
    /// «ShelbyThrone». Требует прав администратора; без них просто ничего не делает.
    pub fn remove_stale_tun_adapters() -> Vec<String> {
        let script = r#"
$ProgressPreference = 'SilentlyContinue'
foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
    if ($a.Name -match '^ShelbyThrone( [0-9]+)?$') {
        try {
            Remove-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop
            Write-Output $a.Name
        } catch {}
    }
}
"#;
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
        cmd.stdin(std::process::Stdio::null());
        crate::util::apply_no_window(&mut cmd);
        let Ok(output) = cmd.output() else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.trim().trim_start_matches('\u{feff}'))
            .filter(|line| line.starts_with("ShelbyThrone"))
            .map(str::to_string)
            .collect()
    }

    /// PID всех процессов с указанным именем exe (без пути).
    pub fn process_ids_named(name: &str) -> Vec<u32> {
        snapshot_processes()
            .into_iter()
            .filter(|(_, n)| n.eq_ignore_ascii_case(name))
            .map(|(pid, _)| pid)
            .collect()
    }

    /// PID процессов, исполняемый файл которых лежит в одной из переданных
    /// папок. Нужен для закрытия всех процессов Discord (включая вспомогательные
    /// и Sunbird), а не только процесса с именем Discord.exe.
    pub fn process_ids_under_dirs(dirs: &[std::path::PathBuf]) -> Vec<u32> {
        if dirs.is_empty() {
            return Vec::new();
        }
        snapshot_processes()
            .into_iter()
            .filter_map(|(pid, _)| {
                let path = process_path(pid)?;
                dirs.iter()
                    .any(|dir| path_in_dir(&path, &dir.to_string_lossy()))
                    .then_some(pid)
            })
            .collect()
    }

    fn normalize_path(p: &str) -> String {
        let mut s = p.replace('/', "\\").to_lowercase();
        // std::fs::canonicalize на Windows возвращает verbatim-путь с префиксом
        // `\\?\`, а QueryFullProcessImageNameW — обычный путь. Без снятия префикса
        // пути никогда не совпадали и осиротевшие ядра/старые TUN не находились.
        if let Some(rest) = s.strip_prefix("\\\\?\\unc\\") {
            s = format!("\\\\{rest}");
        } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
            s = rest.to_string();
        }
        s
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
        fn task_manager_groups_copies_and_uses_exe_names() {
            let snapshot = vec![
                (10, "Discord.exe".to_string()),
                (11, "discord.exe".to_string()),
                (12, "notepad.exe".to_string()),
                (13, "sing-box.exe".to_string()),
                (14, "protected.exe".to_string()),
                (15, "System".to_string()),
                (16, "Registry".to_string()),
            ];
            let processes = collect_running_processes(snapshot, |pid| {
                (pid != 14).then(|| format!("C:\\Apps\\{pid}.exe"))
            });
            assert_eq!(processes.len(), 2);
            let discord = processes
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case("discord.exe"))
                .unwrap();
            assert_eq!(discord.instances, 2);
            assert_eq!(discord.name, "Discord.exe");
            assert!(processes.iter().all(|p| p.name.to_ascii_lowercase().ends_with(".exe")));
            assert!(!processes.iter().any(|p| p.name == "sing-box.exe"));
            // Сортировка по имени исполняемого файла, без заголовков окон.
            assert_eq!(processes[0].name, "Discord.exe");
        }

        #[test]
        fn task_manager_deduplicates_case_insensitively() {
            let snapshot = vec![
                (20, "Game.exe".to_string()),
                (21, "GAME.EXE".to_string()),
            ];
            let processes = collect_running_processes(snapshot, |_| {
                Some("C:\\Game\\game.exe".to_string())
            });
            assert_eq!(processes.len(), 1);
            assert_eq!(processes[0].instances, 2);
            assert_eq!(processes[0].name, "Game.exe");
        }

        #[test]
        fn core_path_comparison_ignores_verbatim_prefix() {
            assert!(path_in_dir(
                r"C:\Apps\ShelbyThrone\resources\cores\sing-box.exe",
                r"\\?\C:\Apps\ShelbyThrone\resources\cores"
            ));
            assert!(path_in_dir(
                r"\\?\C:\Apps\ShelbyThrone\resources\cores\xray.exe",
                r"C:\Apps\ShelbyThrone\resources\cores"
            ));
            assert!(path_in_dir(
                r"\\?\UNC\server\share\cores\sing-box.exe",
                r"\\server\share\cores"
            ));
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
    use std::path::{Path, PathBuf};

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
    pub fn process_entries() -> Vec<super::ProcessEntry> {
        Vec::new()
    }
    pub fn visible_window_pids() -> Vec<u32> {
        Vec::new()
    }
    pub fn foreground_window_pid() -> Option<u32> {
        None
    }
    pub fn is_module_loaded(_pid: u32, _module_name: &str) -> bool {
        false
    }
    pub fn module_path(_pid: u32, _module_name: &str) -> Option<PathBuf> {
        None
    }
    pub fn inject_dll(_pid: u32, _dll: &Path) -> Result<(), String> {
        Err("инъекция DLL поддерживается только в Windows".to_string())
    }
    pub fn launch_suspended_injected(_exe: &Path, _dll: &Path) -> Result<u32, String> {
        Err("инъекция DLL поддерживается только в Windows".to_string())
    }
    pub fn remove_stale_tun_adapters() -> Vec<String> {
        Vec::new()
    }
    pub fn process_ids_named(_name: &str) -> Vec<u32> {
        Vec::new()
    }
    pub fn process_ids_under_dirs(_dirs: &[std::path::PathBuf]) -> Vec<u32> {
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

/// Принудительно сбросить DNS-кэш Windows через `ipconfig /flushdns`.
///
/// Возвращаем ошибку, если команда не запустилась, завершилась с ненулевым
/// кодом или по таймауту. `DnsFlushResolverCache` не используем: без прав
/// администратора он может вернуть `true`, фактически не очистив кэш.
#[cfg(windows)]
pub fn flush_dns_cache() -> Result<(), String> {
    let system_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let ipconfig = system_root.join("System32").join("ipconfig.exe");
    let output = crate::util::run_cmd(
        &ipconfig,
        &["/flushdns"],
        std::time::Duration::from_secs(15),
    )?;
    if output.success {
        return Ok(());
    }
    let detail = output
        .combined_tail(4)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let detail = crate::util::truncate_chars(&detail, 400);
    let timed_out = if output.timed_out { " (таймаут)" } else { "" };
    Err(format!(
        "ipconfig /flushdns не выполнен{timed_out}: {}",
        if detail.is_empty() {
            format!("код выхода {:?}", output.code)
        } else {
            detail
        }
    ))
}

#[cfg(not(windows))]
pub fn flush_dns_cache() -> Result<(), String> {
    Err("Сброс DNS-кэша через ipconfig поддерживается только в Windows.".to_string())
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
