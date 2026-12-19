//! Discord-транспорт ShelbyThrone.
//!
//! Мы не полагаемся на сторонний установщик или отдельные бинарники Discord.
//! ShelbyThrone находит запущенные процессы Discord (включая Phoenix, Sunbird,
//! PTB/Canary и переименованные копии в папках Discord), загружает в них
//! собственную библиотеку `shelby-discord-proxy.dll` и направляет их TCP/UDP
//! через локальный SOCKS5-шлюз. TUN и системный прокси не используются.
//!
//! При выключении опции или выходе процесс клиента закрывается, шлюз
//! останавливается, DLL выгружается вместе с процессом, а Discord снова
//! запускается обычным способом — без файлов и настроек в своей папке.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::util;
use crate::win;

const DLL_NAME: &str = "shelby-discord-proxy.dll";
const CONFIG_NAME: &str = "shelby-discord-proxy.cfg";
const LOG_NAME: &str = "shelby-discord-proxy.log";
const LAST_CLIENT_FILE: &str = "discord-last-client.txt";

pub fn dll_path(resources_dir: &Path) -> PathBuf {
    resources_dir.join("cores").join(DLL_NAME)
}

pub fn config_path(resources_dir: &Path) -> PathBuf {
    resources_dir.join("cores").join(CONFIG_NAME)
}

fn log_path(resources_dir: &Path) -> PathBuf {
    resources_dir.join("cores").join(LOG_NAME)
}

/// Записать адрес локального SOCKS5-шлюза рядом с DLL. DLL читает его при
/// загрузке в процесс Discord.
pub fn write_runtime_config(resources_dir: &Path, port: u16) -> Result<(), String> {
    if !dll_path(resources_dir).is_file() {
        return Err(format!(
            "не найден встроенный модуль Discord: {}",
            dll_path(resources_dir).display()
        ));
    }
    let path = config_path(resources_dir);
    let contents = format!("port={port}\n");
    if fs::read_to_string(&path).ok().as_deref() == Some(contents.as_str()) {
        return Ok(());
    }
    util::atomic_write(&path, contents.as_bytes())
        .map_err(|e| format!("не удалось записать настройки Discord-прокси: {e}"))
}

pub fn remove_runtime_config(resources_dir: &Path) -> Result<(), String> {
    let path = config_path(resources_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn runtime_installed(resources_dir: &Path) -> bool {
    config_path(resources_dir).is_file()
}

pub fn clear_log(resources_dir: &Path) {
    let _ = fs::remove_file(log_path(resources_dir));
}

fn normalized(path: &Path) -> String {
    let mut s = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s.trim_end_matches('\\').to_ascii_lowercase()
}

/// Настоящий исполняемый файл Discord. Ищем по имени (любой `Discord*.exe`)
/// и по пути установки, поэтому это работает и для нестандартных/переименованных
/// сборок, и для новых exe, которых не было в момент сборки ShelbyThrone.
pub fn is_discord_exe(name: &str, path: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if !n.ends_with(".exe") {
        return false;
    }
    if matches!(
        n.as_str(),
        "shelbythrone.exe" | "shelbythrone-updater.exe" | "discord-helper.exe"
    ) {
        return false;
    }
    if n.contains("helper")
        || n.contains("crash")
        || n.contains("update")
        || n.contains("setup")
        || n.contains("installer")
        || n.contains("probe")
        || n.contains("test")
    {
        return false;
    }
    if matches!(
        n.as_str(),
        "discord.exe"
            | "discordptb.exe"
            | "discordcanary.exe"
            | "discorddevelopment.exe"
            | "sunbird.exe"
    ) {
        return true;
    }
    // Медиа-хелпер запускается из той же папки Discord, но это не клиент:
    // его нельзя выбирать как exe для перезапуска и не нужно ждать его инъекции.
    if n == "discord_media.exe" {
        return false;
    }
    let p = path.replace('/', "\\").to_ascii_lowercase();
    p.contains("\\discord\\")
        || p.contains("\\discordptb\\")
        || p.contains("\\discordcanary\\")
        || p.contains("\\discordphoenix\\")
        || p.contains("\\sunbird\\")
}

fn label(name: &str, path: &str) -> &'static str {
    let n = name.to_ascii_lowercase();
    let p = path.replace('/', "\\").to_ascii_lowercase();
    if n == "sunbird.exe" || p.contains("\\sunbird\\") {
        "Sunbird"
    } else if p.contains("\\discordphoenix\\")
        || p.contains("\\phoenix-")
        || (p.contains("\\discord\\app\\") && p.contains("phoenix"))
    {
        "Discord Phoenix"
    } else if n.contains("ptb") || p.contains("\\discordptb\\") {
        "Discord PTB"
    } else if n.contains("canary") || p.contains("\\discordcanary\\") {
        "Discord Canary"
    } else {
        "Discord"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningClient {
    pub pid: u32,
    pub name: String,
    pub path: PathBuf,
    pub label: &'static str,
    pub injected: bool,
}

/// Официальный установщик Discord после миграции оставляет рядом старую
/// Electron-версию (`app-1.0.x`) и новую (`phoenix-2.0.x`). Запуск старого
/// exe после перезапуска может уйти в апдейтер и не показать окно, поэтому
/// для того же каталога установки выбираем самый новый Phoenix (или самый
/// новый app-*), сохраняя имя исполняемого файла (Canary/PTB и т.п.).
pub fn preferred_launch_path(path: &Path) -> PathBuf {
    let Some(parent) = path.parent() else {
        return path.to_path_buf();
    };
    let Some(exe_name) = path.file_name() else {
        return path.to_path_buf();
    };
    let parent_name = parent
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let is_version_dir = parent_name == "app"
        || parent_name.starts_with("app-")
        || parent_name.starts_with("phoenix-");
    let is_stub_dir = !is_version_dir && parent.join("Update.exe").is_file();
    if !is_version_dir && !is_stub_dir {
        return path.to_path_buf();
    }
    let Some(root) = (if is_version_dir {
        parent.parent()
    } else {
        Some(parent)
    }) else {
        return path.to_path_buf();
    };
    let Ok(entries) = fs::read_dir(root) else {
        return path.to_path_buf();
    };
    let mut phoenix: Option<(String, PathBuf)> = None;
    let mut electron: Option<(String, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let candidate = entry.path().join(exe_name);
        if !candidate.is_file() {
            continue;
        }
        if name.starts_with("phoenix-") {
            if phoenix.as_ref().map_or(true, |(best, _)| name.as_str() > best.as_str()) {
                phoenix = Some((name, candidate));
            }
        } else if name == "app" || name.starts_with("app-") {
            if electron.as_ref().map_or(true, |(best, _)| name.as_str() > best.as_str()) {
                electron = Some((name, candidate));
            }
        }
    }
    if let Some((_, candidate)) = phoenix {
        return candidate;
    }
    if parent_name.starts_with("phoenix-") {
        // Не откатываемся с нового хоста на старую Electron-сборку.
        return path.to_path_buf();
    }
    if let Some((_, candidate)) = electron {
        return candidate;
    }
    path.to_path_buf()
}

/// Все процессы, похожие на Discord, с фактическим состоянием инъекции.
pub fn running_clients() -> Vec<RunningClient> {
    win::process_entries()
        .into_iter()
        // sunbird.exe is only the short-lived loader. Its Discord.exe child
        // carries phoenix.dll and is the actual client we inject.
        .filter(|p| !p.name.eq_ignore_ascii_case("sunbird.exe"))
        .filter(|p| is_discord_exe(&p.name, &p.path))
        .map(|p| {
            let label = if win::module_path(p.pid, "phoenix.dll")
                .as_deref()
                .is_some_and(sunbird_module_path)
            {
                "Sunbird"
            } else {
                label(&p.name, &p.path)
            };
            let injected = win::is_module_loaded(p.pid, DLL_NAME);
            RunningClient {
                pid: p.pid,
                name: p.name,
                path: PathBuf::from(p.path),
                label,
                injected,
            }
        })
        .collect()
}

pub fn discord_running() -> bool {
    !running_clients().is_empty()
}

fn is_version_dir_name(name: &str) -> bool {
    name == "app" || name.starts_with("app-") || name.starts_with("phoenix-")
}

fn is_launch_stub(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let name = parent
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    !is_version_dir_name(&name) && parent.join("Update.exe").is_file()
}

/// Present only in the Sunbird installation directory. DiscordPhoenix itself
/// also uses a module named phoenix.dll, so the directory is the discriminator.
fn sunbird_module_path(path: &Path) -> bool {
    path.parent()
        .and_then(|dir| dir.file_name())
        .map(|name| name.to_string_lossy().eq_ignore_ascii_case("sunbird"))
        .unwrap_or(false)
}

/// Путь для перезапуска уже работающего клиента. В отличие от
/// `preferred_launch_path` (нужен только для корневого Squirrel-запускателя),
/// здесь нельзя подменять реально работающий app-1.0.x на соседний Phoenix:
/// пользователь выбрал именно этот клиент. Phoenix и Electron в разных
/// каталогах вообще не конкурируют друг с другом.
fn launch_path_for_running(client: &RunningClient) -> PathBuf {
    if is_launch_stub(&client.path) {
        preferred_launch_path(&client.path)
    } else {
        client.path.clone()
    }
}

/// Sunbird не оставляет свой launcher запущенным: он стартует обычный
/// DiscordPhoenix\app\Discord.exe и выходит. Признак Sunbird — загруженный в
/// Phoenix модуль `%LOCALAPPDATA%\Sunbird\phoenix.dll`. Чтобы сохранить плагины,
/// перезапускаем `sunbird.exe` из того же каталога, а не голый Discord.exe.
fn sunbird_launcher_for_client(client: &RunningClient) -> Option<PathBuf> {
    if client.name.eq_ignore_ascii_case("sunbird.exe") {
        return Some(client.path.clone());
    }
    let module = win::module_path(client.pid, "phoenix.dll")?;
    let dir = module.parent()?;
    if !dir
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("sunbird"))
        .unwrap_or(false)
    {
        return None;
    }
    let launcher = dir.join("sunbird.exe");
    launcher.is_file().then_some(launcher)
}

fn client_launch_choice<F>(client: &RunningClient, sunbird_for: &F) -> (PathBuf, &'static str)
where
    F: Fn(&RunningClient) -> Option<PathBuf>,
{
    if let Some(launcher) = sunbird_for(client) {
        return (launcher, "Sunbird");
    }
    (launch_path_for_running(client), client.label)
}

fn launch_priority(label: &str) -> u8 {
    match label {
        // Sunbird — основной клиент с access gate/плагинами. Если рядом
        // остался старый Electron или обычный Phoenix, не выбираем его
        // «по алфавиту»: иначе после выключения откроется клиент без доступа.
        "Sunbird" => 0,
        "Discord Phoenix" => 1,
        "Discord Canary" => 2,
        "Discord PTB" => 3,
        "Discord" => 4,
        _ => 5,
    }
}

fn launch_match_index<F>(clients: &[RunningClient], target: &Path, sunbird_for: &F) -> Option<usize>
where
    F: Fn(&RunningClient) -> Option<PathBuf>,
{
    let key = normalized(target);
    clients.iter().position(|client| {
        normalized(&client.path) == key
            || normalized(&client_launch_choice(client, sunbird_for).0) == key
    })
}

fn pick_launch_paths<F>(
    clients: &[RunningClient],
    saved: Option<&Path>,
    foreground_pid: Option<u32>,
    visible_pids: &[u32],
    sunbird_for: F,
) -> Vec<PathBuf>
where
    F: Fn(&RunningClient) -> Option<PathBuf>,
{
    if clients.is_empty() {
        return Vec::new();
    }
    // 1. Окно, которое пользователь реально держал активным.
    if let Some(pid) = foreground_pid {
        if let Some(client) = clients.iter().find(|c| c.pid == pid) {
            return vec![client_launch_choice(client, &sunbird_for).0];
        }
    }
    // 2. Фокус сейчас у Shelby или другого приложения (например, в момент
    //    нажатия тумблера). Сохранённый выбор важнее видимых окон: фоновое
    //    окно старого Electron не должно перебивать рабочий Sunbird.
    if let Some(saved) = saved {
        if let Some(index) = launch_match_index(clients, saved, &sunbird_for) {
            return vec![client_launch_choice(&clients[index], &sunbird_for).0];
        }
    }
    // 3. Сохранённого выбора ещё нет — среди видимых окон берём наиболее
    //    подходящий рабочий клиент (Sunbird выше обычного Phoenix/Electron).
    if let Some((client, _)) = clients
        .iter()
        .filter(|client| visible_pids.contains(&client.pid))
        .map(|client| (client, client_launch_choice(client, &sunbird_for).1))
        .min_by_key(|(_, label)| launch_priority(label))
    {
        return vec![client_launch_choice(client, &sunbird_for).0];
    }
    // 4. Резервный выбор по приоритету среди реально работающих exe.
    let mut candidates: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for client in clients {
        if !is_discord_exe(&client.name, &client.path.to_string_lossy()) {
            continue;
        }
        let (path, label) = client_launch_choice(client, &sunbird_for);
        if seen.insert(normalized(&path)) {
            candidates.push((path, label));
        }
    }
    candidates.sort_by_key(|(_, label)| launch_priority(label));
    candidates
        .into_iter()
        .next()
        .map(|(path, _)| vec![path])
        .unwrap_or_default()
}

/// Один основной exe, который надо открыть заново после закрытия. Учитываем
/// видимое окно, последний активный клиент и Sunbird-загрузчик, чтобы не
/// открывать все установленные Discord одновременно.
pub fn launch_paths(clients: &[RunningClient], saved: Option<&Path>) -> Vec<PathBuf> {
    pick_launch_paths(
        clients,
        saved,
        win::foreground_window_pid(),
        &win::visible_window_pids(),
        sunbird_launcher_for_client,
    )
}

/// One concrete `CreateProcess` call for an injected launch.
///
/// Sunbird normally exits after it loads `%LOCALAPPDATA%\Sunbird\phoenix.dll`
/// into Discord.exe. For an injected relaunch we therefore start Discord.exe
/// directly and queue the Sunbird loader into the same pre-entry APC batch.
/// This is the mechanism Droute uses for Sunbird support: no files in either
/// installation are changed, and the access-gate patch plus plugins are still
/// loaded. A normal (proxy-off) relaunch keeps going through sunbird.exe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub executable: PathBuf,
    pub modules: Vec<PathBuf>,
    pub label: &'static str,
}

fn injected_spec_for(client: &RunningClient) -> LaunchSpec {
    let sunbird_phoenix = win::module_path(client.pid, "phoenix.dll")
        .filter(|path| sunbird_module_path(path));
    injected_spec_with(&client.path, client.label, sunbird_phoenix)
}

fn injected_spec_with(
    executable: &Path,
    label: &'static str,
    sunbird_phoenix: Option<PathBuf>,
) -> LaunchSpec {
    if let Some(phoenix) = sunbird_phoenix {
        return LaunchSpec {
            executable: executable.to_path_buf(),
            modules: vec![phoenix],
            label: "Sunbird",
        };
    }
    LaunchSpec {
        executable: executable.to_path_buf(),
        modules: Vec::new(),
        label,
    }
}

/// Build the injected launch plan for the same client `launch_paths` selected.
/// `launch_paths` remains the stock-launch choice (for Sunbird that is its
/// loader); this enriches the selected client with the extra loader DLLs that
/// must be queued before its entry point.
pub fn injected_launch_specs(
    clients: &[RunningClient],
    saved: Option<&Path>,
) -> Vec<LaunchSpec> {
    let stock = launch_paths(clients, saved);
    let Some(stock_target) = stock.first() else {
        return Vec::new();
    };
    let key = normalized(stock_target);
    let Some(client) = clients.iter().find(|client| {
        normalized(&client.path) == key
            || normalized(&client_launch_choice(client, &sunbird_launcher_for_client).0) == key
    }) else {
        return Vec::new();
    };
    vec![injected_spec_for(client)]
}

pub fn running_client_paths() -> Vec<PathBuf> {
    launch_paths(&running_clients(), None)
}

fn last_launch_file(data_dir: &Path) -> PathBuf {
    data_dir.join(LAST_CLIENT_FILE)
}

/// Последний клиент, который ShelbyThrone увидел активным. Хранится рядом с
/// настройками, а не в установке Discord. Проверяем и путь, и существование:
/// после удаления клиента не пытаемся запускать мусор.
pub fn last_launch_path(data_dir: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(last_launch_file(data_dir)).ok()?;
    let path = PathBuf::from(text.trim());
    (valid_launch_path(&path) && path.is_file()).then_some(path)
}

pub fn remember_launch_paths(data_dir: &Path, paths: &[PathBuf]) {
    let Some(path) = paths.first() else {
        return;
    };
    if !valid_launch_path(path) || !path.is_file() {
        return;
    }
    let file = last_launch_file(data_dir);
    let path_text = path.to_string_lossy();
    if fs::read_to_string(&file)
        .ok()
        .map(|s| s.trim() == path_text)
        .unwrap_or(false)
    {
        return;
    }
    let _ = util::atomic_write(&file, path_text.as_bytes());
}

/// Фоновое запоминание активного клиента. Вызывается часто, но перезаписывает
/// файл только когда Discord действительно получил фокус (или сохранённый
/// клиент уже не запущен). Просто видимое фоновое окно выбор не меняет:
/// иначе старый Electron мог перебить рабочий Sunbird перед выключением.
pub fn remember_active_client(data_dir: &Path) {
    let clients = running_clients();
    if clients.is_empty() {
        return;
    }
    let saved = last_launch_path(data_dir);
    let foreground_pid = win::foreground_window_pid();
    let focused_client = foreground_pid
        .and_then(|pid| clients.iter().find(|client| client.pid == pid));
    let saved_still_running = saved
        .as_deref()
        .and_then(|path| launch_match_index(&clients, path, &sunbird_launcher_for_client))
        .is_some();
    // Do not let a merely visible background window of another Discord
    // variant override the client the user actually focused.
    if focused_client.is_none() && saved_still_running {
        return;
    }
    let paths = pick_launch_paths(
        &clients,
        saved.as_deref(),
        foreground_pid,
        &win::visible_window_pids(),
        sunbird_launcher_for_client,
    );
    remember_launch_paths(data_dir, &paths);
}

pub fn pending_clients() -> Vec<&'static str> {
    let mut out = Vec::new();
    for c in running_clients().iter().filter(|c| !c.injected) {
        if !out.contains(&c.label) {
            out.push(c.label);
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct ClientStatus {
    /// Установленные варианты (для сообщения «Discord не найден»).
    pub installed: Vec<&'static str>,
    /// Только пропатченные и реально работающие процессы.
    pub active: Vec<&'static str>,
    /// Работающие, но ещё не пропатченные.
    pub pending: Vec<&'static str>,
    pub running: bool,
}

pub fn installed_variants() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return out;
    };
    // Electron: app / app-* с Discord*.exe внутри. Обычный Discord может
    // также содержать phoenix-* — его считаем отдельной установкой.
    for (dir, name) in [
        ("Discord", "Discord"),
        ("DiscordPTB", "Discord PTB"),
        ("DiscordCanary", "Discord Canary"),
    ] {
        let root = base.join(dir);
        let Ok(entries) = fs::read_dir(&root) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let low = e.file_name().to_string_lossy().to_ascii_lowercase();
            if !p.is_dir() || !(low == "app" || low.starts_with("app-") || low.starts_with("phoenix-")) {
                continue;
            }
            let has = fs::read_dir(&p)
                .map(|subs| {
                    subs.flatten().any(|f| {
                        let n = f.file_name().to_string_lossy().to_ascii_lowercase();
                        (n.starts_with("discord") || n == "sunbird.exe") && n.ends_with(".exe")
                    })
                })
                .unwrap_or(false);
            if !has {
                continue;
            }
            let label = if low.starts_with("phoenix-") {
                "Discord Phoenix"
            } else {
                name
            };
            if !out.contains(&label) {
                out.push(label);
            }
        }
    }
    let phoenix = base.join("DiscordPhoenix").join("app");
    if phoenix.join("Discord.exe").is_file() || phoenix.join("DiscordCanary.exe").is_file() {
        if !out.contains(&"Discord Phoenix") {
            out.push("Discord Phoenix");
        }
    }
    if base.join("Sunbird").join("sunbird.exe").is_file() && !out.contains(&"Sunbird") {
        out.push("Sunbird");
    }
    // Переименованные/переносные сборки видны по запущенным процессам.
    for c in running_clients() {
        if !out.contains(&c.label) {
            out.push(c.label);
        }
    }
    out
}

pub fn client_status() -> ClientStatus {
    let running = running_clients();
    let mut active: Vec<&'static str> = Vec::new();
    let mut pending: Vec<&'static str> = Vec::new();
    for c in &running {
        let bucket = if c.injected { &mut active } else { &mut pending };
        if !bucket.contains(&c.label) {
            bucket.push(c.label);
        }
    }
    let mut installed = installed_variants();
    for label in active.iter().chain(pending.iter()) {
        if !installed.contains(label) {
            installed.push(label);
        }
    }
    ClientStatus {
        installed,
        active,
        pending,
        running: !running.is_empty(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct InjectOutcome {
    pub attempted: u32,
    pub injected: u32,
    pub errors: Vec<String>,
}

/// Внедрить DLL во все работающие Discord-процессы, где её ещё нет.
pub fn inject_running(resources_dir: &Path) -> Result<InjectOutcome, String> {
    let dll = dll_path(resources_dir);
    if !dll.is_file() {
        return Err(format!("не найден модуль Discord-прокси: {}", dll.display()));
    }
    let mut out = InjectOutcome::default();
    for c in running_clients().iter().filter(|c| !c.injected) {
        out.attempted += 1;
        match win::inject_dll(c.pid, &dll) {
            Ok(()) => out.injected += 1,
            Err(e) => out.errors.push(format!("{} (PID {}): {e}", c.label, c.pid)),
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn request_close(pid: u32, force: bool) {
    let mut cmd = Command::new("taskkill.exe");
    cmd.args(["/PID", &pid.to_string(), "/T"]);
    if force {
        cmd.arg("/F");
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    util::apply_no_window(&mut cmd);
    let _ = cmd.status();
}

fn live_pids() -> Vec<u32> {
    let mut pids: Vec<u32> = running_clients().into_iter().map(|c| c.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Закрыть все процессы Discord. Сначала штатно, затем принудительно.
pub fn close_discord_blocking() -> Result<(), String> {
    #[cfg(not(windows))]
    {
        return Ok(());
    }
    #[cfg(windows)]
    {
        let initial = live_pids();
        if initial.is_empty() {
            return Ok(());
        }
        for pid in &initial {
            request_close(*pid, false);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = live_pids();
            if remaining.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                for pid in &remaining {
                    request_close(*pid, true);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let remaining = live_pids();
            if remaining.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "не удалось закрыть Discord (остались процессы: {remaining:?})"
                ));
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
}

fn spawn_client(exe: &Path) -> Result<(), String> {
    let mut cmd = Command::new(exe);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось запустить {}: {e}", exe.display()))
}

fn valid_launch_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let path_text = path.to_string_lossy();
    is_discord_exe(name, &path_text)
}

/// Запустить те же основные клиенты в обычном (стоковом) режиме.
pub fn relaunch_stock(paths: &[PathBuf]) -> Result<usize, String> {
    let mut launched = 0usize;
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    for path in paths {
        if !valid_launch_path(path) || !path.is_file() {
            continue;
        }
        if !seen.insert(normalized(path)) {
            continue;
        }
        match spawn_client(path) {
            Ok(()) => launched += 1,
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(launched)
    } else {
        Err(errors.join("; "))
    }
}

/// Запустить клиенты и дождаться, пока наша DLL действительно загрузится в
/// каждый из появившихся процессов. Нужно для явного включения опции.
pub fn relaunch_injected(resources_dir: &Path, specs: &[LaunchSpec]) -> Result<usize, String> {
    let dll = dll_path(resources_dir);
    if !dll.is_file() {
        return Err(format!("не найден модуль Discord-прокси: {}", dll.display()));
    }
    let mut launched = 0usize;
    let mut seen = HashSet::new();
    let mut launch_errors = Vec::new();
    for spec in specs {
        if !valid_launch_path(&spec.executable)
            || !spec.executable.is_file()
            || !seen.insert(normalized(&spec.executable))
        {
            continue;
        }
        let mut modules = Vec::with_capacity(spec.modules.len() + 1);
        modules.push(dll.clone());
        for module in &spec.modules {
            if module.is_file() {
                modules.push(module.clone());
            }
        }
        match win::launch_suspended_injected_modules(&spec.executable, &modules) {
            Ok(_) => launched += 1,
            Err(e) => {
                // Never fall back to a bare Phoenix when a Sunbird loader module
                // was required: that would start Discord without its access
                // gate/plugins and would look like a broken enable toggle.
                launch_errors.push(e);
            }
        }
    }
    if launched == 0 {
        return Err(if launch_errors.is_empty() {
            "нет подходящих запущенных клиентов для перезапуска".to_string()
        } else {
            launch_errors.join("; ")
        });
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut last_attempt = Instant::now() - Duration::from_secs(1);
    let mut stable_since: Option<Instant> = None;
    while Instant::now() < deadline {
        let running = running_clients();
        if !running.is_empty() && running.iter().all(|c| c.injected) {
            let since = stable_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_millis(700) {
                return Ok(launched);
            }
        } else {
            stable_since = None;
        }
        if last_attempt.elapsed() >= Duration::from_millis(100) {
            last_attempt = Instant::now();
            if let Err(e) = inject_running(resources_dir) {
                return Err(e);
            }
        }
        std::thread::sleep(Duration::from_millis(35));
    }
    let pending = pending_clients();
    Err(format!(
        "Discord запущен, но модуль не загрузился: {}",
        if pending.is_empty() { "нет подтверждения от процессов".to_string() } else { pending.join(", ") }
    ))
}

/// Прямые исходящие TCP-соединения процессов Discord (не через локальный шлюз).
/// Нужны диагностике: после приостановленного запуска их быть не должно.
pub fn direct_tcp_connections() -> Vec<(u32, String, u16)> {
    let pids: HashSet<u32> = running_clients().into_iter().map(|c| c.pid).collect();
    win::tcp_outbound_connections()
        .into_iter()
        .filter(|c| {
            pids.contains(&c.pid)
                && c.remote_ip != "127.0.0.1"
                && c.remote_ip != "::1"
                && !c.remote_ip.starts_with("127.")
        })
        .map(|c| (c.pid, c.remote_ip, c.remote_port))
        .collect()
}

pub fn summary_injected(outcome: &InjectOutcome) -> String {
    let mut text = if outcome.attempted == 0 {
        "все работающие процессы уже используют прокси".to_string()
    } else {
        format!("загружено в {} из {} процессов", outcome.injected, outcome.attempted)
    };
    if !outcome.errors.is_empty() {
        text.push_str("; ");
        text.push_str(&util::truncate_chars(&outcome.errors.join("; "), 700));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_discord_exe_names_and_paths() {
        assert!(is_discord_exe("Discord.exe", r"C:\X\Discord.exe"));
        assert!(is_discord_exe("DiscordCanary.exe", r"C:\X\DiscordCanary.exe"));
        assert!(is_discord_exe("Sunbird.exe", r"C:\X\Sunbird.exe"));
        assert!(is_discord_exe("MyClient.exe", r"C:\Apps\DiscordPhoenix\app\MyClient.exe"));
        assert!(is_discord_exe("Anything.exe", r"C:\Apps\Discord\custom\Anything.exe"));
        assert!(!is_discord_exe("Discord-helper.exe", r"C:\X\Discord-helper.exe"));
        assert!(!is_discord_exe(
            "discord_media.exe",
            r"C:\Users\A\AppData\Local\Discord\phoenix-2.0\discord_media.exe"
        ));
        assert!(!is_discord_exe("discord_cycle_probe.exe", r"C:\QA\discord_cycle_probe.exe"));
        assert!(!is_discord_exe("ShelbyThrone.exe", r"C:\X\ShelbyThrone.exe"));
        assert!(!is_discord_exe("chrome.exe", r"C:\Program Files\Chrome\chrome.exe"));
    }

    #[test]
    fn labels_cover_known_clients() {
        assert_eq!(label("Discord.exe", r"C:\X\Discord.exe"), "Discord");
        assert_eq!(label("Sunbird.exe", r"C:\X\Sunbird.exe"), "Sunbird");
        assert_eq!(label("DiscordPTB.exe", r"C:\X\DiscordPTB.exe"), "Discord PTB");
        assert_eq!(label("Discord.exe", r"C:\X\DiscordPhoenix\app\Discord.exe"), "Discord Phoenix");
    }

    #[test]
    fn relaunch_chooses_at_most_one_client() {
        let clients = vec![
            RunningClient {
                pid: 4_000_000_001,
                name: "Discord.exe".to_string(),
                path: PathBuf::from(r"C:\X\Discord\app-1.0\Discord.exe"),
                label: "Discord",
                injected: false,
            },
            RunningClient {
                pid: 4_000_000_002,
                name: "Discord.exe".to_string(),
                path: PathBuf::from(r"C:\X\Discord\phoenix-2.0\Discord.exe"),
                label: "Discord Phoenix",
                injected: false,
            },
            RunningClient {
                pid: 4_000_000_003,
                name: "Discord.exe".to_string(),
                path: PathBuf::from(r"C:\X\Discord\app-1.0\Discord.exe"),
                label: "Discord",
                injected: false,
            },
        ];
        let paths = launch_paths(&clients, None);
        assert_eq!(paths.len(), 1, "must never launch every Discord variant");
        assert!(paths[0].ends_with("phoenix-2.0\\Discord.exe"));
    }

    fn fake_client(pid: u32, name: &str, path: &str, label: &'static str) -> RunningClient {
        RunningClient {
            pid,
            name: name.to_string(),
            path: PathBuf::from(path),
            label,
            injected: false,
        }
    }

    #[test]
    fn visible_electron_is_not_replaced_by_installed_phoenix() {
        let electron = fake_client(
            4_000_000_011,
            "Discord.exe",
            r"C:\X\Discord\app-1.0.9275\Discord.exe",
            "Discord",
        );
        let phoenix = fake_client(
            4_000_000_012,
            "Discord.exe",
            r"C:\X\Discord\phoenix-2.0.101989\Discord.exe",
            "Discord Phoenix",
        );
        let paths = pick_launch_paths(
            &[electron.clone(), phoenix],
            None,
            None,
            &[electron.pid],
            |_| None,
        );
        assert_eq!(paths, vec![electron.path]);
    }

    #[test]
    fn saved_electron_wins_when_window_is_hidden() {
        let electron = fake_client(
            4_000_000_021,
            "Discord.exe",
            r"C:\X\Discord\app-1.0.9275\Discord.exe",
            "Discord",
        );
        let phoenix = fake_client(
            4_000_000_022,
            "Discord.exe",
            r"C:\X\DiscordPhoenix\app\Discord.exe",
            "Discord Phoenix",
        );
        let paths = pick_launch_paths(
            &[electron.clone(), phoenix],
            Some(&electron.path),
            None,
            &[],
            |_| None,
        );
        assert_eq!(paths, vec![electron.path]);
    }

    #[test]
    fn sunbird_loaded_into_phoenix_restores_its_launcher() {
        let phoenix = fake_client(
            4_000_000_031,
            "Discord.exe",
            r"C:\X\DiscordPhoenix\app\Discord.exe",
            "Discord Phoenix",
        );
        let launcher = PathBuf::from(r"C:\X\Sunbird\sunbird.exe");
        let paths = pick_launch_paths(
            &[phoenix.clone()],
            None,
            Some(phoenix.pid),
            &[phoenix.pid],
            |_| Some(launcher.clone()),
        );
        assert_eq!(paths, vec![launcher]);
    }

    #[test]
    fn saved_sunbird_beats_other_visible_discord_when_shelby_has_focus() {
        let electron = fake_client(
            4_000_000_041,
            "Discord.exe",
            r"C:\X\Discord\app-1.0.9275\Discord.exe",
            "Discord",
        );
        let sunbird_phoenix = fake_client(
            4_000_000_042,
            "Discord.exe",
            r"C:\X\DiscordPhoenix\app\Discord.exe",
            "Sunbird",
        );
        let launcher = PathBuf::from(r"C:\X\Sunbird\sunbird.exe");
        let paths = pick_launch_paths(
            &[electron.clone(), sunbird_phoenix.clone()],
            Some(&launcher),
            Some(4_000_000_099), // фокус у окна ShelbyThrone, не у Discord
            &[electron.pid, sunbird_phoenix.pid],
            |client| (client.pid == sunbird_phoenix.pid).then(|| launcher.clone()),
        );
        assert_eq!(paths, vec![launcher]);
    }

    #[test]
    fn foreground_discord_still_wins_over_saved_client() {
        let electron = fake_client(
            4_000_000_043,
            "Discord.exe",
            r"C:\X\Discord\app-1.0.9275\Discord.exe",
            "Discord",
        );
        let saved_launcher = PathBuf::from(r"C:\X\Sunbird\sunbird.exe");
        let paths = pick_launch_paths(
            &[electron.clone()],
            Some(&saved_launcher),
            Some(electron.pid),
            &[electron.pid],
            |_| None,
        );
        assert_eq!(paths, vec![electron.path]);
    }

    #[test]
    fn ambiguous_visible_windows_prefer_sunbird() {
        let electron = fake_client(
            4_000_000_044,
            "Discord.exe",
            r"C:\X\Discord\app-1.0.9275\Discord.exe",
            "Discord",
        );
        let sunbird_phoenix = fake_client(
            4_000_000_045,
            "Discord.exe",
            r"C:\X\DiscordPhoenix\app\Discord.exe",
            "Sunbird",
        );
        let launcher = PathBuf::from(r"C:\X\Sunbird\sunbird.exe");
        let paths = pick_launch_paths(
            &[electron.clone(), sunbird_phoenix.clone()],
            None,
            None,
            &[electron.pid, sunbird_phoenix.pid],
            |client| (client.pid == sunbird_phoenix.pid).then(|| launcher.clone()),
        );
        assert_eq!(paths, vec![launcher]);
    }

    #[test]
    fn remembers_last_launch_choice_across_toggles() {
        let root = std::env::temp_dir().join(format!(
            "shelby-last-client-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let data_dir = root.join("data");
        let launcher_dir = root.join("Sunbird");
        std::fs::create_dir_all(&launcher_dir).unwrap();
        let launcher = launcher_dir.join("sunbird.exe");
        std::fs::write(&launcher, b"launcher").unwrap();
        remember_launch_paths(&data_dir, &[launcher.clone()]);
        assert_eq!(last_launch_path(&data_dir), Some(launcher));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn relaunch_uses_new_phoenix_host_instead_of_leftover_electron_app() {
        let root = std::env::temp_dir().join(format!(
            "shelby-launch-path-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let old_dir = root.join("app-1.0.9275");
        let new_dir = root.join("phoenix-2.0.101989");
        std::fs::create_dir_all(&old_dir).unwrap();
        std::fs::create_dir_all(&new_dir).unwrap();
        let old = old_dir.join("Discord.exe");
        let new = new_dir.join("Discord.exe");
        let stub = root.join("Discord.exe");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&new, b"new").unwrap();
        std::fs::write(&stub, b"stub").unwrap();
        std::fs::write(root.join("Update.exe"), b"squirrel").unwrap();

        assert_eq!(preferred_launch_path(&old), new);
        assert_eq!(preferred_launch_path(&stub), new);
        assert_eq!(preferred_launch_path(&new), new);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn injected_plan_uses_phoenix_without_touching_regular_electron_launch() {
        let discord_exe = Path::new(r"C:\X\DiscordPhoenix\app\Discord.exe");
        let phoenix = PathBuf::from(r"C:\X\Sunbird\phoenix.dll");
        let sunbird = injected_spec_with(discord_exe, "Discord Phoenix", Some(phoenix.clone()));
        assert_eq!(sunbird.executable, discord_exe);
        assert_eq!(sunbird.modules, vec![phoenix]);
        assert_eq!(sunbird.label, "Sunbird");

        let electron = injected_spec_with(discord_exe, "Discord Phoenix", None);
        assert_eq!(electron.executable, discord_exe);
        assert!(electron.modules.is_empty());
        assert_eq!(electron.label, "Discord Phoenix");
    }
}
