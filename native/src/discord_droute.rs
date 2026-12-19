//! Интеграция droute (https://github.com/snowluwu/droute) для всех одновременно
//! установленных вариантов Discord: Electron, обычного Phoenix и Sunbird.
//!
//! Droute 3.0.0-rc.2 ищет Phoenix только в каталогах `phoenix-<версия>`.
//! Установщик Sunbird держит клиент в `%LOCALAPPDATA%\DiscordPhoenix\app`.
//! Поэтому ShelbyThrone:
//!   * находит все установленные Phoenix-корни (LocalAppData, реестр, Sunbird)
//!     и ставит обычный Discord Electron независимо от них;
//!   * при необходимости создаёт для droute совместимый junction
//!     `phoenix-<настоящая версия> -> app` и убирает такие ссылки при выходе;
//!   * запускает каждый Phoenix-корень через свой ярлык-обёртку, который перед
//!     стартом drun выбирает именно этот корень и нужный режим Sunbird;
//!   * перенаправляет ярлыки на обёртку с резервной копией и восстанавливает их
//!     при выключении.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::updates;
use crate::util;
use crate::win;

const PROXY_HOST: &str = "127.0.0.1";
const CMD_TIMEOUT: Duration = Duration::from_secs(45);
const SHORTCUT_SCRIPT: &str = include_str!("droute_shortcuts.ps1");

fn local_appdata() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

/// Обычный Electron Discord: `app` или `app-*` с настоящим exe клиента.
fn has_electron_build(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else { return false };
    entries.flatten().any(|e| {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !p.is_dir() || !(name == "app" || name.starts_with("app-")) {
            return false;
        }
        if is_phoenix_app_dir(&p) {
            return false;
        }
        fs::read_dir(&p)
            .ok()
            .map(|subs| {
                subs.flatten().any(|f| {
                    let n = f.file_name().to_string_lossy().to_lowercase();
                    n == "discord.exe" || n == "discordptb.exe" || n == "discordcanary.exe"
                })
            })
            .unwrap_or(false)
    })
}

/// Каталоги версий в формате, который понимает droute 3.x.
fn has_phoenix_build(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else { return false };
    entries.flatten().any(|e| {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_lowercase();
        p.is_dir()
            && name.starts_with("phoenix-")
            && (p.join("Discord.exe").is_file() || p.join("DiscordCanary.exe").is_file())
    })
}

fn has_exe(dir: &Path) -> bool {
    dir.join("Discord.exe").is_file() || dir.join("DiscordCanary.exe").is_file()
}

fn is_phoenix_app_dir(app: &Path) -> bool {
    has_exe(app)
        && (app.join("DiscordPhoenixSetup.exe").is_file()
            || app.join("DiscordHook.dll").is_file()
            || app.join("discord_media_core.dll").is_file()
            || app.join("discord-packaging.json").is_file())
}

/// Sunbird/новый Phoenix кладёт клиент в `app` вместо `phoenix-*`.
fn has_phoenix_app_layout(root: &Path) -> bool {
    let app = root.join("app");
    if !has_exe(&app) {
        return false;
    }
    is_phoenix_app_dir(&app)
        || root
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase().contains("phoenix"))
            .unwrap_or(false)
}

fn is_phoenix_root(root: &Path) -> bool {
    has_phoenix_build(root) || has_phoenix_app_layout(root)
}

fn electron_roots() -> Vec<(PathBuf, &'static str)> {
    let Some(base) = local_appdata() else { return Vec::new() };
    [("Discord", "stable"), ("DiscordPTB", "ptb"), ("DiscordCanary", "canary")]
        .into_iter()
        .map(|(dir, branch)| (base.join(dir), branch))
        .filter(|(p, _)| has_electron_build(p))
        .collect()
}

fn root_from_install_location(location: &Path) -> PathBuf {
    let name = location
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name == "app" || name.starts_with("app-") || name.starts_with("phoenix-") {
        location.parent().map(Path::to_path_buf).unwrap_or_else(|| location.to_path_buf())
    } else {
        location.to_path_buf()
    }
}

#[cfg(windows)]
fn registry_phoenix_locations() -> Vec<PathBuf> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;

    let mut out = Vec::new();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let Ok(uninstall) = RegKey::predef(hive).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WOW64_64KEY,
        ) else {
            continue;
        };
        for name in uninstall.enum_keys().flatten() {
            let Ok(key) = uninstall.open_subkey_with_flags(&name, KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            let display_name: String = key.get_value("DisplayName").unwrap_or_default();
            let lower = display_name.to_lowercase();
            if !(lower.contains("discord") || lower.contains("sunbird")) {
                continue;
            }
            let location: String = key.get_value("InstallLocation").unwrap_or_default();
            if location.trim().is_empty() {
                continue;
            }
            out.push(root_from_install_location(Path::new(location.trim())));
        }
    }
    out
}

#[cfg(not(windows))]
fn registry_phoenix_locations() -> Vec<PathBuf> {
    Vec::new()
}

fn candidate_phoenix_roots() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("SHELBY_DISCORD_PHOENIX_PATH") {
        if !path.trim().is_empty() {
            candidates.push(PathBuf::from(path.trim()));
        }
    }
    if let Some(base) = local_appdata() {
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if path.is_dir()
                    && (name.starts_with("discord") || name.contains("phoenix") || name == "sunbird")
                {
                    candidates.push(path);
                }
            }
        }
        // Sunbird обычно установлен рядом с LocalAppData\DiscordPhoenix.
        candidates.push(base.join("DiscordPhoenix"));
        candidates.push(base.join("Discord"));
        candidates.push(base.join("DiscordCanary"));
    }
    candidates.extend(registry_phoenix_locations());
    candidates
}

fn phoenix_score(root: &Path) -> u32 {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let modern_app = has_phoenix_app_layout(root);
    let legacy = has_phoenix_build(root) && !modern_app;
    if modern_app {
        if name.contains("discordphoenix") { 100 } else { 88 }
    } else if legacy {
        match name.as_str() {
            "discord" => 80,
            "discordcanary" => 74,
            _ => 60,
        }
    } else {
        0
    }
}

/// Найти основной Phoenix-клиент. Сначала новый `DiscordPhoenix\app`, затем
/// классические `Discord\phoenix-*`, затем любой нестандартный путь.
fn phoenix_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for candidate in candidate_phoenix_roots() {
        if !candidate.is_dir() || !is_phoenix_root(&candidate) {
            continue;
        }
        let key = candidate.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            roots.push(candidate);
        }
    }
    roots.sort_by(|a, b| {
        phoenix_score(b).cmp(&phoenix_score(a)).then_with(|| {
            let am = fs::metadata(a).and_then(|m| m.modified()).ok();
            let bm = fs::metadata(b).and_then(|m| m.modified()).ok();
            bm.cmp(&am)
        })
    });
    roots
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Electron,
    Phoenix,
}

#[derive(Debug, Clone)]
pub struct DetectedClient {
    pub label: &'static str,
    pub kind: ClientKind,
    pub root: PathBuf,
    pub sunbird: bool,
}

fn electron_label(branch: &str) -> &'static str {
    match branch {
        "ptb" => "Discord PTB",
        "canary" => "Discord Canary",
        _ => "Discord",
    }
}

fn same_directory(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn app_version(name: &str) -> Option<Vec<u32>> {
    let lower = name.to_ascii_lowercase();
    let raw = lower.strip_prefix("app-")?;
    let mut parts = Vec::new();
    for part in raw.split('.') {
        parts.push(part.parse::<u32>().ok()?);
    }
    Some(parts)
}

/// Droute 2.x патчит только последнюю версию Electron. Старый пропатченный
/// app-* после обновления Discord не должен считаться готовой интеграцией:
/// иначе ShelbyThrone решит, что новый клиент уже настроен.
fn latest_electron_app(root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    let mut latest: Option<(Vec<u32>, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !path.is_dir() || is_phoenix_app_dir(&path) || !has_electron_exe_in_app(&path) {
            continue;
        }
        let Some(version) = app_version(&name) else { continue };
        if latest
            .as_ref()
            .map(|(best, _)| version > *best)
            .unwrap_or(true)
        {
            latest = Some((version, path));
        }
    }
    latest.map(|(_, path)| path)
}

/// Патч droute 2.x лежит прямо в каталоге последней версии Electron-клиента.
fn electron_root_is_patched(root: &Path) -> bool {
    let Some(app) = latest_electron_app(root) else { return false };
    app.join("version.dll").is_file()
        && app.join("droute.dll").is_file()
        && app.join("weave_proxy.dll").is_file()
}

fn phoenix_root_installed(root: &Path) -> bool {
    // Для Sunbird-раскладки app без совместимого phoenix-* drun не найдёт
    // клиент, поэтому одного наличия общих файлов недостаточно.
    integration_installed() && has_phoenix_build(root)
}

fn sunbird_launcher() -> Option<PathBuf> {
    let launcher = local_appdata()?.join("Sunbird").join("sunbird.exe");
    launcher.is_file().then_some(launcher)
}

/// Корень Discord Phoenix, который запускает Sunbird. Установщик Sunbird пишет
/// путь к своему `app` в `discord.txt`; старые версии использовали только
/// `%LOCALAPPDATA%\DiscordPhoenix`, его оставляем запасным вариантом.
fn sunbird_root() -> Option<PathBuf> {
    let base = local_appdata()?;
    let sunbird_dir = base.join("Sunbird");
    if !sunbird_dir.join("phoenix.dll").is_file() {
        return None;
    }
    if let Ok(text) = fs::read_to_string(sunbird_dir.join("discord.txt")) {
        let location = PathBuf::from(text.trim());
        if !text.trim().is_empty() {
            let root = root_from_install_location(&location);
            if is_phoenix_root(&root) {
                return Some(root);
            }
        }
    }
    let fallback = base.join("DiscordPhoenix");
    is_phoenix_root(&fallback).then_some(fallback)
}

fn root_uses_sunbird(root: &Path) -> bool {
    sunbird_root()
        .map(|sunbird| same_directory(&sunbird, root))
        .unwrap_or(false)
}

/// Все поддерживаемые клиенты Discord, установленные у пользователя.
pub fn detected_clients() -> Vec<DetectedClient> {
    let mut out = Vec::new();
    for (root, branch) in electron_roots() {
        out.push(DetectedClient {
            label: electron_label(branch),
            kind: ClientKind::Electron,
            root,
            sunbird: false,
        });
    }
    for root in phoenix_roots() {
        let sunbird = root_uses_sunbird(&root);
        let label = if sunbird {
            "Discord Phoenix (Sunbird)"
        } else if root
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase().contains("canary"))
            .unwrap_or(false)
        {
            "Discord Canary Phoenix"
        } else {
            "Discord Phoenix"
        };
        out.push(DetectedClient {
            label,
            kind: ClientKind::Phoenix,
            root,
            sunbird,
        });
    }
    out
}

/// Установленные клиенты, для которых droute ещё не готов.
fn client_ready(client: &DetectedClient) -> bool {
    match client.kind {
        ClientKind::Electron => electron_root_is_patched(&client.root),
        ClientKind::Phoenix => phoenix_root_installed(&client.root),
    }
}

/// Установленные клиенты, для которых droute ещё не готов.
pub fn pending_clients() -> Vec<&'static str> {
    detected_clients()
        .into_iter()
        .filter(|client| !client_ready(client))
        .map(|client| client.label)
        .collect()
}

/// Остались ли на диске хоть какие-то следы интеграции. Нужно для полной
/// очистки и для решения, можно ли оставить уже стоковый Discord открытым.
pub fn any_integration_installed(data_dir: &Path) -> bool {
    integration_installed()
        || electron_roots()
            .iter()
            .any(|(root, _)| electron_root_has_droute_artifacts(root))
        || shortcut_backup_path(data_dir).is_file()
        || links_path(data_dir).is_file()
        || phoenix_roots().iter().any(|root| has_generated_junction(root))
}

pub fn discord_running() -> bool {
    ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "Sunbird.exe"]
        .into_iter()
        .any(|name| !win::process_ids_named(name).is_empty())
}

fn run(exe: &Path, args: &[&str]) -> Result<String, String> {
    let out = util::run_cmd(exe, args, CMD_TIMEOUT)?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    if out.success {
        return Ok(text);
    }
    let raw = out.combined_tail(20);
    let clean: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && l.chars().any(|c| c.is_alphanumeric())
                && !l.contains("CLI Mode")
                && !l.contains("by snowluwu")
                && !l.contains("snowluwu")
        })
        .collect();
    let tail = clean.iter().rev().take(4).rev().copied().collect::<Vec<_>>().join("\n");
    Err(if tail.trim().is_empty() {
        format!("{} вернул код {:?}", exe.display(), out.code)
    } else {
        util::truncate_chars(&tail, 900)
    })
}

fn electron_path(resources_dir: &Path) -> PathBuf {
    updates::droute_dir(resources_dir, false).join("droute.exe")
}

fn phoenix_path(resources_dir: &Path) -> PathBuf {
    updates::droute_dir(resources_dir, true).join("droute.exe")
}

pub fn sunbird_available() -> bool {
    sunbird_root().is_some()
}

/// Файлы droute действительно установлены для текущего пользователя.
pub fn integration_installed() -> bool {
    let Some(base) = local_appdata() else { return false };
    let dir = base.join("droute");
    dir.join("drun.exe").is_file()
        && dir.join("droute.dll").is_file()
        && dir.join("weave_proxy.dll").is_file()
}

fn install_electron(resources_dir: &Path, proxy_port: u16) -> (usize, Vec<String>) {
    let exe = electron_path(resources_dir);
    if !exe.is_file() {
        return (
            0,
            vec!["Не найден компонент droute для обычного Discord.".to_string()],
        );
    }
    let roots = electron_roots();
    let mut count = 0usize;
    let mut errors = Vec::new();
    for (_, branch) in &roots {
        let port = proxy_port.to_string();
        let args = [
            "--install", "--branch", branch, "--host", PROXY_HOST, "--port", &port,
        ];
        match run(&exe, &args) {
            Ok(_) => count += 1,
            Err(e) => errors.push(format!("{branch}: {e}")),
        }
    }
    (count, errors)
}

/// Обновить адрес прокси, не трогая файлы запущенного Discord.
fn configure_electron(resources_dir: &Path, proxy_port: u16) -> Result<(), String> {
    let exe = electron_path(resources_dir);
    if !exe.is_file() {
        return Err("Не найден компонент droute для обычного Discord.".to_string());
    }
    let port = proxy_port.to_string();
    run(&exe, &["--host", PROXY_HOST, "--port", &port]).map(|_| ())
}

/// Обновить адрес прокси для Phoenix, не переустанавливая файлы.
fn configure_phoenix(
    resources_dir: &Path,
    root: &Path,
    proxy_port: u16,
    sunbird: bool,
) -> Result<(), String> {
    let exe = phoenix_path(resources_dir);
    if !exe.is_file() {
        return Err("Не найден компонент droute для Phoenix.".to_string());
    }
    let port = proxy_port.to_string();
    let root_text = root.to_string_lossy().into_owned();
    let sunbird = if sunbird { "--sunbird" } else { "--no-sunbird" };
    run(
        &exe,
        &[
            "--path",
            &root_text,
            "--host",
            PROXY_HOST,
            "--port",
            &port,
            sunbird,
        ],
    )
    .map(|_| ())
}

/// Droute 2.x (Electron) читает Host/Port из HKCU\Software\droute, а
/// droute 3.x (Phoenix/Sunbird) — из вложенного ключа proxy. Установщик
/// Phoenix при каждом CLI-запуске переносит старые значения в proxy и удаляет
/// их из корня. Поэтому после установки всех клиентов возвращаем корневые
/// значения: иначе Electron получает порт по умолчанию 1080, а
/// зарегистрированный SOCKS-помощник слушает другой порт. TCP ещё может
/// успеть подняться, но UDP ASSOCIATE для RTC падает с WSAECONNREFUSED.
fn mirror_proxy_settings(root: &winreg::RegKey, proxy_port: u16) -> Result<(), String> {
    let (proxy, _) = root
        .create_subkey("proxy")
        .map_err(|e| format!("не удалось открыть HKCU\\Software\\droute\\proxy: {e}"))?;

    // Берём необязательные параметры из нового ключа. Если его ещё нет,
    // источником служат значения, которые записал установщик Electron.
    let user: String = proxy
        .get_value("User")
        .or_else(|_| root.get_value("User"))
        .unwrap_or_default();
    let password: String = proxy
        .get_value("Password")
        .or_else(|_| root.get_value("Password"))
        .unwrap_or_default();
    let connect_timeout: u32 = proxy
        .get_value("ConnectTimeout")
        .or_else(|_| root.get_value("ConnectTimeout"))
        .unwrap_or(5000);
    let reconnect_interval: u32 = proxy
        .get_value("ReconnectInterval")
        .or_else(|_| root.get_value("ReconnectInterval"))
        .unwrap_or(3000);
    let host = PROXY_HOST.to_string();

    for target in [root, &proxy] {
        target
            .set_value("Host", &host)
            .map_err(|e| format!("не удалось записать Host droute: {e}"))?;
        target
            .set_value("Port", &(proxy_port as u32))
            .map_err(|e| format!("не удалось записать Port droute: {e}"))?;
        target
            .set_value("User", &user)
            .map_err(|e| format!("не удалось записать User droute: {e}"))?;
        target
            .set_value("Password", &password)
            .map_err(|e| format!("не удалось записать Password droute: {e}"))?;
        target
            .set_value("ConnectTimeout", &connect_timeout)
            .map_err(|e| format!("не удалось записать ConnectTimeout droute: {e}"))?;
        target
            .set_value("ReconnectInterval", &reconnect_interval)
            .map_err(|e| format!("не удалось записать ReconnectInterval droute: {e}"))?;
    }
    Ok(())
}

#[cfg(windows)]
fn sync_proxy_settings(proxy_port: u16) -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (root, _) = hkcu
        .create_subkey(r"Software\droute")
        .map_err(|e| format!("не удалось открыть HKCU\\Software\\droute: {e}"))?;
    mirror_proxy_settings(&root, proxy_port)
}

#[cfg(not(windows))]
fn sync_proxy_settings(_proxy_port: u16) -> Result<(), String> {
    Err("droute поддерживается только в Windows".to_string())
}

fn links_path(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime").join("droute-junctions.txt")
}

fn remember_link(data_dir: &Path, link: &Path) {
    let path = links_path(data_dir);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    let link_text = link.to_string_lossy();
    if !text.lines().any(|line| line.eq_ignore_ascii_case(&link_text)) {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&link_text);
        text.push('\n');
        let _ = fs::write(path, text);
    }
}

fn cleanup_links(data_dir: &Path) -> Vec<String> {
    let roots = phoenix_roots();
    cleanup_links_for_roots(data_dir, &roots)
}

fn cleanup_links_for_roots(data_dir: &Path, roots: &[PathBuf]) -> Vec<String> {
    let path = links_path(data_dir);
    let text = fs::read_to_string(&path).unwrap_or_default();
    let had_manifest = path.is_file();
    let mut errors = Vec::new();
    for line in text.lines() {
        let link = Path::new(line.trim());
        if line.trim().is_empty() {
            continue;
        }
        let is_link = fs::symlink_metadata(link)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if is_link {
            // remove_dir удаляет только саму ссылку/junction, не содержимое app.
            if let Err(e) = fs::remove_dir(link) {
                if fs::symlink_metadata(link).is_ok() {
                    errors.push(format!("{}: {e}", link.display()));
                }
            }
        }
    }
    if errors.is_empty() && had_manifest {
        let _ = fs::remove_file(path);
    }
    // Старые сборки могли потерять список ссылок (например, при смене data).
    // Удаляем любые оставшиеся junction-ссылки, которые ведут на соседний
    // app-каталог Phoenix. Настоящие каталоги клиентов не являются ссылками
    // и поэтому не затрагиваются.
    for root in roots {
        errors.extend(cleanup_generated_junctions(root));
    }
    errors
}

fn generated_junction_paths(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
    let app = root.join("app");
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with("phoenix-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() && same_directory(&path, &app) {
            out.push(path);
        }
    }
    out
}

fn has_generated_junction(root: &Path) -> bool {
    !generated_junction_paths(root).is_empty()
}

fn cleanup_generated_junctions(root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for link in generated_junction_paths(root) {
        // remove_dir удаляет только саму ссылку/junction, не содержимое app.
        if let Err(e) = fs::remove_dir(&link) {
            if fs::symlink_metadata(&link).is_ok() {
                errors.push(format!("{}: {e}", link.display()));
            }
        }
    }
    errors
}

fn normalized_version(exe: &Path) -> String {
    let raw = win::file_version(exe).unwrap_or_else(|| "0.0.1.0".to_string());
    let mut parts: Vec<u16> = raw
        .split('.')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .collect();
    if parts.is_empty() {
        parts.push(0);
    }
    while parts.len() < 4 {
        parts.push(0);
    }
    parts.truncate(4);
    parts
        .into_iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn create_junction(link: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Сначала пробуем обычную symlink-API (если включён режим разработчика).
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return Ok(());
        }
        // Junction не требует прав администратора.
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", "mklink", "/J"]).arg(link).arg(target);
        util::apply_no_window(&mut cmd);
        let output = cmd
            .output()
            .map_err(|e| format!("не удалось создать junction {}: {e}", link.display()))?;
        if output.status.success() && link.is_dir() {
            return Ok(());
        }
        Err(format!(
            "droute не понимает раскладку Sunbird (app без phoenix-*), а создать совместимый каталог не удалось: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = (link, target);
        Err("droute поддерживается только в Windows".to_string())
    }
}

/// Droute требует каталоги `phoenix-<version>`. Для Sunbird-раскладки `app`
/// создаём прозрачную ссылку с настоящей версией exe; сам клиент не копируется
/// и не изменяется.
fn ensure_phoenix_compatible(root: &Path, data_dir: &Path) -> Result<(), String> {
    if has_phoenix_build(root) {
        return Ok(());
    }
    let app = root.join("app");
    let exe = if app.join("Discord.exe").is_file() {
        app.join("Discord.exe")
    } else if app.join("DiscordCanary.exe").is_file() {
        app.join("DiscordCanary.exe")
    } else {
        return Err(format!(
            "Phoenix найден в {}, но ни app\\Discord.exe, ни phoenix-* не обнаружены.",
            root.display()
        ));
    };
    let version = normalized_version(&exe);
    let parts: Vec<u16> = version.split('.').filter_map(|p| p.parse().ok()).collect();
    for bump in 0..50u16 {
        let mut p = parts.clone();
        if p.len() < 4 {
            continue;
        }
        p[3] = p[3].saturating_add(bump);
        let name = format!("phoenix-{}.{}.{}.{}", p[0], p[1], p[2], p[3]);
        let link = root.join(name);
        if link.exists() {
            if has_exe(&link) {
                if bump > 0 {
                    remember_link(data_dir, &link);
                }
                return Ok(());
            }
            continue;
        }
        create_junction(&link, &app)?;
        if !has_exe(&link) {
            let _ = fs::remove_dir(&link);
            return Err("созданная ссылка phoenix-* не содержит Discord.exe".to_string());
        }
        remember_link(data_dir, &link);
        return Ok(());
    }
    Err("не удалось подобрать свободное имя phoenix-* для Sunbird-раскладки".to_string())
}

fn powershell_exe() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(|root| {
            PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("powershell.exe"))
}

fn shortcut_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("droute-shortcuts.json")
}

fn run_shortcut_script(
    mode: &str,
    data_dir: &Path,
    resources_dir: &Path,
    phoenix_root: Option<&Path>,
) -> Result<String, String> {
    let runtime = data_dir.join("runtime");
    fs::create_dir_all(&runtime)
        .map_err(|e| format!("не удалось подготовить папку для ярлыков droute: {e}"))?;
    let script = runtime.join("droute-shortcuts.ps1");
    fs::write(&script, SHORTCUT_SCRIPT)
        .map_err(|e| format!("не удалось записать помощник ярлыков droute: {e}"))?;
    let local = local_appdata().unwrap_or_default();
    let launcher = local.join("droute").join("drun.exe");
    let wrap_launcher = resources_dir
        .join("cores")
        .join("discord-helper.exe");
    // resources_dir бывает canonical-путём с префиксом \\?\. WScript.Shell
    // не умеет сохранять его как TargetPath ярлыка, поэтому передаём обычный
    // путь без verbatim-префикса.
    let wrap_launcher_text = wrap_launcher
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    let sunbird = local.join("Sunbird");
    let integration = local.join("droute").join("integration.xml");
    let mut cmd = Command::new(powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg("-Mode")
        .arg(mode)
        .arg("-Backup")
        .arg(shortcut_backup_path(data_dir))
        .arg("-Launcher")
        .arg(&launcher)
        .arg("-WrapLauncher")
        .arg(&wrap_launcher_text)
        .arg("-SunbirdDir")
        .arg(&sunbird)
        .arg("-DrouteState")
        .arg(&integration);
    if let Some(root) = phoenix_root {
        let args = format!(
            "--launch-phoenix \"{}\" {}",
            root.display(),
            if root_uses_sunbird(root) { 1 } else { 0 }
        );
        // Старый Discord-лаунчер из корня установки может одновременно
        // запускать Electron и Phoenix. Для смешанного корня не трогаем его
        // ярлык: иначе обычный Discord начнёт открываться как Phoenix.
        let include_root_launcher = if has_electron_build(root) { 0 } else { 1 };
        cmd.arg("-PhoenixRoot").arg(root);
        cmd.arg("-LauncherArguments").arg(args);
        cmd.arg("-IncludeRootLauncher").arg(include_root_launcher.to_string());
        cmd.arg("-MatchSunbird")
            .arg(if root_uses_sunbird(root) { "1" } else { "0" });
    }
    util::apply_no_window(&mut cmd);
    let output = cmd
        .output()
        .map_err(|e| format!("не удалось запустить помощник ярлыков droute: {e}"))?;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let text = format!("{}\n{}", stdout.trim(), stderr.trim());
        let text = text.trim();
        if text.is_empty() {
            Ok(String::new())
        } else {
            Ok(util::truncate_chars(text, 900))
        }
    } else {
        Err(format!(
            "ярлыки droute: {}",
            util::truncate_chars(
                &format!(
                    "{} {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
                .trim()
                .to_string(),
                900
            )
        ))
    }
}

fn restore_phoenix_shortcuts(data_dir: &Path, resources_dir: &Path) -> Result<String, String> {
    run_shortcut_script("restore", data_dir, resources_dir, None)
}

fn redirect_phoenix_shortcuts(
    data_dir: &Path,
    resources_dir: &Path,
    root: &Path,
) -> Result<String, String> {
    run_shortcut_script("replace", data_dir, resources_dir, Some(root))
}

fn install_phoenix(
    resources_dir: &Path,
    root: &Path,
    proxy_port: u16,
    data_dir: &Path,
) -> Result<usize, String> {
    let exe = phoenix_path(resources_dir);
    if !exe.is_file() {
        return Err("Не найден компонент droute для Phoenix.".to_string());
    }
    ensure_phoenix_compatible(root, data_dir)?;
    let port = proxy_port.to_string();
    let root_text = root.to_string_lossy().into_owned();
    let sunbird = if root_uses_sunbird(root) { "--sunbird" } else { "--no-sunbird" };
    let args = [
        "--install",
        "--path",
        &root_text,
        "--host",
        PROXY_HOST,
        "--port",
        &port,
        sunbird,
        "--no-desktop-shortcut",
        "--no-start-menu-shortcut",
    ];
    run(&exe, &args)?;
    Ok(1)
}

fn remove_owned_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn has_electron_exe_in_app(app: &Path) -> bool {
    ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"]
        .into_iter()
        .any(|name| app.join(name).is_file())
}

/// В файле есть импорт droute.dll. Так отличается пропатченный droute
/// `version.dll`, даже если рядом уже не осталось двух других библиотек.
fn file_references_droute(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else { return false };
    let needle = b"droute.dll";
    bytes
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Временные файлы, которые droute создаёт при установке/обновлении.
fn is_droute_temp_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let bases = [
        "droute.dll",
        "weave_proxy.dll",
        "version.dll",
        "droute.updaterhook.dll",
        "update.exe.config",
    ];
    bases.into_iter().any(|base| {
        lower.starts_with(base)
            && lower.as_bytes().get(base.len()) == Some(&b'.')
            && lower.contains(".tmp")
    })
}

fn cleanup_droute_temp_files(dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else { return errors };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_file() && is_droute_temp_name(&name) {
            if let Err(e) = remove_owned_file(&entry.path()) {
                errors.push(e);
            }
        }
    }
    errors
}

/// Убрать только известные файлы патча Droute из корня Electron Discord.
/// Каталоги клиента, его обновлятор и профиль пользователя не трогаем.
fn cleanup_electron_patch(root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let app = entry.path();
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if !app.is_dir()
                || !(name == "app" || name.starts_with("app-"))
                || is_phoenix_app_dir(&app)
                || !has_electron_exe_in_app(&app)
            {
                continue;
            }
            // version.dll — системная DLL с дописанным импортом Droute.
            let droute = app.join("droute.dll");
            let weave = app.join("weave_proxy.dll");
            let version = app.join("version.dll");
            let version_is_droute = version.is_file() && file_references_droute(&version);
            if !droute.is_file() && !weave.is_file() && !version_is_droute {
                errors.extend(cleanup_droute_temp_files(&app));
                continue;
            }
            // version.dll удаляем только при наличии обеих однозначно наших
            // библиотек или импорта droute.dll внутри самой DLL. Уникальные
            // droute.dll/weave убираем даже после сбоя.
            if (droute.is_file() && weave.is_file()) || version_is_droute {
                if let Err(e) = remove_owned_file(&version) {
                    errors.push(e);
                }
            }
            for file in ["droute.dll", "weave_proxy.dll"] {
                if let Err(e) = remove_owned_file(&app.join(file)) {
                    errors.push(e);
                }
            }
            errors.extend(cleanup_droute_temp_files(&app));
        }
    }
    // Squirrel-hook Droute тоже удаляем только парой и только по его маркеру.
    let hook = root.join("Droute.UpdaterHook.dll");
    let config = root.join("Update.exe.config");
    if hook.is_file() || (config.is_file() && file_references_droute(&config)) {
        for file in [hook, config] {
            if let Err(e) = remove_owned_file(&file) {
                errors.push(e);
            }
        }
    }
    errors.extend(cleanup_droute_temp_files(root));
    errors
}

fn cleanup_phoenix_shared(dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for file in ["drun.exe", "droute.dll", "weave_proxy.dll"] {
        if let Err(e) = remove_owned_file(&dir.join(file)) {
            errors.push(e);
        }
    }
    errors
}

fn root_has_droute_temp_files(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else { return false };
    entries.flatten().any(|entry| {
        entry.path().is_file()
            && is_droute_temp_name(&entry.file_name().to_string_lossy())
    })
}

fn electron_root_has_droute_artifacts(root: &Path) -> bool {
    if root.join("Droute.UpdaterHook.dll").is_file()
        || file_references_droute(&root.join("Update.exe.config"))
        || root_has_droute_temp_files(root)
    {
        return true;
    }
    let Ok(entries) = fs::read_dir(root) else { return false };
    entries.flatten().any(|entry| {
        let app = entry.path();
        let name = entry.file_name().to_string_lossy().to_lowercase();
        app.is_dir()
            && (name == "app" || name.starts_with("app-"))
            && !is_phoenix_app_dir(&app)
            && has_electron_exe_in_app(&app)
            && (app.join("droute.dll").is_file()
                || app.join("weave_proxy.dll").is_file()
                || file_references_droute(&app.join("version.dll"))
                || root_has_droute_temp_files(&app))
    })
}

#[cfg(windows)]
fn droute_registry_present() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\droute")
        .is_ok()
}

#[cfg(not(windows))]
fn droute_registry_present() -> bool {
    false
}

#[cfg(windows)]
fn cleanup_droute_registry() -> Vec<String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    match RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(r"Software\droute") {
        Ok(()) => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => vec![format!("реестр droute (HKCU\\Software\\droute): {e}")],
    }
}

#[cfg(not(windows))]
fn cleanup_droute_registry() -> Vec<String> {
    Vec::new()
}

fn cleanup_droute_data(dir: &Path) -> Vec<String> {
    if !dir.exists() {
        return Vec::new();
    }
    match fs::remove_dir_all(dir) {
        Ok(()) => Vec::new(),
        Err(e) => vec![format!(
            "служебная папка droute {}: {e}",
            dir.display()
        )],
    }
}

/// Снять патч Electron без запуска внешнего деинсталлятора Droute.
fn uninstall_electron(_resources_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for (root, _) in electron_roots() {
        errors.extend(cleanup_electron_patch(&root));
    }
    errors
}

/// Снять интеграцию Phoenix без запуска внешнего деинсталлятора.
/// Удаляются только три бинарника Droute в его собственной папке и созданные
/// ShelbyThrone junction-ссылки; файлы и профиль Discord остаются на месте.
fn uninstall_phoenix(resources_dir: &Path, data_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(e) = restore_phoenix_shortcuts(data_dir, resources_dir) {
        errors.push(e);
    }
    errors.extend(cleanup_links(data_dir));
    if let Some(base) = local_appdata() {
        errors.extend(cleanup_phoenix_shared(&base.join("droute")));
    }
    errors
}

#[cfg(test)]
fn electron_exe_in_root(root: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let Ok(entries) = fs::read_dir(root) else { return None };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if !p.is_dir() || !(name == "app" || name.starts_with("app-")) || is_phoenix_app_dir(&p) {
            continue;
        }
        for exe_name in ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"] {
            let exe = p.join(exe_name);
            if exe.is_file() {
                let modified = exe
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                candidates.push((modified, exe));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, path)| path)
}

fn path_is_inside(path: &Path, root: &Path) -> bool {
    let normalize = |p: &Path| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    };
    let file = normalize(path);
    let mut dir = normalize(root);
    if !dir.ends_with('\\') {
        dir.push('\\');
    }
    file.starts_with(&dir)
}

/// Как был запущен конкретный экземпляр Discord. Это нужно, чтобы после
/// выключения интеграции открыть тот же вариант клиента в обычном режиме,
/// а после включения — тот же вариант, но уже через droute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningKind {
    Electron,
    Phoenix,
    Sunbird,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningClient {
    /// Обычный (не через droute) способ открыть этот же клиент.
    pub launch_path: PathBuf,
    pub kind: RunningKind,
    pub root: Option<PathBuf>,
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

fn path_inside_named_build(path: &Path, root: &Path, prefix: &str) -> bool {
    if !path_is_inside(path, root) {
        return false;
    }
    let norm = |p: &Path| {
        fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let file = norm(path);
    let mut dir = norm(root);
    if !dir.ends_with('\\') {
        dir.push('\\');
    }
    let Some(rel) = file.strip_prefix(&dir) else { return false };
    rel.starts_with(prefix)
}

fn phoenix_root_for_running_exe(path: &Path) -> Option<PathBuf> {
    for root in phoenix_roots() {
        if root_uses_sunbird(&root) && path_is_inside(path, &root) {
            return Some(root);
        }
        if path_inside_named_build(path, &root, "phoenix-") {
            return Some(root);
        }
        // Отдельная установка вроде старого DiscordPhoenix\app: её exe лежит
        // в app, а не в phoenix-*. Для корня с Electron такой путь не считаем
        // Phoenix-процессом.
        if !has_electron_build(&root) && path_inside_named_build(path, &root, "app\\") {
            return Some(root);
        }
    }
    None
}

/// Все реально запущенные варианты Discord без служебных дочерних процессов.
pub fn running_clients() -> Vec<RunningClient> {
    let mut out: Vec<RunningClient> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for name in [
        "Discord.exe",
        "DiscordPTB.exe",
        "DiscordCanary.exe",
        "Sunbird.exe",
    ] {
        for pid in win::process_ids_named(name) {
            let Some(path_text) = win::process_path(pid) else { continue };
            let path = PathBuf::from(path_text);
            let key = path.to_string_lossy().to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let client = if name.eq_ignore_ascii_case("Sunbird.exe") {
                RunningClient {
                    launch_path: path,
                    kind: RunningKind::Sunbird,
                    root: sunbird_root(),
                }
            } else if let Some(sunbird) = sunbird_launcher() {
                let root = sunbird_root();
                if root
                    .as_ref()
                    .map(|r| path_is_inside(&path, r))
                    .unwrap_or(false)
                {
                    RunningClient {
                        launch_path: sunbird,
                        kind: RunningKind::Sunbird,
                        root,
                    }
                } else if let Some(root) = phoenix_root_for_running_exe(&path) {
                    RunningClient {
                        launch_path: path,
                        kind: RunningKind::Phoenix,
                        root: Some(root),
                    }
                } else {
                    RunningClient {
                        launch_path: path,
                        kind: RunningKind::Electron,
                        root: None,
                    }
                }
            } else if let Some(root) = phoenix_root_for_running_exe(&path) {
                RunningClient {
                    launch_path: path,
                    kind: RunningKind::Phoenix,
                    root: Some(root),
                }
            } else {
                RunningClient {
                    launch_path: path,
                    kind: RunningKind::Electron,
                    root: None,
                }
            };
            if out.iter().any(|c| same_path(&c.launch_path, &client.launch_path)) {
                continue;
            }
            out.push(client);
        }
    }
    out
}

/// Состояние Discord-клиентов для интерфейса. `active` — это только те
/// установленные клиенты, к которым применён droute и чьи процессы сейчас
/// запущены. Остальные найденные установки сюда не попадают.
#[derive(Debug, Clone)]
pub struct DiscordClientStatus {
    pub clients: Vec<DetectedClient>,
    pub pending: Vec<&'static str>,
    pub active: Vec<&'static str>,
    pub running: bool,
}

fn running_client_matches(client: &DetectedClient, running: &RunningClient) -> bool {
    match client.kind {
        ClientKind::Electron => {
            running.kind == RunningKind::Electron
                && path_is_inside(&running.launch_path, &client.root)
        }
        ClientKind::Phoenix => {
            matches!(running.kind, RunningKind::Phoenix | RunningKind::Sunbird)
                && running
                    .root
                    .as_ref()
                    .map(|root| same_directory(root, &client.root))
                    .unwrap_or(false)
        }
    }
}

fn active_client_labels_with<F>(
    clients: &[DetectedClient],
    running: &[RunningClient],
    ready: F,
) -> Vec<&'static str>
where
    F: Fn(&DetectedClient) -> bool,
{
    let mut labels = Vec::new();
    for client in clients {
        if !ready(client)
            || !running
                .iter()
                .any(|running_client| running_client_matches(client, running_client))
        {
            continue;
        }
        if !labels.contains(&client.label) {
            labels.push(client.label);
        }
    }
    labels
}

pub fn client_status() -> DiscordClientStatus {
    let clients = detected_clients();
    let running = running_clients();
    let pending = clients
        .iter()
        .filter(|client| !client_ready(client))
        .map(|client| client.label)
        .collect();
    let active = active_client_labels_with(&clients, &running, client_ready);
    DiscordClientStatus {
        clients,
        pending,
        active,
        running: !running.is_empty(),
    }
}

/// Обычные пути запуска без droute. Нужны для восстановления стока.
pub fn running_client_paths() -> Vec<PathBuf> {
    running_clients()
        .into_iter()
        .map(|client| client.launch_path)
        .collect()
}

fn discord_roots_for_close() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = detected_clients().into_iter().map(|c| c.root).collect();
    if let Some(base) = local_appdata() {
        let sunbird = base.join("Sunbird");
        if sunbird.is_dir() {
            roots.push(sunbird);
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

fn live_discord_pids(roots: &[PathBuf]) -> Vec<u32> {
    let mut pids = win::process_ids_under_dirs(roots);
    for name in [
        "Discord.exe",
        "DiscordPTB.exe",
        "DiscordCanary.exe",
        "Sunbird.exe",
    ] {
        pids.extend(win::process_ids_named(name));
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[cfg(windows)]
fn request_discord_close(pid: u32, force: bool) {
    let mut cmd = Command::new("taskkill.exe");
    cmd.args(["/PID", &pid.to_string(), "/T"]);
    if force {
        cmd.arg("/F");
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    util::apply_no_window(&mut cmd);
    let _ = cmd.status();
}

/// Закрыть все процессы установленного Discord (включая Phoenix/Sunbird и
/// вспомогательные процессы), чтобы droute мог заменить свои файлы. Сначала
/// просим приложения закрыться штатно, затем ждём и только потом завершаем
/// оставшиеся процессы принудительно.
pub fn close_discord_blocking() -> Result<(), String> {
    #[cfg(not(windows))]
    {
        return Ok(());
    }
    #[cfg(windows)]
    {
        let roots = discord_roots_for_close();
        let initial = live_discord_pids(&roots);
        if initial.is_empty() {
            return Ok(());
        }
        for pid in &initial {
            request_discord_close(*pid, false);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = live_discord_pids(&roots);
            if remaining.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                for pid in &remaining {
                    request_discord_close(*pid, true);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let remaining = live_discord_pids(&roots);
            if remaining.is_empty() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "не удалось закрыть Discord (остались процессы: {:?})",
                    remaining
                ));
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }
}

fn spawn_client(exe: &Path, current_dir: Option<&Path>) -> Result<(), String> {
    let mut cmd = Command::new(exe);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось запустить {}: {e}", exe.display()))
}

#[cfg(windows)]
fn set_phoenix_launch_target(root: &Path, sunbird: bool) -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root_text = root.to_string_lossy().to_string();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (launcher, _) = hkcu
        .create_subkey(r"Software\droute\launcher")
        .map_err(|e| format!("не удалось записать выбор Phoenix для droute: {e}"))?;
    launcher
        .set_value("LaunchTarget", &1u32)
        .map_err(|e| format!("не удалось записать тип цели droute: {e}"))?;
    launcher
        .set_value("CustomDiscordDirectory", &root_text)
        .map_err(|e| format!("не удалось записать каталог Phoenix: {e}"))?;
    launcher
        .set_value("DiscordBranch", &0u32)
        .map_err(|e| format!("не удалось записать ветку droute: {e}"))?;
    launcher
        .set_value("UseSunbird", &(if sunbird { 1u32 } else { 0u32 }))
        .map_err(|e| format!("не удалось записать режим Sunbird: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn set_phoenix_launch_target(_root: &Path, _sunbird: bool) -> Result<(), String> {
    Err("запуск Phoenix поддерживается только в Windows".to_string())
}

/// Открыть конкретный Phoenix-корень (обычный Phoenix или Sunbird-клиент)
/// через drun.exe. Перед каждым запуском выбираем цель заново, поэтому
/// несколько установленных Phoenix не зависят от последнего --install.
pub fn launch_phoenix_root(root: &Path) -> Result<(), String> {
    let Some(base) = local_appdata() else {
        return Err("Не найдена папка LocalAppData для запуска Phoenix.".to_string());
    };
    let launcher = base.join("droute").join("drun.exe");
    if !launcher.is_file() {
        return Err("Не найден drun.exe для запуска Discord Phoenix.".to_string());
    }
    set_phoenix_launch_target(root, root_uses_sunbird(root))?;
    spawn_client(&launcher, launcher.parent())
}

/// Перезапустить ровно те варианты Discord, которые были открыты, но уже с
/// интеграцией droute: Electron — напрямую, Phoenix/Sunbird — через нужный
/// корень drun.
pub fn launch_running_with_integration(clients: &[RunningClient]) -> Result<usize, String> {
    let mut launched = 0usize;
    let mut errors = Vec::new();
    let mut seen_roots: HashSet<String> = HashSet::new();
    for client in clients {
        match client.kind {
            RunningKind::Electron => {
                if client.launch_path.is_file() {
                    match spawn_client(&client.launch_path, client.launch_path.parent()) {
                        Ok(()) => launched += 1,
                        Err(e) => errors.push(e),
                    }
                }
            }
            RunningKind::Phoenix | RunningKind::Sunbird => {
                let Some(root) = client.root.as_ref() else {
                    errors.push(format!(
                        "не определён каталог Phoenix для {}",
                        client.launch_path.display()
                    ));
                    continue;
                };
                let key = root.to_string_lossy().to_ascii_lowercase();
                if !seen_roots.insert(key) {
                    continue;
                }
                match launch_phoenix_root(root) {
                    Ok(()) => launched += 1,
                    Err(e) => errors.push(e),
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(launched)
    } else {
        Err(errors.join("; "))
    }
}

/// Запустить те же клиенты Discord, которые были открыты до восстановления
/// стока, уже без droute. Нужен, чтобы выход из ShelbyThrone не оставлял
/// пользователя без Discord и ему не приходилось запускать клиент вручную.
pub fn relaunch_stock(paths: &[PathBuf]) -> Result<usize, String> {
    let mut launched = 0usize;
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(
            name.as_str(),
            "discord.exe" | "discordptb.exe" | "discordcanary.exe" | "sunbird.exe"
        ) || !path.is_file()
        {
            continue;
        }
        let key = path.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        match spawn_client(path, path.parent()) {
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

/// Настроить droute сразу для всех найденных клиентов: всех Electron-сборок,
/// обычного Phoenix и Sunbird. Вызывать при закрытом Discord: Electron-патч
/// меняет version.dll, а droute 3 обновляет общие файлы запуска Phoenix.
pub fn apply(
    resources_dir: &Path,
    relay_port: u16,
    data_dir: &Path,
) -> Result<String, String> {
    // Старый force-proxy мог быть установлен прошлой версией ShelbyThrone.
    let legacy = crate::discord_helper::cleanup_legacy();
    let mut parts = Vec::new();
    if legacy > 0 {
        parts.push(format!("старый прокси очищен ({legacy})"));
    }
    let electron = electron_roots();
    let phoenix = phoenix_roots();
    if electron.is_empty() && phoenix.is_empty() {
        if any_integration_installed(data_dir) {
            parts.push(uninstall_all(resources_dir, data_dir));
            if any_integration_installed(data_dir) {
                return Err(format!(
                    "Discord не найден, а прежний droute снять не удалось: {}",
                    util::truncate_chars(&parts.join("; "), 800)
                ));
            }
        }
        parts.push("Discord не найден — droute пока не нужен".to_string());
        return Ok(parts.join("; "));
    }

    if discord_running() {
        // Безопасно обновить адрес уже запущенного клиента. Установку патча
        // state делает только после закрытия всех процессов Discord.
        let mut configure_errors = Vec::new();
        if !electron.is_empty() {
            if let Err(e) = configure_electron(resources_dir, relay_port) {
                configure_errors.push(format!("Electron: {e}"));
            }
        }
        if let Some(root) = phoenix.first() {
            if let Err(e) = configure_phoenix(
                resources_dir,
                root,
                relay_port,
                root_uses_sunbird(root),
            ) {
                configure_errors.push(format!("Phoenix: {e}"));
            }
        }
        // Phoenix-установщик мог только что перенести настройки в proxy и
        // удалить их из корня. Восстанавливаем оба представления настроек.
        if let Err(e) = sync_proxy_settings(relay_port) {
            configure_errors.push(format!("настройки droute: {e}"));
        }
        let pending = pending_clients();
        if pending.is_empty() {
            parts.insert(0, "droute настроен, адрес прокси обновлён".to_string());
            if !configure_errors.is_empty() {
                parts.push(format!(
                    "предупреждения: {}",
                    util::truncate_chars(&configure_errors.join("; "), 500)
                ));
            }
            return Ok(parts.join("; "));
        }
        return Err(format!(
            "Discord запущен. Закройте его — droute настроит клиенты автоматически. Ожидают: {}",
            pending.join(", ")
        ));
    }

    let mut errors = Vec::new();
    let mut installed = 0usize;
    if !electron.is_empty() {
        let (count, errs) = install_electron(resources_dir, relay_port);
        installed += count;
        errors.extend(errs);
    }
    if !phoenix.is_empty() {
        for root in &phoenix {
            match install_phoenix(resources_dir, root, relay_port, data_dir) {
                Ok(count) => installed += count,
                Err(e) => errors.push(format!("{}: {e}", root.display())),
            }
        }
        // Каждый Phoenix-ярлык получает собственную цель. При прямом запуске
        // drun без обёртки используется первый (основной) корень.
        if let Some(root) = phoenix.first() {
            if let Err(e) = configure_phoenix(
                resources_dir,
                root,
                relay_port,
                root_uses_sunbird(root),
            ) {
                errors.push(format!("Phoenix: {e}"));
            }
        }
        for root in &phoenix {
            if let Err(e) = redirect_phoenix_shortcuts(data_dir, resources_dir, root) {
                errors.push(format!("ярлыки {}: {e}", root.display()));
            }
        }
    }
    // Phoenix droute 3 хранит адрес прокси в отдельном подключе и удаляет
    // старые значения из корня. Electron droute 2 читает только корень,
    // поэтому после установки всех клиентов поддерживаем оба ключа
    // синхронными. Иначе RTC в Electron пытается открыть UDP через
    // несуществующий 127.0.0.1:1080 вместо SOCKS-помощника.
    if let Err(e) = sync_proxy_settings(relay_port) {
        errors.push(format!("настройки droute: {e}"));
    }

    let pending = pending_clients();
    if pending.is_empty() {
        parts.insert(0, format!("droute настроен для всех найденных клиентов: {installed}"));
        if !errors.is_empty() {
            parts.push(format!(
                "предупреждения: {}",
                util::truncate_chars(&errors.join("; "), 700)
            ));
        }
        Ok(parts.join("; "))
    } else if installed == 0 && !errors.is_empty() {
        Err(util::truncate_chars(&errors.join("; "), 1000))
    } else {
        Err(format!(
            "droute настроен не для всех клиентов. Ожидают: {}. {}",
            pending.join(", "),
            util::truncate_chars(&errors.join("; "), 800)
        ))
    }
}

/// Снять патч droute, вернуть ярлыки Sunbird и убрать служебные данные droute.
/// Вызывается при выключении «Discord через VPN» и при выходе из ShelbyThrone.
pub fn uninstall_all(resources_dir: &Path, data_dir: &Path) -> String {
    let mut errors = Vec::new();
    if discord_running() && any_integration_installed(data_dir) {
        errors.push("Discord запущен — закройте его, файлы droute останутся до следующей попытки".to_string());
    } else {
        errors.extend(uninstall_phoenix(resources_dir, data_dir));
        errors.extend(uninstall_electron(resources_dir));
        // После снятия патча и восстановления ярлыков в %LOCALAPPDATA%\droute
        // остаются только логи, временные копии и настройки прокси самого droute.
        // Это тоже наследие интеграции: без него следующие способы обхода
        // получают Discord в исходном состоянии.
        if let Some(base) = local_appdata() {
            errors.extend(cleanup_droute_data(&base.join("droute")));
        }
        errors.extend(cleanup_droute_registry());
    }
    if errors.is_empty() {
        "droute удалён: патч, ярлыки, помощник ярлыков и настройки очищены".to_string()
    } else {
        format!("droute: {}", util::truncate_chars(&errors.join("; "), 900))
    }
}

/// Что именно из droute ещё осталось на диске или в реестре. Нужно для
/// проверки, что выход из ShelbyThrone действительно вернул Discord в сток.
pub fn droute_artifacts_remaining(data_dir: &Path) -> Vec<String> {
    let mut left = Vec::new();
    if electron_roots()
        .iter()
        .any(|(root, _)| electron_root_has_droute_artifacts(root))
    {
        left.push("файлы droute в Discord".to_string());
    }
    if local_appdata()
        .map(|base| base.join("droute").exists())
        .unwrap_or(false)
    {
        left.push("служебная папка droute".to_string());
    }
    if links_path(data_dir).exists() {
        left.push("список junction-ссылок droute".to_string());
    }
    if phoenix_roots().iter().any(|root| has_generated_junction(root)) {
        left.push("созданные ShelbyThrone junction-ссылки Phoenix".to_string());
    }
    if shortcut_backup_path(data_dir).exists() {
        left.push("резервная копия ярлыков droute".to_string());
    }
    if droute_registry_present() {
        left.push("настройки droute в реестре".to_string());
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "shelby-droute-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn active_client_labels_require_a_ready_running_client() {
        let electron_root = PathBuf::from(r"C:\ShelbyTest\Discord");
        let phoenix_root = electron_root.join("phoenix-1.2.3");
        let sunbird_root = PathBuf::from(r"C:\ShelbyTest\DiscordPhoenix");
        let clients = vec![
            DetectedClient {
                label: "Discord",
                kind: ClientKind::Electron,
                root: electron_root.clone(),
                sunbird: false,
            },
            DetectedClient {
                label: "Discord Phoenix",
                kind: ClientKind::Phoenix,
                root: phoenix_root.clone(),
                sunbird: false,
            },
            DetectedClient {
                label: "Discord Phoenix (Sunbird)",
                kind: ClientKind::Phoenix,
                root: sunbird_root.clone(),
                sunbird: true,
            },
        ];
        let electron = RunningClient {
            launch_path: electron_root
                .join("app-1.0.9275")
                .join("Discord.exe"),
            kind: RunningKind::Electron,
            root: None,
        };
        let phoenix = RunningClient {
            launch_path: phoenix_root.join("Discord.exe"),
            kind: RunningKind::Phoenix,
            root: Some(phoenix_root.clone()),
        };
        let sunbird = RunningClient {
            launch_path: PathBuf::from(r"C:\ShelbyTest\Sunbird\sunbird.exe"),
            kind: RunningKind::Sunbird,
            root: Some(sunbird_root.clone()),
        };

        assert_eq!(
            active_client_labels_with(&clients, &[electron.clone()], |_| true),
            vec!["Discord"]
        );
        assert_eq!(
            active_client_labels_with(&clients, &[phoenix.clone()], |_| true),
            vec!["Discord Phoenix"]
        );
        assert_eq!(
            active_client_labels_with(&clients, &[sunbird], |_| true),
            vec!["Discord Phoenix (Sunbird)"]
        );
        assert_eq!(
            active_client_labels_with(&clients, &[electron.clone(), phoenix], |_| true),
            vec!["Discord", "Discord Phoenix"]
        );
        assert!(active_client_labels_with(&clients, &[], |_| true).is_empty());
        assert!(active_client_labels_with(&clients, &[electron], |_| false).is_empty());
    }

    #[test]
    fn droute_versions_have_distinct_executables() {
        let r = Path::new("resources");
        assert_ne!(electron_path(r), phoenix_path(r));
        assert!(electron_path(r).ends_with("electron/droute.exe"));
        assert!(phoenix_path(r).ends_with("phoenix/droute.exe"));
    }

    #[test]
    fn recognizes_legacy_phoenix_version_directories() {
        let root = temp_dir("legacy");
        let app = root.join("phoenix-1.2.3");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"").unwrap();
        assert!(has_phoenix_build(&root));
        assert!(is_phoenix_root(&root));
        assert!(!has_electron_build(&root));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recognizes_sunbird_app_layout_as_phoenix() {
        let root = temp_dir("sunbird-root").join("DiscordPhoenix");
        let app = root.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"").unwrap();
        fs::write(app.join("DiscordHook.dll"), b"").unwrap();
        assert!(has_phoenix_app_layout(&root));
        assert!(is_phoenix_root(&root));
        assert!(!has_phoenix_build(&root));
        let _ = fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn accepts_install_location_pointing_into_app() {
        let p = Path::new(r"C:\Users\me\AppData\Local\DiscordPhoenix\app");
        assert_eq!(
            root_from_install_location(p),
            PathBuf::from(r"C:\Users\me\AppData\Local\DiscordPhoenix")
        );
    }

    #[cfg(windows)]
    #[test]
    fn creates_and_cleans_sunbird_junction_for_droute() {
        let base = temp_dir("junction");
        let root = base.join("DiscordPhoenix");
        let app = root.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"probe").unwrap();
        fs::write(app.join("DiscordHook.dll"), b"probe").unwrap();
        let data_dir = base.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        assert!(has_phoenix_app_layout(&root));
        assert!(!has_phoenix_build(&root));
        ensure_phoenix_compatible(&root, &data_dir).unwrap();
        assert!(has_phoenix_build(&root));
        let markers = fs::read_to_string(links_path(&data_dir)).unwrap();
        assert!(markers.to_lowercase().contains("phoenix-"));

        cleanup_links(&data_dir);
        assert!(!has_phoenix_build(&root));
        assert!(!links_path(&data_dir).exists());
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(windows)]
    #[test]
    fn generated_junction_is_removed_even_without_link_manifest() {
        let base = temp_dir("orphan-junction");
        let root = base.join("DiscordPhoenix");
        let app = root.join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"real client").unwrap();
        fs::write(app.join("DiscordHook.dll"), b"real hook").unwrap();
        let data_dir = base.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        ensure_phoenix_compatible(&root, &data_dir).unwrap();
        assert!(has_generated_junction(&root));
        // Имитируем потерю списка (например, старый data-каталог удалён), но
        // сам junction остался. Он всё равно должен быть найден и убран.
        fs::remove_file(links_path(&data_dir)).unwrap();
        assert!(cleanup_links_for_roots(&data_dir, std::slice::from_ref(&root)).is_empty());
        assert!(!has_generated_junction(&root));
        assert!(app.join("Discord.exe").is_file());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn electron_launch_target_skips_phoenix_and_accepts_running_branch() {
        let base = temp_dir("launch-target");
        let root = base.join("Discord");
        let electron = root.join("app-1.0.0");
        let phoenix = root.join("app-2.0.0");
        fs::create_dir_all(&electron).unwrap();
        fs::create_dir_all(&phoenix).unwrap();
        let exe = electron.join("Discord.exe");
        fs::write(&exe, b"probe").unwrap();
        fs::write(phoenix.join("Discord.exe"), b"probe").unwrap();
        fs::write(phoenix.join("DiscordHook.dll"), b"probe").unwrap();

        assert!(has_electron_build(&root));
        assert_eq!(electron_exe_in_root(&root), Some(exe.clone()));
        assert!(path_is_inside(&exe, &root));
        assert!(!path_is_inside(&phoenix.join("Discord.exe"), &electron));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn electron_cleanup_only_removes_droute_files_and_preserves_user_data() {
        let base = temp_dir("electron-cleanup");
        let root = base.join("Discord");
        let app = root.join("app-1.0.9999");
        fs::create_dir_all(app.join("resources")).unwrap();
        fs::create_dir_all(app.join("locales")).unwrap();
        fs::create_dir_all(root.join("Local Storage").join("leveldb")).unwrap();

        // Файлы клиента, обновлятора и профиля не должны пострадать.
        let keep = [
            app.join("Discord.exe"),
            app.join("resources").join("app.asar"),
            app.join("locales").join("ru.pak"),
            root.join("Update.exe"),
            root.join("Local Storage").join("leveldb").join("000003.log"),
        ];
        for file in &keep {
            fs::write(file, b"user data").unwrap();
        }
        for file in ["version.dll", "droute.dll", "weave_proxy.dll"] {
            fs::write(app.join(file), b"droute patch").unwrap();
        }
        fs::write(root.join("Droute.UpdaterHook.dll"), b"droute hook").unwrap();
        fs::write(root.join("Update.exe.config"), b"droute config").unwrap();

        assert!(cleanup_electron_patch(&root).is_empty());
        for file in ["version.dll", "droute.dll", "weave_proxy.dll"] {
            assert!(!app.join(file).exists(), "{file} should be removed");
        }
        assert!(!root.join("Droute.UpdaterHook.dll").exists());
        assert!(!root.join("Update.exe.config").exists());
        for file in &keep {
            assert!(file.is_file(), "{} must be preserved", file.display());
        }
        assert!(cleanup_electron_patch(&root).is_empty());

        // Официальный version.dll без пары библиотек Droute не трогаем.
        let official = base.join("Discord-partial").join("app-1.0.9999");
        fs::create_dir_all(&official).unwrap();
        fs::write(official.join("Discord.exe"), b"client").unwrap();
        fs::write(official.join("version.dll"), b"official system dll").unwrap();
        assert!(cleanup_electron_patch(official.parent().unwrap()).is_empty());
        assert!(official.join("Discord.exe").is_file());
        assert!(official.join("version.dll").is_file());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn electron_patch_must_belong_to_the_newest_app_version() {
        let base = temp_dir("latest-electron");
        let root = base.join("Discord");
        let old = root.join("app-1.0.9");
        let new = root.join("app-1.0.10");
        for app in [&old, &new] {
            fs::create_dir_all(app).unwrap();
            fs::write(app.join("Discord.exe"), b"client").unwrap();
        }
        for file in ["version.dll", "droute.dll", "weave_proxy.dll"] {
            fs::write(old.join(file), b"patched old version").unwrap();
        }
        assert_eq!(latest_electron_app(&root), Some(new.clone()));
        assert!(
            !electron_root_is_patched(&root),
            "старый пропатченный app-* не должен скрывать необходимость патча новой версии"
        );
        for file in ["version.dll", "droute.dll", "weave_proxy.dll"] {
            fs::write(new.join(file), b"patched new version").unwrap();
        }
        assert!(electron_root_is_patched(&root));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn phoenix_cleanup_removes_only_three_droute_binaries() {
        let base = temp_dir("phoenix-cleanup");
        let droute_dir = base.join("droute");
        let logs = droute_dir.join("logs");
        let client = base.join("DiscordPhoenix").join("app");
        fs::create_dir_all(&logs).unwrap();
        fs::create_dir_all(client.join("accounts")).unwrap();
        for file in ["drun.exe", "droute.dll", "weave_proxy.dll"] {
            fs::write(droute_dir.join(file), b"droute binary").unwrap();
        }
        fs::write(droute_dir.join("settings.keep"), b"settings").unwrap();
        fs::write(logs.join("launcher.log"), b"log").unwrap();
        fs::write(client.join("Discord.exe"), b"client").unwrap();
        fs::write(client.join("accounts").join("account.json"), b"profile").unwrap();

        assert!(cleanup_phoenix_shared(&droute_dir).is_empty());
        for file in ["drun.exe", "droute.dll", "weave_proxy.dll"] {
            assert!(!droute_dir.join(file).exists());
        }
        assert!(droute_dir.join("settings.keep").is_file());
        assert!(logs.join("launcher.log").is_file());
        assert!(client.join("Discord.exe").is_file());
        assert!(client.join("accounts").join("account.json").is_file());
        assert!(cleanup_phoenix_shared(&droute_dir).is_empty());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn cleanup_removes_patched_version_dll_without_other_side_libraries() {
        let base = temp_dir("partial-electron-patch");
        let app = base.join("Discord").join("app-1.0.1");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"client").unwrap();
        fs::write(app.join("version.dll"), b"fake PE import droute.dll\0").unwrap();

        assert!(electron_root_has_droute_artifacts(&base.join("Discord")));
        assert!(cleanup_electron_patch(&base.join("Discord")).is_empty());
        assert!(!app.join("version.dll").exists());
        assert!(app.join("Discord.exe").is_file());
        assert!(!electron_root_has_droute_artifacts(&base.join("Discord")));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn cleanup_removes_droute_staging_and_backup_files_only() {
        let base = temp_dir("staging-cleanup");
        let app = base.join("Discord").join("app-1.0.1");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Discord.exe"), b"client").unwrap();
        fs::write(app.join("version.dll"), b"fake PE import droute.dll\0").unwrap();
        for temp in [
            "droute.dll.droute.0123456789abcdef.tmp",
            "weave_proxy.dll.0123456789abcdef.tmp.bak",
            "version.dll.droute.abcdef.tmp",
        ] {
            fs::write(app.join(temp), b"staging").unwrap();
        }
        fs::write(app.join("user-notes.tmp"), b"keep").unwrap();
        fs::write(
            base.join("Discord").join("Droute.UpdaterHook.dll.abc.tmp"),
            b"staging",
        )
        .unwrap();

        assert!(cleanup_electron_patch(&base.join("Discord")).is_empty());
        for name in [
            "droute.dll.droute.0123456789abcdef.tmp",
            "weave_proxy.dll.0123456789abcdef.tmp.bak",
            "version.dll.droute.abcdef.tmp",
        ] {
            assert!(!app.join(name).exists(), "{name} should be removed");
        }
        assert!(!base
            .join("Discord")
            .join("Droute.UpdaterHook.dll.abc.tmp")
            .exists());
        assert!(app.join("user-notes.tmp").is_file());
        assert!(app.join("Discord.exe").is_file());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn cleanup_droute_data_removes_logs_and_temp_backups() {
        let base = temp_dir("droute-data");
        let droute = base.join("droute");
        fs::create_dir_all(droute.join("logs")).unwrap();
        fs::write(droute.join("logs").join("droute.log"), b"log").unwrap();
        fs::write(droute.join("droute.dll.abc.tmp.bak"), b"backup").unwrap();
        assert!(cleanup_droute_data(&droute).is_empty());
        assert!(!droute.exists());
        assert!(base.is_dir());
        assert!(cleanup_droute_data(&droute).is_empty());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn proxy_port_is_visible_to_both_electron_and_phoenix() {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(
            r"Software\ShelbyThrone-droute-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let (root, _) = hkcu.create_subkey(&path).unwrap();
        // Состояние после установщика Phoenix droute 3: настройки перенесены
        // во вложенный ключ proxy, а корневые значения удалены.
        let (old_proxy, _) = root.create_subkey("proxy").unwrap();
        old_proxy.set_value("Host", &"127.0.0.1".to_string()).unwrap();
        old_proxy.set_value("Port", &1080u32).unwrap();
        old_proxy.set_value("User", &"user".to_string()).unwrap();
        old_proxy.set_value("Password", &"pass".to_string()).unwrap();
        old_proxy.set_value("ConnectTimeout", &7000u32).unwrap();
        old_proxy.set_value("ReconnectInterval", &4000u32).unwrap();
        root.set_value("LogLevel", &2u32).unwrap();

        mirror_proxy_settings(&root, 20810).unwrap();

        for key in [&root, &old_proxy] {
            assert_eq!(key.get_value::<String, _>("Host").unwrap(), "127.0.0.1");
            assert_eq!(key.get_value::<u32, _>("Port").unwrap(), 20810);
            assert_eq!(key.get_value::<String, _>("User").unwrap(), "user");
            assert_eq!(key.get_value::<String, _>("Password").unwrap(), "pass");
            assert_eq!(key.get_value::<u32, _>("ConnectTimeout").unwrap(), 7000);
            assert_eq!(key.get_value::<u32, _>("ReconnectInterval").unwrap(), 4000);
        }

        drop(old_proxy);
        drop(root);
        hkcu.delete_subkey_all(&path).unwrap();
    }
}
