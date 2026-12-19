//! Интеграция droute (https://github.com/snowluwu/droute) для Discord Electron
//! и Discord Phoenix (включая Sunbird).
//!
//! Droute 3.0.0-rc.2 ищет Phoenix только в каталогах `phoenix-<версия>`.
//! Установщик Sunbird держит клиент в `%LOCALAPPDATA%\DiscordPhoenix\app`.
//! Поэтому ShelbyThrone:
//!   * сам находит установленный Phoenix (LocalAppData, реестр, нестандартные пути);
//!   * при необходимости создаёт для droute совместимый junction
//!     `phoenix-<настоящая версия> -> app` и запоминает его;
//!   * включает поддержку Sunbird (`--sunbird`), если найден `phoenix.dll`;
//!   * перенаправляет Sunbird-ярлыки на `drun.exe` с резервной копией, потому
//!     что ярлык на `Sunbird\sunbird.exe` лежит вне корня Discord и droute его
//!     штатно не заменяет.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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
fn primary_phoenix_root() -> Option<PathBuf> {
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
    roots.into_iter().next()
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

/// Патч droute 2.x лежит прямо в текущем каталоге `app*` Electron-клиента.
fn electron_root_is_patched(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else { return false };
    entries.flatten().any(|e| {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_lowercase();
        p.is_dir()
            && (name == "app" || name.starts_with("app-"))
            && !is_phoenix_app_dir(&p)
            && p.join("version.dll").is_file()
            && p.join("droute.dll").is_file()
            && p.join("weave_proxy.dll").is_file()
    })
}

fn installed_phoenix_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
        use winreg::RegKey;
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(r"Software\droute\launcher", KEY_READ)
            .ok()?;
        let target: u32 = key.get_value("LaunchTarget").ok()?;
        if target != 1 {
            return None;
        }
        let root: String = key.get_value("CustomDiscordDirectory").ok()?;
        if root.trim().is_empty() {
            return None;
        }
        Some(PathBuf::from(root.trim()))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn phoenix_root_installed(root: &Path) -> bool {
    integration_installed()
        && installed_phoenix_root()
            .map(|installed| same_directory(&installed, root))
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
        });
    }
    if let Some(root) = primary_phoenix_root() {
        out.push(DetectedClient {
            label: "Discord Phoenix",
            kind: ClientKind::Phoenix,
            root,
        });
    }
    out
}

/// Клиенты, для которых droute ещё не установлен.
pub fn pending_clients() -> Vec<&'static str> {
    detected_clients()
        .into_iter()
        .filter(|client| match client.kind {
            ClientKind::Electron => !electron_root_is_patched(&client.root),
            ClientKind::Phoenix => !phoenix_root_installed(&client.root),
        })
        .map(|client| client.label)
        .collect()
}

pub fn discord_running() -> bool {
    ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"]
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
    local_appdata()
        .map(|base| base.join("Sunbird").join("phoenix.dll").is_file())
        .unwrap_or(false)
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
fn configure_phoenix(resources_dir: &Path, root: &Path, proxy_port: u16) -> Result<(), String> {
    let exe = phoenix_path(resources_dir);
    if !exe.is_file() {
        return Err("Не найден компонент droute для Phoenix.".to_string());
    }
    let port = proxy_port.to_string();
    let root_text = root.to_string_lossy().into_owned();
    let sunbird = if sunbird_available() { "--sunbird" } else { "--no-sunbird" };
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

fn cleanup_links(data_dir: &Path) {
    let path = links_path(data_dir);
    let Ok(text) = fs::read_to_string(&path) else { return };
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
            let _ = fs::remove_dir(link);
        }
    }
    let _ = fs::remove_file(path);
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

fn run_shortcut_script(mode: &str, data_dir: &Path) -> Result<String, String> {
    let runtime = data_dir.join("runtime");
    fs::create_dir_all(&runtime)
        .map_err(|e| format!("не удалось подготовить папку для ярлыков droute: {e}"))?;
    let script = runtime.join("droute-shortcuts.ps1");
    fs::write(&script, SHORTCUT_SCRIPT)
        .map_err(|e| format!("не удалось записать помощник ярлыков droute: {e}"))?;
    let local = local_appdata().unwrap_or_default();
    let launcher = local.join("droute").join("drun.exe");
    let sunbird = local.join("Sunbird");
    let mut cmd = Command::new(powershell_exe());
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg("-Mode")
        .arg(mode)
        .arg("-Backup")
        .arg(shortcut_backup_path(data_dir))
        .arg("-Launcher")
        .arg(&launcher)
        .arg("-SunbirdDir")
        .arg(&sunbird);
    util::apply_no_window(&mut cmd);
    let output = cmd
        .output()
        .map_err(|e| format!("не удалось запустить помощник ярлыков droute: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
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

fn restore_sunbird_shortcuts(data_dir: &Path) -> Result<String, String> {
    run_shortcut_script("restore", data_dir)
}

fn redirect_sunbird_shortcuts(data_dir: &Path) -> Result<String, String> {
    run_shortcut_script("replace", data_dir)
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
    let sunbird = if sunbird_available() { "--sunbird" } else { "--no-sunbird" };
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
        "--replace-shortcuts",
    ];
    run(&exe, &args)?;
    // Отдельно перенаправляем ярлыки Sunbird (sunbird.exe -> drun.exe).
    redirect_sunbird_shortcuts(data_dir)?;
    Ok(1)
}

fn uninstall_shared(exe: &Path) -> Vec<String> {
    if !exe.is_file() {
        return Vec::new();
    }
    match run(exe, &["--uninstall"]) {
        Ok(_) => Vec::new(),
        Err(e) => vec![e],
    }
}

fn uninstall_electron(resources_dir: &Path) -> Vec<String> {
    let exe = electron_path(resources_dir);
    if !exe.is_file() {
        return Vec::new();
    }
    let mut errors = Vec::new();
    for (_, branch) in electron_roots() {
        if let Err(e) = run(&exe, &["--uninstall", "--branch", branch]) {
            errors.push(format!("{branch}: {e}"));
        }
    }
    errors
}

fn uninstall_phoenix(resources_dir: &Path, data_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(e) = restore_sunbird_shortcuts(data_dir) {
        errors.push(e);
    }
    errors.extend(uninstall_shared(&phoenix_path(resources_dir)));
    cleanup_links(data_dir);
    errors
}

/// Настроить droute сразу для всех найденных клиентов. Relay уже должен быть запущен.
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
    let phoenix_root = primary_phoenix_root();
    if electron.is_empty() && phoenix_root.is_none() {
        parts.push("Discord не найден — droute пока не нужен".to_string());
        return Ok(parts.join("; "));
    }

    // droute 3.x умеет запускать Phoenix только из каталога phoenix-<version>.
    // Для раскладки Sunbird app делаем прозрачный junction (это можно и при
    // открытом клиенте — файлы клиента не меняются).
    let mut phoenix_ready = phoenix_root.is_some();
    if let Some(root) = &phoenix_root {
        if let Err(e) = ensure_phoenix_compatible(root, data_dir) {
            parts.push(format!("Phoenix: {e}"));
            phoenix_ready = false;
        }
    }

    if discord_running() {
        // Обновлять адрес прокси и настройки безопасно и для запущенного
        // клиента. Патч, которого ещё нет, поставим после его закрытия.
        if !electron.is_empty() {
            if let Err(e) = configure_electron(resources_dir, relay_port) {
                parts.push(format!("адрес прокси Discord: {e}"));
            }
        }
        if phoenix_ready {
            if let Some(root) = &phoenix_root {
                if let Err(e) = configure_phoenix(resources_dir, root, relay_port) {
                    parts.push(format!("адрес прокси Phoenix: {e}"));
                }
            }
        }
        let pending = pending_clients();
        if pending.is_empty() {
            parts.insert(0, "droute настроен, адрес прокси обновлён".to_string());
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
    if phoenix_ready {
        if let Some(root) = &phoenix_root {
            match install_phoenix(resources_dir, root, relay_port, data_dir) {
                Ok(count) => installed += count,
                Err(e) => errors.push(format!("Phoenix: {e}")),
            }
        }
    }

    let pending = pending_clients();
    if pending.is_empty() {
        parts.insert(0, format!("droute настроен для всех найденных клиентов: {installed}"));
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

/// Снять патч droute и вернуть ярлыки Sunbird. Вызывается при выключении.
pub fn uninstall_all(resources_dir: &Path, data_dir: &Path) -> String {
    let mut errors = Vec::new();
    if discord_running() {
        errors.push("Discord запущен — закройте его, файлы droute останутся до следующей попытки".to_string());
    } else {
        errors.extend(uninstall_phoenix(resources_dir, data_dir));
        errors.extend(uninstall_electron(resources_dir));
    }
    if errors.is_empty() {
        "droute удалён; прежние ярлыки Discord восстановлены".to_string()
    } else {
        format!("droute: {}", util::truncate_chars(&errors.join("; "), 900))
    }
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
}
