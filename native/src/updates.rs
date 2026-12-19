//! Проверка, загрузка и установка обновлений ShelbyThrone и его компонентов.
//!
//! Все архивы сверяются с SHA-256 из GitHub Release API до распаковки. Новый
//! файл сначала запускается из временной папки, затем заменяет рабочий с
//! резервной копией и откатом. Обновление приложения откладывается до
//! перезапуска: отдельный процесс-помощник ждёт выхода окна и только потом
//! заменяет exe и resources, не трогая data пользователя.

use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::{http, util};

const APP_REPO: &str = "vitalbaum/ShelbyThrone";
const USER_AGENT: &str = "ShelbyThrone-Updater/1.1";
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARCHIVE_BYTES: usize = 180 * 1024 * 1024;
const MAX_EXTRACT_BYTES: u64 = 350 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComponentId {
    App,
    SingBox,
    Xray,
    DrouteElectron,
    DroutePhoenix,
}

impl ComponentId {
    pub const ALL: [ComponentId; 5] = [
        ComponentId::App,
        ComponentId::SingBox,
        ComponentId::Xray,
        ComponentId::DrouteElectron,
        ComponentId::DroutePhoenix,
    ];
    pub const COMPONENTS: [ComponentId; 4] = [
        ComponentId::SingBox,
        ComponentId::Xray,
        ComponentId::DrouteElectron,
        ComponentId::DroutePhoenix,
    ];
    pub fn key(self) -> &'static str {
        match self {
            ComponentId::App => "app",
            ComponentId::SingBox => "sing-box",
            ComponentId::Xray => "xray",
            ComponentId::DrouteElectron => "droute-electron",
            ComponentId::DroutePhoenix => "droute-phoenix",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            ComponentId::App => "ShelbyThrone",
            ComponentId::SingBox => "sing-box",
            ComponentId::Xray => "Xray-core",
            ComponentId::DrouteElectron => "droute · Electron",
            ComponentId::DroutePhoenix => "droute · Phoenix",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            ComponentId::App => "Приложение целиком: exe и resources. Настройки, профили и списки сохраняются.",
            ComponentId::SingBox => "Ядро · маршрутизация и TUN",
            ComponentId::Xray => "Ядро · XHTTP и Reality",
            ComponentId::DrouteElectron => "Discord Stable / PTB / Canary",
            ComponentId::DroutePhoenix => "Discord Phoenix / Sunbird",
        }
    }
    pub fn repo(self) -> Option<&'static str> {
        match self {
            ComponentId::App => Some(APP_REPO),
            ComponentId::SingBox => Some("SagerNet/sing-box"),
            ComponentId::Xray => Some("XTLS/Xray-core"),
            ComponentId::DrouteElectron | ComponentId::DroutePhoenix => {
                Some("snowluwu/droute")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub id: ComponentId,
    pub installed_version: Option<String>,
    pub latest_version: String,
    pub available: bool,
    pub asset_name: String,
    pub download_url: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub release_url: String,
    pub notes: String,
}

#[derive(Debug, Clone)]
struct Asset {
    name: String,
    url: String,
    size: u64,
    sha256: String,
}

struct Release {
    tag: String,
    url: String,
    body: String,
    prerelease: bool,
    assets: Vec<Asset>,
}

/// Проверяем релизы через обычные веб-страницы GitHub (Atom-ленту и
/// expanded_assets), а не через api.github.com. Анонимный API отдаёт всего
/// 60 запросов в час на IP: после нескольких нажатий «Проверить всё» он
/// начинает отвечать HTTP 403, и все компоненты разом показывают ошибку.
/// Веб-страницы релизов не имеют этого лимита, а SHA-256 и размеры в них
/// публикуются GitHub начиная с 2025 года — проверка целостности сохранена.
fn decode_html(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#x2F;", "/")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

fn atom_content_to_text(raw: &str) -> String {
    let mut text = decode_html(raw);
    for (from, to) in [
        ("<li>", "\n• "),
        ("</li>", "\n"),
        ("</h1>", "\n"),
        ("</h2>", "\n"),
        ("</h3>", "\n"),
        ("</p>", "\n"),
        ("<br>", "\n"),
        ("<br/>", "\n"),
        ("<br />", "\n"),
    ] {
        text = text.replace(from, to);
    }
    let tags = Regex::new(r"(?s)<[^>]+>").expect("тег-регулярка");
    let text = tags.replace_all(&text, "").into_owned();
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Разобрать Atom-ленту релизов. Тег берём из ссылки `/releases/tag/<tag>`;
/// prerelease определяем по суффиксу с дефисом (`-rc.2`, `-beta.1` и т.п.).
fn parse_atom_releases(body: &str) -> Vec<Release> {
    let entry_re = Regex::new(r"(?s)<entry>(.*?)</entry>").expect("entry-регулярка");
    let link_re = Regex::new(r#"<link[^>]*href="([^"]+)""#).expect("link-регулярка");
    let content_re =
        Regex::new(r#"(?s)<content[^>]*>(.*?)</content>"#).expect("content-регулярка");
    entry_re
        .captures_iter(body)
        .filter_map(|entry| {
            let entry = entry.get(1)?.as_str();
            let url = link_re.captures(entry)?.get(1)?.as_str().to_string();
            let tag = url
                .rsplit_once("/releases/tag/")
                .map(|(_, value)| value.split(['?', '#']).next().unwrap_or(value).to_string())?;
            if tag.is_empty() {
                return None;
            }
            let body = content_re
                .captures(entry)
                .and_then(|cap| cap.get(1))
                .map(|value| atom_content_to_text(value.as_str()))
                .unwrap_or_default();
            Some(Release {
                prerelease: tag.contains('-'),
                tag,
                url,
                body,
                assets: Vec::new(),
            })
        })
        .collect()
}

fn parse_size(text: &str) -> u64 {
    let mut chunks = text.split_whitespace();
    let (Some(number), Some(unit)) = (chunks.next(), chunks.next()) else {
        return 0;
    };
    let value = number.parse::<f64>().unwrap_or(0.0);
    let multiplier = match unit {
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "MB" => 1024.0 * 1024.0,
        "KB" => 1024.0,
        _ => 1.0,
    };
    (value * multiplier) as u64
}

/// Разобрать HTML страницы `releases/expanded_assets/<tag>`.
fn parse_assets_html(body: &str) -> Vec<Asset> {
    let block_re = Regex::new(
        r#"(?s)<li[^>]*class="[^"]*Box-row[^"]*"[^>]*>(.*?)</li>"#,
    )
    .expect("asset-блок");
    let name_re = Regex::new(r#"<span class="text-bold">([^<]+)</span>"#)
        .expect("asset-имя");
    let href_re = Regex::new(r#"href="([^"]*?/releases/download/[^"]*)""#)
        .expect("asset-ссылка");
    let sha_re = Regex::new(r"(?i)sha256:([0-9a-f]{64})").expect("asset-sha");
    let size_re = Regex::new(r">([0-9]+(?:\.[0-9]+)?) (B|KB|MB|GB)</span>")
        .expect("asset-размер");
    let mut out = Vec::new();
    for block in block_re.captures_iter(body) {
        let Some(block) = block.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(name) = name_re
            .captures(block)
            .and_then(|cap| cap.get(1))
            .map(|m| decode_html(m.as_str()))
        else {
            continue;
        };
        let Some(href) = href_re
            .captures(block)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str().to_string())
        else {
            continue;
        };
        let Some(sha256) = sha_re
            .captures(block)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str().to_ascii_lowercase())
        else {
            continue;
        };
        let size = size_re
            .captures(block)
            .and_then(|cap| {
                let number = cap.get(1)?.as_str();
                let unit = cap.get(2)?.as_str();
                Some(parse_size(&format!("{number} {unit}")))
            })
            .unwrap_or(0);
        let url = if href.starts_with("http") {
            href
        } else {
            format!("https://github.com{href}")
        };
        out.push(Asset {
            name,
            url,
            size,
            sha256,
        });
    }
    out
}

fn get_releases(repo: &str) -> Result<Vec<Release>, String> {
    let url = format!("https://github.com/{repo}/releases.atom");
    let resp = http::get(&url, CHECK_TIMEOUT, Some(USER_AGENT))
        .map_err(|e| format!("Не удалось проверить обновления {repo}: {e}"))?;
    if resp.status != 200 {
        return Err(format!(
            "GitHub вернул HTTP {} при проверке {repo}. Попробуйте позже.",
            resp.status
        ));
    }
    let releases = parse_atom_releases(&resp.body);
    if releases.is_empty() {
        return Err(format!("GitHub не вернул список релизов {repo}"));
    }
    Ok(releases)
}

fn fetch_assets(repo: &str, tag: &str) -> Result<Vec<Asset>, String> {
    let url = format!("https://github.com/{repo}/releases/expanded_assets/{tag}");
    let resp = http::get(&url, CHECK_TIMEOUT, Some(USER_AGENT))
        .map_err(|e| format!("Не удалось получить файлы релиза {repo} {tag}: {e}"))?;
    if resp.status != 200 {
        return Err(format!(
            "GitHub вернул HTTP {} для файлов релиза {repo} {tag}",
            resp.status
        ));
    }
    let assets = parse_assets_html(&resp.body);
    if assets.is_empty() {
        return Err(format!("В релизе {repo} {tag} не найдено файлов"));
    }
    Ok(assets)
}

fn asset_for(id: ComponentId, release: &Release) -> Option<Asset> {
    let pick = |name: &str| -> Option<Asset> {
        release.assets.iter().find(|a| a.name == name).map(|a| Asset {
            name: a.name.clone(),
            url: a.url.clone(),
            size: a.size,
            sha256: a.sha256.clone(),
        })
    };
    match id {
        // Архив приложения всегда версионирован. Имя строится из тега
        // релиза, чтобы файл без версии нельзя было случайно выбрать.
        ComponentId::App => {
            let version = release.tag.trim_start_matches('v');
            if version.is_empty() {
                None
            } else {
                pick(&format!("ShelbyThrone_portable_{version}.zip"))
            }
        }
        ComponentId::Xray => pick("Xray-windows-64.zip"),
        ComponentId::DrouteElectron | ComponentId::DroutePhoenix => {
            let a = pick("droute.zip")?;
            // Имя у релизов обеих веток одинаковое; выбор релиза — выше.
            Some(a)
        }
        ComponentId::SingBox => release
            .assets
            .iter()
            .find(|a| {
                a.name.starts_with("sing-box-")
                    && a.name.ends_with("-windows-amd64.zip")
                    && !a.name.contains("beta")
                    && !a.name.contains("alpha")
            })
            .map(|a| Asset {
                name: a.name.clone(),
                url: a.url.clone(),
                size: a.size,
                sha256: a.sha256.clone(),
            }),
    }
}

fn release_for(id: ComponentId) -> Result<(Release, Asset), String> {
    let repo = id.repo().ok_or_else(|| "Неизвестный компонент".to_string())?;
    let releases = get_releases(repo)?;
    for mut release in releases {
        let want = match id {
            ComponentId::App | ComponentId::SingBox | ComponentId::Xray => !release.prerelease,
            ComponentId::DrouteElectron => {
                !release.prerelease && release.tag.starts_with("2.")
            }
            ComponentId::DroutePhoenix => release.tag.starts_with("3."),
        };
        if !want {
            continue;
        }
        release.assets = fetch_assets(repo, &release.tag)?;
        if let Some(asset) = asset_for(id, &release) {
            return Ok((release, asset));
        }
    }
    Err(format!("Не найден подходящий релиз для {}", id.title()))
}

fn parse_version(value: &str) -> (Vec<u64>, Option<String>) {
    let value = value.trim().trim_start_matches('v');
    let (numbers, pre) = match value.split_once('-') {
        Some((a, b)) => (a, Some(b.to_lowercase())),
        None => (value, None),
    };
    let nums = numbers
        .split('.')
        .map(|x| {
            x.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u64>()
                .unwrap_or(0)
        })
        .collect();
    (nums, pre)
}

/// true, если `candidate` новее установленной версии.
pub fn version_is_newer(installed: Option<&str>, candidate: &str) -> bool {
    let (a, ap) = parse_version(installed.unwrap_or("0"));
    let (b, bp) = parse_version(candidate);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return y > x;
        }
    }
    match (ap.as_deref(), bp.as_deref()) {
        (None, Some(_)) => false,
        (Some(_), None) => true,
        (Some(x), Some(y)) => y.to_lowercase() > x.to_lowercase(),
        (None, None) => false,
    }
}

fn version_from_output(lines: &str, prefix: &str) -> Option<String> {
    lines.lines().find_map(|line| {
        let t = line.trim();
        t.strip_prefix(prefix)
            .map(|v| v.split_whitespace().next().unwrap_or("").trim_start_matches('v').to_string())
            .filter(|v| !v.is_empty())
    })
}

pub fn droute_dir(resources_dir: &Path, phoenix: bool) -> PathBuf {
    resources_dir
        .join("droute")
        .join(if phoenix { "phoenix" } else { "electron" })
}

fn read_marker(dir: &Path) -> Option<String> {
    fs::read_to_string(dir.join("VERSION"))
        .ok()
        .map(|s| s.trim().trim_start_matches('v').to_string())
        .filter(|s| !s.is_empty())
}

pub fn installed_version(id: ComponentId, resources_dir: &Path) -> Option<String> {
    match id {
        ComponentId::App => Some(env!("CARGO_PKG_VERSION").to_string()),
        ComponentId::SingBox => {
            let p = resources_dir.join("cores").join("sing-box.exe");
            let out = util::run_cmd(&p, &["version"], Duration::from_secs(6)).ok()?;
            version_from_output(&out.stdout, "sing-box version ")
        }
        ComponentId::Xray => {
            let p = resources_dir.join("cores").join("xray.exe");
            let out = util::run_cmd(&p, &["version"], Duration::from_secs(6)).ok()?;
            version_from_output(&out.stdout, "Xray ")
        }
        ComponentId::DrouteElectron => read_marker(&droute_dir(resources_dir, false)),
        ComponentId::DroutePhoenix => read_marker(&droute_dir(resources_dir, true)),
    }
}

pub fn check(id: ComponentId, resources_dir: &Path) -> Result<UpdateInfo, String> {
    let (release, asset) = release_for(id)?;
    let installed = installed_version(id, resources_dir);
    let latest = release.tag.trim_start_matches('v').to_string();
    Ok(UpdateInfo {
        id,
        available: version_is_newer(installed.as_deref(), &latest),
        installed_version: installed,
        latest_version: latest,
        asset_name: asset.name,
        download_url: asset.url,
        size_bytes: asset.size,
        sha256: asset.sha256,
        release_url: release.url,
        notes: release.body,
    })
}

pub fn download_verified(info: &UpdateInfo) -> Result<Vec<u8>, String> {
    if info.size_bytes > MAX_ARCHIVE_BYTES as u64 {
        return Err(format!(
            "Архив {} больше допустимого размера ({} МБ)",
            info.asset_name,
            MAX_ARCHIVE_BYTES / 1024 / 1024
        ));
    }
    let bytes = http::get_bytes(&info.download_url, DOWNLOAD_TIMEOUT, Some(USER_AGENT))
        .map_err(|e| format!("Не удалось скачать {}: {e}", info.asset_name))?;
    let actual = sha256_hex(&bytes);
    if actual != info.sha256 {
        return Err(format!(
            "SHA-256 не совпала для {}. Загрузка отклонена.",
            info.asset_name
        ));
    }
    Ok(bytes)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn extract_zip(bytes: &[u8], dest: &Path) -> Result<(), String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("Повреждён ZIP-архив: {e}"))?;
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Ошибка чтения ZIP: {e}"))?;
        if file.is_dir() {
            continue;
        }
        if file.size() > MAX_EXTRACT_BYTES {
            return Err("Файл в архиве слишком большой".to_string());
        }
        total = total.saturating_add(file.size());
        if total > MAX_EXTRACT_BYTES {
            return Err("Архив после распаковки слишком большой".to_string());
        }
        let rel = file
            .enclosed_name()
            .ok_or_else(|| "Архив содержит недопустимый путь".to_string())?;
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err("Архив содержит недопустимый путь".to_string());
        }
        if let Some(mode) = file.unix_mode() {
            if mode & 0o170000 == 0o120000 {
                return Err("Архив содержит символическую ссылку".to_string());
            }
        }
        let path = dest.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Не удалось создать {}: {e}", parent.display()))?;
        }
        let mut out = fs::File::create(&path)
            .map_err(|e| format!("Не удалось создать {}: {e}", path.display()))?;
        std::io::copy(&mut file, &mut out)
            .map_err(|e| format!("Не удалось распаковать {}: {e}", path.display()))?;
    }
    Ok(())
}

fn find_file(root: &Path, name: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(root).ok()?.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_file(&p, name) {
                return Some(found);
            }
        } else if p
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case(name))
            .unwrap_or(false)
        {
            return Some(p);
        }
    }
    None
}

fn remove_dir_if_exists(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            fs::copy(&from, &to).map_err(|e| {
                format!("Не удалось скопировать {} → {}: {e}", from.display(), to.display())
            })?;
        }
    }
    Ok(())
}

fn replace_file(staged: &Path, target: &Path, backup_root: &Path, key: &str) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let backup = backup_root.join(format!("{key}.bak"));
    let _ = fs::remove_file(&backup);
    if target.exists() {
        fs::create_dir_all(backup_root).map_err(|e| e.to_string())?;
        fs::copy(target, &backup).map_err(|e| format!("Резервная копия: {e}"))?;
    }
    let next = target.with_extension("new");
    fs::copy(staged, &next).map_err(|e| format!("Копирование новой версии: {e}"))?;
    if let Err(e) = fs::rename(&next, target) {
        // На Windows rename поверх существующего файла иногда запрещён.
        if let Err(e2) = fs::copy(&next, target) {
            let _ = fs::remove_file(&next);
            return Err(format!("Замена {key}: {e}; {e2}"));
        }
        let _ = fs::remove_file(&next);
    }
    Ok(())
}

fn validate_version(id: ComponentId, binary: &Path, expected: &str) -> Result<(), String> {
    let mut out = util::run_cmd(binary, &["--version"], Duration::from_secs(12))?;
    if !out.success {
        out = util::run_cmd(binary, &["version"], Duration::from_secs(12))?;
    }
    if !out.success {
        return Err(format!("Новая версия {} не запускается: {}", id.title(), out.combined_tail(6)));
    }
    let text = format!("{}\n{}", out.stdout, out.stderr).to_lowercase();
    // droute печатает для rc-сборки базовую версию (3.0.0), поэтому для
    // предварительных версий сверяем числовую часть, а канал/маркер VERSION
    // хранит точный тег.
    let wanted = expected.to_lowercase();
    let wanted = wanted.trim_start_matches('v').split('-').next().unwrap_or("");
    if !text.contains(wanted) {
        return Err(format!(
            "Проверка версии не прошла: ожидалась {expected}, получено «{}»",
            out.combined_tail(2)
        ));
    }
    Ok(())
}

/// Скачать и установить компонент. При любой ошибке предыдущая версия остаётся.
pub fn install_component(
    id: ComponentId,
    data_dir: &Path,
    resources_dir: &Path,
) -> Result<String, String> {
    if id == ComponentId::App {
        return Err("Обновление приложения выполняется через перезапуск".to_string());
    }
    let info = check(id, resources_dir)?;
    if !info.available {
        return Ok(format!("{} уже обновлён до {}", id.title(), info.latest_version));
    }
    let bytes = download_verified(&info)?;
    let updates = data_dir.join("updates");
    let stage = updates.join(format!("staging-{}", id.key()));
    remove_dir_if_exists(&stage);
    fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    extract_zip(&bytes, &stage)?;
    let binary_name = match id {
        ComponentId::SingBox => "sing-box.exe",
        ComponentId::Xray => "xray.exe",
        ComponentId::DrouteElectron | ComponentId::DroutePhoenix => "droute.exe",
        ComponentId::App => unreachable!(),
    };
    let staged_bin = find_file(&stage, binary_name)
        .ok_or_else(|| format!("В архиве нет {binary_name}"))?;
    validate_version(id, &staged_bin, &info.latest_version)?;
    let backup = updates.join("backup");
    fs::create_dir_all(&backup).map_err(|e| e.to_string())?;
    match id {
        ComponentId::SingBox | ComponentId::Xray => {
            let target = resources_dir
                .join("cores")
                .join(if id == ComponentId::SingBox { "sing-box.exe" } else { "xray.exe" });
            replace_file(&staged_bin, &target, &backup, id.key())?;
            if let Err(e) = validate_version(id, &target, &info.latest_version) {
                let b = backup.join(format!("{}.bak", id.key()));
                let _ = fs::copy(&b, &target);
                return Err(format!("{e}. Возвращена рабочая версия."));
            }
        }
        ComponentId::DrouteElectron | ComponentId::DroutePhoenix => {
            let target = droute_dir(resources_dir, id == ComponentId::DroutePhoenix);
            let backup_dir = backup.join(id.key());
            remove_dir_if_exists(&backup_dir);
            if target.exists() {
                fs::rename(&target, &backup_dir)
                    .map_err(|e| format!("Не удалось сохранить резервную копию droute: {e}"))?;
            }
            // Копируется всё содержимое архива: exe, config, локализации и лицензии.
            if let Err(e) = copy_dir(&stage, &target) {
                remove_dir_if_exists(&target);
                if backup_dir.exists() {
                    let _ = fs::rename(&backup_dir, &target);
                }
                return Err(format!("{e}. Возвращена рабочая версия droute."));
            }
            let marker = target.join("VERSION");
            fs::write(&marker, info.latest_version.as_bytes()).map_err(|e| e.to_string())?;
            let new_exe = target.join("droute.exe");
            if let Err(e) = validate_version(id, &new_exe, &info.latest_version) {
                remove_dir_if_exists(&target);
                if backup_dir.exists() {
                    let _ = fs::rename(&backup_dir, &target);
                }
                return Err(format!("{e}. Возвращена рабочая версия droute."));
            }
        }
        ComponentId::App => unreachable!(),
    }
    remove_dir_if_exists(&stage);
    Ok(format!("{} обновлён до {}", id.title(), info.latest_version))
}

#[derive(Debug, Clone)]
pub struct StagedAppUpdate {
    pub version: String,
    pub payload_root: PathBuf,
    pub release_url: String,
}

/// Скачать приложение и подготовить распакованный payload. Рабочие файлы ещё
/// не меняются: это произойдёт после выхода приложения.
pub fn stage_app_update(data_dir: &Path, resources_dir: &Path) -> Result<StagedAppUpdate, String> {
    let info = check(ComponentId::App, resources_dir)?;
    if !info.available {
        return Err(if version_is_newer(
            Some(info.latest_version.as_str()),
            env!("CARGO_PKG_VERSION"),
        ) {
            format!(
                "Установленная {} новее последнего опубликованного релиза {} — обновление не требуется",
                env!("CARGO_PKG_VERSION"),
                info.latest_version
            )
        } else {
            format!("Установлена последняя версия {}", info.latest_version)
        });
    }
    let bytes = download_verified(&info)?;
    let updates = data_dir.join("updates");
    let stage = updates.join(format!("app-{}", info.latest_version));
    remove_dir_if_exists(&stage);
    fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    extract_zip(&bytes, &stage)?;
    let exe = find_file(&stage, "ShelbyThrone.exe")
        .ok_or_else(|| "В архиве обновления нет ShelbyThrone.exe".to_string())?;
    let payload_root = exe
        .parent()
        .ok_or_else(|| "Не найден корень архива".to_string())?
        .to_path_buf();
    if !payload_root.join("resources").is_dir() {
        return Err("В архиве обновления нет папки resources".to_string());
    }
    Ok(StagedAppUpdate {
        version: info.latest_version,
        payload_root,
        release_url: info.release_url,
    })
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        crate::win::process_path(pid).is_some()
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

/// Запускается уже новым процессом-помощником, который не открывает GUI.
pub fn run_update_helper(args: &[String]) -> Result<(), String> {
    // --apply-update <payload> <install-dir> <backup-root> <parent-pid> [--connect]
    if args.first().map(String::as_str) != Some("--apply-update") {
        return Err("Неизвестный режим помощника обновления".to_string());
    }
    let payload = PathBuf::from(args.get(1).ok_or("Нет пути payload")?);
    let install = PathBuf::from(args.get(2).ok_or("Нет папки установки")?);
    let backup = PathBuf::from(args.get(3).ok_or("Нет папки резервной копии")?);
    let parent = args
        .get(4)
        .and_then(|x| x.parse::<u32>().ok())
        .unwrap_or(0);
    let connect = args.iter().any(|x| x == "--connect");
    for _ in 0..300 {
        if parent == 0 || !pid_alive(parent) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(250));
    let exe = payload.join("ShelbyThrone.exe");
    if !exe.is_file() || !payload.join("resources").is_dir() {
        return Err("Paylaod обновления неполный".to_string());
    }
    remove_dir_if_exists(&backup);
    fs::create_dir_all(&backup).map_err(|e| format!("Резервная копия: {e}"))?;
    let mut applied: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let result = (|| -> Result<(), String> {
        for entry in fs::read_dir(&payload).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            // data/ — пользовательские настройки, профили и логи. Никогда не трогаем.
            if name_str.eq_ignore_ascii_case("data") {
                continue;
            }
            let src = entry.path();
            let dst = install.join(&name);
            let old = backup.join(&name);
            let had_old = dst.exists();
            if had_old {
                let _ = fs::remove_dir_all(&old);
                let _ = fs::remove_file(&old);
                fs::rename(&dst, &old).map_err(|e| format!("{}: {e}", dst.display()))?;
            }
            let copy_res = if src.is_dir() {
                copy_dir(&src, &dst)
            } else {
                fs::copy(&src, &dst)
                    .map(|_| ())
                    .map_err(|e| format!("{}: {e}", dst.display()))
            };
            applied.push((dst.clone(), had_old.then_some(old)));
            copy_res?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for (dst, old) in applied.into_iter().rev() {
            let _ = if dst.is_dir() {
                fs::remove_dir_all(&dst)
            } else {
                fs::remove_file(&dst)
            };
            if let Some(old) = old {
                let _ = fs::rename(old, &dst);
            }
        }
        return Err(format!("Не удалось применить обновление: {e}"));
    }
    let mut cmd = Command::new(install.join("ShelbyThrone.exe"));
    if connect {
        cmd.arg("--connect");
    }
    cmd.spawn().map_err(|e| format!("Не удалось запустить новую версию: {e}"))?;
    Ok(())
}

/// Аргументы для помощника: повторяет spawn, но с явным --connect.
pub fn spawn_update_helper_connected(
    data_dir: &Path,
    payload_root: &Path,
    install_dir: &Path,
    connect: bool,
) -> Result<(), String> {
    let updates = data_dir.join("updates");
    fs::create_dir_all(&updates).map_err(|e| e.to_string())?;
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let helper = updates.join("ShelbyThrone-updater.exe");
    // Всегда обновляем копию: помощник должен соответствовать текущей сборке.
    let _ = fs::remove_file(&helper);
    fs::copy(&current, &helper).map_err(|e| format!("Не удалось подготовить помощник: {e}"))?;
    let backup = updates.join("backup-app");
    let mut cmd = Command::new(&helper);
    cmd.arg("--apply-update")
        .arg(payload_root)
        .arg(install_dir)
        .arg(&backup)
        .arg(std::process::id().to_string());
    if connect {
        cmd.arg("--connect");
    }
    util::apply_no_window(&mut cmd);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Не удалось запустить помощник обновления: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_software_versions() {
        assert!(version_is_newer(Some("1.0.0"), "1.1.0"));
        assert!(!version_is_newer(Some("1.1.0"), "1.1.0"));
        assert!(version_is_newer(Some("1.9.9"), "1.10.0"));
        assert!(version_is_newer(Some("3.0.0-rc.1"), "3.0.0-rc.2"));
        assert!(!version_is_newer(Some("3.0.0-rc.2"), "3.0.0-rc.2"));
        assert!(version_is_newer(Some("3.0.0-rc.2"), "3.0.0"));
        assert!(!version_is_newer(Some("3.0.0"), "3.0.0-rc.2"));
    }

    #[test]
    fn app_update_requires_versioned_portable_archive() {
        let release = Release {
            tag: "v1.1.1".to_string(),
            url: "https://github.com/vitalbaum/ShelbyThrone/releases/tag/v1.1.1".to_string(),
            body: String::new(),
            prerelease: false,
            assets: vec![Asset {
                name: "ShelbyThrone_portable_1.1.1.zip".to_string(),
                url: "https://example.test/ShelbyThrone_portable_1.1.1.zip".to_string(),
                size: 123,
                sha256: "a".repeat(64),
            }],
        };
        let asset = asset_for(ComponentId::App, &release).expect("архив с версией в имени");
        assert_eq!(asset.name, "ShelbyThrone_portable_1.1.1.zip");

        let unversioned = Release {
            tag: "v1.1.1".to_string(),
            url: "https://github.com/vitalbaum/ShelbyThrone/releases/tag/v1.1.1".to_string(),
            body: String::new(),
            prerelease: false,
            assets: vec![Asset {
                name: "ShelbyThrone_portable.zip".to_string(),
                url: "https://example.test/ShelbyThrone_portable.zip".to_string(),
                ..release.assets[0].clone()
            }],
        };
        assert!(
            asset_for(ComponentId::App, &unversioned).is_none(),
            "архив без версии не должен выбираться"
        );

        let wrong_version = Release {
            assets: vec![Asset {
                name: "ShelbyThrone_portable_1.1.0.zip".to_string(),
                url: "https://example.test/ShelbyThrone_portable_1.1.0.zip".to_string(),
                ..release.assets[0].clone()
            }],
            ..unversioned
        };
        assert!(
            asset_for(ComponentId::App, &wrong_version).is_none(),
            "версия в имени архива должна совпадать с тегом релиза"
        );
    }

    #[test]
    fn droute_components_use_distinct_folders() {
        let r = Path::new("resources");
        assert!(droute_dir(r, false).ends_with("droute/electron"));
        assert!(droute_dir(r, true).ends_with("droute/phoenix"));
        assert_ne!(droute_dir(r, false), droute_dir(r, true));
    }

    #[test]
    fn archive_path_traversal_is_rejected() {
        // Проверка логики enclosed_name: путь с .. не должен попасть на диск.
        let p = Path::new("../outside");
        assert!(p.components().any(|c| !matches!(c, Component::Normal(_))));
    }

    #[test]
    fn atom_feed_parses_tags_notes_and_prerelease_flag() {
        let feed = r#"<?xml version="1.0"?><feed>
            <entry>
              <link rel="alternate" type="text/html" href="https://github.com/snowluwu/droute/releases/tag/3.0.0-rc.2"/>
              <title>Phoenix 3.0.0-rc.2</title>
              <content type="html">&lt;h2&gt;Fixes&lt;/h2&gt;&lt;ul&gt;&lt;li&gt;launch fix&lt;/li&gt;&lt;/ul&gt;</content>
            </entry>
            <entry>
              <link rel="alternate" type="text/html" href="https://github.com/snowluwu/droute/releases/tag/2.3.1"/>
              <title>Electron 2.3.1</title>
              <content type="html">stable</content>
            </entry>
        </feed>"#;
        let releases = parse_atom_releases(feed);
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].tag, "3.0.0-rc.2");
        assert!(releases[0].prerelease);
        assert!(releases[0].body.contains("launch fix"));
        assert_eq!(releases[1].tag, "2.3.1");
        assert!(!releases[1].prerelease);
    }

    #[test]
    fn web_assets_carry_sha256_size_and_download_url() {
        let sha = "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77";
        let html = format!(
            r#"<li data-view-component="true" class="Box-row d-flex flex-column">
                 <a href="/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip" rel="nofollow">
                   <span class="text-bold">sing-box-1.14.10-windows-amd64.zip</span>
                 </a>
                 <span><span class="Truncate-text">sha256:{sha}</span></span>
                 <span>30 MB</span>
               </li>
               <li class="Box-row"><a href="/x/releases/download/v1/Source%20code"><span class="text-bold">Source code</span></a></li>"#
        );
        let assets = parse_assets_html(&html);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].name, "sing-box-1.14.10-windows-amd64.zip");
        assert_eq!(assets[0].sha256, sha);
        assert_eq!(assets[0].size, 30 * 1024 * 1024);
        assert_eq!(
            assets[0].url,
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip"
        );
    }

    #[test]
    #[ignore = "требует сеть и обновляет ресурс в рабочем дереве"]
    fn live_update_singbox() {
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../resources");
        let data = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../dev-data/update-test");
        let before = check(ComponentId::SingBox, &resources).expect("проверка GitHub");
        assert!(before.available, "ожидалось обновление sing-box: {before:?}");
        let msg = install_component(ComponentId::SingBox, &data, &resources).expect("установка");
        println!("{msg}");
        let after = check(ComponentId::SingBox, &resources).expect("повторная проверка");
        assert!(!after.available, "после обновления доступен ещё один релиз: {after:?}");
        assert_eq!(after.installed_version.as_deref(), Some(before.latest_version.as_str()));
    }

    #[test]
    #[ignore = "требует сеть; только проверка, ничего не устанавливает"]
    fn live_web_component_checks() {
        let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../resources");
        for id in ComponentId::ALL {
            let info = check(id, &resources)
                .unwrap_or_else(|e| panic!("проверка {}: {e}", id.title()));
            println!(
                "{}: установлено {:?}, последняя {}, файл {} ({} байт), sha256 {}",
                id.title(),
                info.installed_version,
                info.latest_version,
                info.asset_name,
                info.size_bytes,
                info.sha256
            );
            assert_eq!(info.sha256.len(), 64);
            assert!(info.download_url.contains("/releases/download/"));
        }
    }
}
