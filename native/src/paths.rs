//! Определение каталогов данных и ресурсов по CONTRACT.md §1.

use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
}

pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Каталог данных: SHELBY_DATA_DIR → (debug) <project_root>/dev-data → (release) <exe_dir>/data.
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(v) = std::env::var("SHELBY_DATA_DIR") {
        let v = v.trim();
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    if cfg!(debug_assertions) {
        return manifest_dir()
            .parent()
            .map(|p| p.join("dev-data"))
            .unwrap_or_else(|| manifest_dir().join("dev-data"));
    }
    exe_dir()
        .map(|d| d.join("data"))
        .unwrap_or_else(|| manifest_dir().join("data"))
}

fn push_unique(list: &mut Vec<PathBuf>, p: PathBuf) {
    if !list.iter().any(|x| x == &p) {
        list.push(p);
    }
}

/// Кандидаты каталога ресурсов в порядке приоритета CONTRACT.md §1.
pub fn resource_candidates() -> Vec<PathBuf> {
    let mut c: Vec<PathBuf> = Vec::new();
    if let Ok(v) = std::env::var("SHELBY_RESOURCES_DIR") {
        let v = v.trim();
        if !v.is_empty() {
            push_unique(&mut c, PathBuf::from(v));
        }
    }
    if let Some(exe) = exe_dir() {
        push_unique(&mut c, exe.join("resources"));
        if let Some(p) = exe.parent() {
            push_unique(&mut c, p.join("resources"));
            if let Some(pp) = p.parent() {
                push_unique(&mut c, pp.join("resources"));
            }
        }
    }
    let manifest = manifest_dir();
    push_unique(&mut c, manifest.join("resources"));
    if let Some(p) = manifest.parent() {
        push_unique(&mut c, p.join("resources"));
    }
    c
}

/// Первый существующий каталог ресурсов; иначе последний кандидат (чтобы UI показал путь и «ядра не найдены»).
pub fn resolve_resources_dir() -> PathBuf {
    let candidates = resource_candidates();
    for c in &candidates {
        if c.is_dir() {
            return std::fs::canonicalize(c).unwrap_or_else(|_| c.clone());
        }
    }
    let fallback = candidates
        .last()
        .cloned()
        .unwrap_or_else(|| manifest_dir().join("resources"));
    // В debugfallback: CARGO_MANIFEST_DIR/../resources = ShelbyThrone_src/resources — это то, что нужно.
    fallback
}

pub fn is_portable(data_dir: &Path) -> bool {
    let flag_in_data = data_dir.join("portable.flag").exists();
    let flag_near_exe = exe_dir()
        .map(|d| d.join("portable.flag").exists())
        .unwrap_or(false);
    if flag_in_data || flag_near_exe {
        return true;
    }
    if cfg!(debug_assertions) {
        return false;
    }
    exe_dir()
        .map(|d| d.join("data") == data_dir)
        .unwrap_or(false)
}

pub fn ensure_dirs(data_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::create_dir_all(data_dir.join("runtime"))?;
    std::fs::create_dir_all(data_dir.join("logs"))?;
    std::fs::create_dir_all(data_dir.join("rulesets"))?;
    Ok(())
}

pub fn exe_file(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

pub fn sing_box_path(resources_dir: &Path) -> PathBuf {
    resources_dir.join("cores").join(exe_file("sing-box"))
}

pub fn xray_path(resources_dir: &Path) -> PathBuf {
    resources_dir.join("cores").join(exe_file("xray"))
}

pub fn core_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("core.log")
}
pub fn xray_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("xray.log")
}
pub fn app_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("app.log")
}
pub fn sing_box_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime").join("sing-box.json")
}
pub fn xray_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime").join("xray.json")
}
pub fn proxy_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("system_proxy_backup.json")
}
