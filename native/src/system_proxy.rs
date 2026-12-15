//! Системный прокси Windows: реестр HKCU Internet Settings, резервная копия, уведомление WinINet.
//! На не-Windows — заглушки.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::models::now_ms;
use crate::paths;
use crate::util;

pub const PROXY_OVERRIDE: &str = "<local>;localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxySnapshot {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
}

impl ProxySnapshot {
    pub fn enabled(&self) -> bool {
        self.proxy_enable.unwrap_or(0) != 0
    }
    pub fn is_our_server(&self, server: &str) -> bool {
        self.enabled() && self.proxy_server.as_deref() == Some(server)
    }
    pub fn human(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.enabled() {
            parts.push(format!(
                "прокси включён: {}",
                self.proxy_server.clone().unwrap_or_else(|| "—".to_string())
            ));
        } else {
            parts.push("прокси выключен".to_string());
        }
        match &self.proxy_override {
            Some(o) if !o.trim().is_empty() => {
                parts.push(format!("исключения: {}", util::truncate_chars(o, 140)))
            }
            _ => parts.push("исключения: не заданы".to_string()),
        }
        if let Some(pac) = &self.auto_config_url {
            if !pac.trim().is_empty() {
                parts.push(format!("PAC: {}", util::truncate_chars(pac, 100)));
            }
        }
        parts.join("; ")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyBackup {
    pub active: bool,
    pub saved_at: u64,
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
    pub applied_server: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Наш прокси был активен и восстановлен из резервной копии.
    Restored,
    /// Резервной копии нет — ничего не делали.
    NoBackup,
    /// Текущие настройки уже не наши — чужие изменения не затронуты.
    SkippedForeign,
    /// Не Windows.
    Unsupported,
}

impl RestoreOutcome {
    pub fn describe(&self) -> &'static str {
        match self {
            RestoreOutcome::Restored => "прежние настройки прокси восстановлены",
            RestoreOutcome::NoBackup => "резервной копии прокси нет",
            RestoreOutcome::SkippedForeign => {
                "настройки прокси изменены другим приложением — не трогаем"
            }
            RestoreOutcome::Unsupported => "системный прокси поддерживается только в Windows",
        }
    }
}

pub fn our_server(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

pub fn load_backup(data_dir: &Path) -> Option<ProxyBackup> {
    util::read_json::<ProxyBackup>(&paths::proxy_backup_path(data_dir))
}

fn save_backup(data_dir: &Path, backup: &ProxyBackup) -> Result<(), String> {
    util::write_json(&paths::proxy_backup_path(data_dir), backup)
}

// ---------------------------------------------------------------------------
// Windows-реализация
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ};
    use winreg::{RegKey, RegValue};

    const KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn open() -> Result<RegKey, String> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(KEY_PATH, KEY_READ | KEY_WRITE)
            .map_err(|e| format!("Не удалось открыть настройки прокси в реестре: {e}"))
    }

    fn get_u32(key: &RegKey, name: &str) -> Option<u32> {
        if let Ok(v) = key.get_value::<u32, _>(name) {
            return Some(v);
        }
        key.get_value::<String, _>(name)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
    }

    fn get_str(key: &RegKey, name: &str) -> Option<String> {
        key.get_value::<String, _>(name).ok()
    }

    fn set_dword(key: &RegKey, name: &str, value: u32) -> std::io::Result<()> {
        key.set_raw_value(
            name,
            &RegValue {
                bytes: value.to_le_bytes().to_vec(),
                vtype: REG_DWORD,
            },
        )
    }

    fn set_sz(key: &RegKey, name: &str, value: &str) -> std::io::Result<()> {
        let bytes: Vec<u8> = value
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|c| c.to_le_bytes())
            .collect();
        key.set_raw_value(
            name,
            &RegValue {
                bytes,
                vtype: REG_SZ,
            },
        )
    }

    fn delete(key: &RegKey, name: &str) {
        let _ = key.delete_value(name);
    }

    pub fn current() -> Result<ProxySnapshot, String> {
        let key = open()?;
        Ok(ProxySnapshot {
            proxy_enable: get_u32(&key, "ProxyEnable"),
            proxy_server: get_str(&key, "ProxyServer"),
            proxy_override: get_str(&key, "ProxyOverride"),
            auto_config_url: get_str(&key, "AutoConfigURL"),
        })
    }

    fn write_snapshot(s: &ProxySnapshot) -> Result<(), String> {
        let key = open()?;
        match s.proxy_enable {
            Some(v) => set_dword(&key, "ProxyEnable", v).map_err(|e| format!("Реестр: {e}"))?,
            None => delete(&key, "ProxyEnable"),
        }
        match &s.proxy_server {
            Some(v) => set_sz(&key, "ProxyServer", v).map_err(|e| format!("Реестр: {e}"))?,
            None => delete(&key, "ProxyServer"),
        }
        match &s.proxy_override {
            Some(v) => set_sz(&key, "ProxyOverride", v).map_err(|e| format!("Реестр: {e}"))?,
            None => delete(&key, "ProxyOverride"),
        }
        match &s.auto_config_url {
            Some(v) => set_sz(&key, "AutoConfigURL", v).map_err(|e| format!("Реестр: {e}"))?,
            None => delete(&key, "AutoConfigURL"),
        }
        Ok(())
    }

    pub fn notify_wininet() -> bool {
        use std::ffi::c_void;
        use windows_sys::Win32::Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_PROXY_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH,
            INTERNET_OPTION_SETTINGS_CHANGED,
        };
        unsafe {
            let a = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null::<c_void>(),
                0,
            );
            let b = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
                std::ptr::null::<c_void>(),
                0,
            );
            let c = InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null::<c_void>(),
                0,
            );
            a != 0 || b != 0 || c != 0
        }
    }

    pub fn apply(data_dir: &Path, port: u16) -> Result<ProxySnapshot, String> {
        let current = current()?;
        let server = our_server(port);
        let mut backup = load_backup(data_dir).unwrap_or_default();
        if !backup.active {
            backup = ProxyBackup {
                active: true,
                saved_at: now_ms(),
                proxy_enable: current.proxy_enable,
                proxy_server: current.proxy_server.clone(),
                proxy_override: current.proxy_override.clone(),
                auto_config_url: current.auto_config_url.clone(),
                applied_server: Some(server.clone()),
            };
        } else {
            backup.applied_server = Some(server.clone());
        }
        save_backup(data_dir, &backup)?;
        let target = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some(server.clone()),
            proxy_override: Some(PROXY_OVERRIDE.to_string()),
            auto_config_url: None,
        };
        if let Err(e) = write_snapshot(&target) {
            // Откат: пытаемся вернуть прежние значения.
            let _ = write_snapshot(&current);
            let _ = notify_wininet();
            return Err(format!("Не удалось применить системный прокси: {e}"));
        }
        notify_wininet();
        Ok(target)
    }

    pub fn restore(data_dir: &Path) -> Result<RestoreOutcome, String> {
        let Some(mut backup) = load_backup(data_dir) else {
            return Ok(RestoreOutcome::NoBackup);
        };
        if !backup.active {
            return Ok(RestoreOutcome::NoBackup);
        }
        let current = current()?;
        let ours = backup
            .applied_server
            .as_deref()
            .map(|s| current.is_our_server(s))
            .unwrap_or(false);
        if !ours {
            backup.active = false;
            let _ = save_backup(data_dir, &backup);
            return Ok(RestoreOutcome::SkippedForeign);
        }
        let saved = ProxySnapshot {
            proxy_enable: backup.proxy_enable,
            proxy_server: backup.proxy_server.clone(),
            proxy_override: backup.proxy_override.clone(),
            auto_config_url: backup.auto_config_url.clone(),
        };
        write_snapshot(&saved)?;
        notify_wininet();
        backup.active = false;
        save_backup(data_dir, &backup)?;
        Ok(RestoreOutcome::Restored)
    }

    pub fn recover_on_startup(data_dir: &Path) -> Result<bool, String> {
        // Если после прошлого запуска в реестре остался наш «мёртвый» прокси — возвращаем прежние настройки.
        match restore(data_dir)? {
            RestoreOutcome::Restored => Ok(true),
            _ => Ok(false),
        }
    }
}

// ---------------------------------------------------------------------------
// Заглушки для не-Windows
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn current() -> Result<ProxySnapshot, String> {
        Err("Системный прокси поддерживается только в Windows.".to_string())
    }
    pub fn notify_wininet() -> bool {
        false
    }
    pub fn apply(_data_dir: &Path, _port: u16) -> Result<ProxySnapshot, String> {
        Err("Системный прокси поддерживается только в Windows.".to_string())
    }
    pub fn restore(_data_dir: &Path) -> Result<RestoreOutcome, String> {
        Ok(RestoreOutcome::Unsupported)
    }
    pub fn recover_on_startup(_data_dir: &Path) -> Result<bool, String> {
        Ok(false)
    }
}

pub use imp::{apply, current, notify_wininet, recover_on_startup, restore};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_has_no_spaces_and_local_entries() {
        assert!(!PROXY_OVERRIDE.contains(' '));
        for required in ["<local>", "localhost", "127.*", "10.*", "192.168.*", "*.local"] {
            assert!(PROXY_OVERRIDE.contains(required), "нет {required}");
        }
    }

    #[test]
    fn snapshot_is_our_server() {
        let s = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("127.0.0.1:20808".into()),
            ..Default::default()
        };
        assert!(s.is_our_server("127.0.0.1:20808"));
        assert!(!s.is_our_server("127.0.0.1:20809"));
        let off = ProxySnapshot {
            proxy_enable: Some(0),
            proxy_server: Some("127.0.0.1:20808".into()),
            ..Default::default()
        };
        assert!(!off.is_our_server("127.0.0.1:20808"));
    }
}
