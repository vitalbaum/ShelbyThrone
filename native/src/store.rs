//! Загрузка и сохранение данных приложения в data-dir (атомарная запись JSON).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::models::{
    PersistedState, ProfileInternal, RegistryEntry, RouteMode, RuleSetInfo, Settings, Subscription, TunStack,
    DEFAULT_CLASH_PORT, DEFAULT_MIXED_PORT, DEFAULT_RULESET,
};
use crate::util;

fn schema_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilesFile {
    #[serde(default = "schema_one")]
    pub schema_version: u32,
    #[serde(default)]
    pub profiles: Vec<ProfileInternal>,
}

impl Default for ProfilesFile {
    fn default() -> Self {
        Self {
            schema_version: 1,
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionsFile {
    #[serde(default = "schema_one")]
    pub schema_version: u32,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
}

impl Default for SubscriptionsFile {
    fn default() -> Self {
        Self {
            schema_version: 1,
            subscriptions: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------

pub fn sanitize_settings(s: &mut Settings) -> bool {
    let mut changed = false;
    let appearance = s.appearance.trim().to_ascii_lowercase();
    let appearance = match appearance.as_str() {
        "black" | "polar" | "ember" | "forest" | "violet" | "paper" => appearance,
        _ => "polar".to_string(),
    };
    if s.appearance != appearance {
        s.appearance = appearance;
        changed = true;
    }
    // 1.0.0 сохраняла mixed как стандартный стек TUN. На части Windows-систем
    // mixed ломает весь исходящий трафик (особенно при включённом «весь трафик»).
    // Один раз переносим старую настройку на gVisor; явный выбор пользователя
    // после этой миграции больше не перезаписываем.
    if s.config_version < 2 {
        if s.tun_enabled && s.tun_stack == TunStack::Mixed {
            s.tun_stack = TunStack::Gvisor;
        }
        s.config_version = 2;
        changed = true;
    }
    // Режим «Всё напрямую» убран из интерфейса: старые настройки
    // переводим в понятное безопасное состояние.
    if s.mode == RouteMode::Direct {
        s.mode = RouteMode::Selected;
        changed = true;
    }
    if !(1024..=65535).contains(&s.mixed_port) {
        s.mixed_port = DEFAULT_MIXED_PORT;
        changed = true;
    }
    if !(1024..=65535).contains(&s.clash_port) {
        s.clash_port = DEFAULT_CLASH_PORT;
        changed = true;
    }
    if s.mixed_port == s.clash_port {
        s.clash_port = if s.mixed_port == DEFAULT_CLASH_PORT {
            DEFAULT_CLASH_PORT + 1
        } else {
            DEFAULT_CLASH_PORT
        };
        changed = true;
    }
    if !(576..=9000).contains(&s.mtu) {
        s.mtu = 1400;
        changed = true;
    }
    let dns = s.dns_server.trim().to_string();
    if dns.is_empty() {
        s.dns_server = "1.1.1.1".to_string();
        changed = true;
    } else if dns != s.dns_server {
        s.dns_server = dns;
        changed = true;
    }
    changed
}

pub fn load_settings(data_dir: &Path) -> Settings {
    let path = data_dir.join("settings.json");
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<Settings>(&bytes) {
            Ok(mut s) => {
                if sanitize_settings(&mut s) {
                    util::app_log(
                        data_dir,
                        "warn",
                        "settings.json: некорректные значения исправлены на допустимые",
                    );
                }
                s
            }
            Err(e) => {
                util::app_log(
                    data_dir,
                    "warn",
                    &format!("settings.json повреждён ({e}), используются настройки по умолчанию"),
                );
                Settings::default()
            }
        },
        Err(_) => Settings::default(),
    }
}

pub fn save_settings(data_dir: &Path, settings: &Settings) -> Result<(), String> {
    util::write_json(&data_dir.join("settings.json"), settings)
}

// ---------------------------------------------------------------------------
// Профили
// ---------------------------------------------------------------------------

pub fn load_profiles(data_dir: &Path) -> Vec<ProfileInternal> {
    let path = data_dir.join("profiles.json");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    // Основной формат — объект с массивом profiles; поддерживаем и «голый» массив.
    let mut out: Vec<ProfileInternal> = Vec::new();
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            util::app_log(
                data_dir,
                "warn",
                &format!("profiles.json повреждён ({e}), профили не загружены"),
            );
            return Vec::new();
        }
    };
    let arr = if let Some(a) = value.get("profiles").and_then(|v| v.as_array()) {
        a.clone()
    } else if let Some(a) = value.as_array() {
        a.clone()
    } else {
        Vec::new()
    };
    for item in arr {
        match serde_json::from_value::<ProfileInternal>(item.clone()) {
            Ok(p) => {
                if !p.profile.id.is_empty() {
                    out.push(p);
                }
            }
            Err(e) => util::app_log(
                data_dir,
                "warn",
                &format!("profiles.json: пропущена некорректная запись профиля ({e})"),
            ),
        }
    }
    out
}

pub fn save_profiles(data_dir: &Path, profiles: &[ProfileInternal]) -> Result<(), String> {
    let file = ProfilesFile {
        schema_version: 1,
        profiles: profiles.to_vec(),
    };
    util::write_json(&data_dir.join("profiles.json"), &file)
}

// ---------------------------------------------------------------------------
// Подписки
// ---------------------------------------------------------------------------

pub fn load_subscriptions(data_dir: &Path) -> Vec<Subscription> {
    let path = data_dir.join("subscriptions.json");
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            util::app_log(
                data_dir,
                "warn",
                &format!("subscriptions.json повреждён ({e}), подписки не загружены"),
            );
            return Vec::new();
        }
    };
    let arr = if let Some(a) = value.get("subscriptions").and_then(|v| v.as_array()) {
        a.clone()
    } else if let Some(a) = value.as_array() {
        a.clone()
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for item in arr {
        match serde_json::from_value::<Subscription>(item.clone()) {
            Ok(s) if !s.id.is_empty() => out.push(s),
            _ => {}
        }
    }
    out
}

pub fn save_subscriptions(data_dir: &Path, subs: &[Subscription]) -> Result<(), String> {
    let file = SubscriptionsFile {
        schema_version: 1,
        subscriptions: subs.to_vec(),
    };
    util::write_json(&data_dir.join("subscriptions.json"), &file)
}

// ---------------------------------------------------------------------------
// state.json
// ---------------------------------------------------------------------------

pub fn load_state(data_dir: &Path) -> PersistedState {
    let path = data_dir.join("state.json");
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<PersistedState>(&bytes) {
            Ok(mut s) => {
                if s.enabled_rule_sets.is_none() {
                    s.enabled_rule_sets = Some(vec![DEFAULT_RULESET.to_string()]);
                }
                s
            }
            Err(e) => {
                util::app_log(
                    data_dir,
                    "warn",
                    &format!("state.json повреждён ({e}), состояние сброшено"),
                );
                default_state()
            }
        },
        Err(_) => default_state(),
    }
}

fn default_state() -> PersistedState {
    PersistedState {
        enabled_rule_sets: Some(vec![DEFAULT_RULESET.to_string()]),
        ..Default::default()
    }
}

pub fn save_state(data_dir: &Path, state: &PersistedState) -> Result<(), String> {
    util::write_json(&data_dir.join("state.json"), state)
}

// ---------------------------------------------------------------------------
// Реестры наборов правил
// ---------------------------------------------------------------------------

fn sanitize_file_name(file: &str) -> Option<String> {
    if file.is_empty()
        || file.contains('/')
        || file.contains('\\')
        || file.contains("..")
        || file.starts_with('.')
    {
        return None;
    }
    Some(file.to_string())
}

pub fn load_registry(path: &Path) -> Vec<RegistryEntry> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(a) = value
        .get("rulesets")
        .or_else(|| value.get("entries"))
        .and_then(|v| v.as_array())
    {
        a.clone()
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Ok(e) = serde_json::from_value::<RegistryEntry>(item) {
            if !e.id.is_empty() && sanitize_file_name(&e.file).is_some() {
                out.push(e);
            }
        }
    }
    out
}

pub fn save_imported_registry(data_dir: &Path, entries: &[RegistryEntry]) -> Result<(), String> {
    util::write_json(&data_dir.join("rulesets").join("registry.json"), &entries)
}

#[derive(Debug, Clone)]
pub struct RuleSetRecord {
    pub info: RuleSetInfo,
    pub path: PathBuf,
}

/// Все доступные наборы правил: встроенные (resources/rulesets/registry.json) + импортированные
/// (data/rulesets/registry.json). Отсутствующие файлы пропускаются.
pub fn list_rule_sets(
    data_dir: &Path,
    resources_dir: &Path,
    enabled: &[String],
) -> Vec<RuleSetRecord> {
    let mut out: Vec<RuleSetRecord> = Vec::new();
    let resource_dir = resources_dir.join("rulesets");
    let data_rules_dir = data_dir.join("rulesets");
    let mut seen_ids: Vec<String> = Vec::new();

    let mut push_entry = |entry: &RegistryEntry, dir: &Path, category_override: Option<&str>| {
        if seen_ids.iter().any(|id| id == &entry.id) {
            return;
        }
        let Some(file_name) = sanitize_file_name(&entry.file) else {
            return;
        };
        let path = dir.join(&file_name);
        let meta = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => m,
            _ => return,
        };
        seen_ids.push(entry.id.clone());
        let category = category_override
            .map(|c| c.to_string())
            .unwrap_or_else(|| {
                if entry.category.is_empty() {
                    "custom".to_string()
                } else {
                    entry.category.clone()
                }
            });
        let name = if entry.name.trim().is_empty() {
            entry.id.clone()
        } else {
            entry.name.clone()
        };
        out.push(RuleSetRecord {
            info: RuleSetInfo {
                id: entry.id.clone(),
                name,
                description: entry.description.clone(),
                category,
                source: entry.source.clone(),
                file_name,
                size_bytes: meta.len(),
                enabled: enabled.iter().any(|id| id == &entry.id),
                entry_count: entry.entry_count,
            },
            path,
        });
    };

    for entry in load_registry(&resource_dir.join("registry.json")) {
        // Записи с category "imported" во встроенном реестре не ожидаются — сохраняем как есть.
        push_entry(&entry, &resource_dir, None);
    }
    for entry in load_registry(&data_rules_dir.join("registry.json")) {
        let category = if entry.category == "local" { Some("local") } else { Some("imported") };
        push_entry(&entry, &data_rules_dir, category);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_settings() -> Settings {
        Settings {
            tun_enabled: true,
            tun_stack: TunStack::Mixed,
            config_version: 1,
            ..Settings::default()
        }
    }

    #[test]
    fn old_mixed_tun_is_migrated_to_gvisor_once() {
        let mut s = old_settings();
        assert!(sanitize_settings(&mut s));
        assert_eq!(s.tun_stack, TunStack::Gvisor);
        assert_eq!(s.config_version, 2);
        // Повторная загрузка не должна менять выбор пользователя.
        s.tun_stack = TunStack::Mixed;
        assert!(!sanitize_settings(&mut s));
        assert_eq!(s.tun_stack, TunStack::Mixed, "после миграции Mixed остаётся выбором пользователя");
    }

    #[test]
    fn default_tun_stack_is_gvisor() {
        let s = Settings::default();
        assert_eq!(s.tun_stack, TunStack::Gvisor);
        assert_eq!(s.config_version, 2);
        assert_eq!(s.discord_branch, crate::models::DiscordBranch::Electron);
    }

    #[test]
    fn appearance_theme_is_validated() {
        let mut s = Settings::default();
        for theme in ["black", "polar", "ember", "forest", "violet", "paper"] {
            s.appearance = theme.to_string();
            assert!(!sanitize_settings(&mut s));
            assert_eq!(s.appearance, theme);
        }
        s.appearance = "neon".to_string();
        assert!(sanitize_settings(&mut s));
        assert_eq!(s.appearance, "polar");
    }
}
