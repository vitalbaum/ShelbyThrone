//! Центральное состояние приложения и бизнес-логика: настройки, профили, подписки, правила,
//! жизненный цикл ядер (sing-box + Xray-помощник), системный прокси, импорт, тесты задержки.

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config_singbox::{self, ConfigInput, RuleSetRef};
use crate::config_xray;
use crate::http;
use crate::models::*;
use crate::parse;
use crate::paths;
use crate::store;
use crate::system_proxy;
use crate::util;

/// Как часто проверяем активный выход, сколько ошибок подряд терпим и как
/// быстро разрешаем следующее автопереключение. Четыре ошибки с интервалом
/// две секунды — это примерно 6–8 секунд, а не две минуты, как было раньше.
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(2);
const HEALTH_FAILURE_THRESHOLD: u32 = 4;
const AUTO_SWITCH_COOLDOWN: Duration = Duration::from_secs(10);
/// Проверка оборвавшегося сервера поднимает отдельное временное ядро,
/// поэтому делаем её реже, чем лёгкий TCP-пинг: раз в 30 секунд.
const RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Если после возврата на «оживший» сервер он снова не прошёл проверку,
/// не дёргаем его каждые пять секунд: даём маршруту минуту на стабилизацию.
const RECOVERY_RETRY_AFTER_BOUNCE: Duration = Duration::from_secs(60);

pub struct CoreRuntime {
    pub phase: CorePhase,
    pub message: String,
    pub last_error: Option<String>,
    pub started_at: Option<u64>,
    pub system_proxy_applied: bool,
    pub tun_active: bool,
    pub sing_box: Option<Child>,
    pub xray: Option<Child>,
    pub xray_port: Option<u16>,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub download_total: u64,
    pub upload_total: u64,
    pub download_rate: u64,
    pub upload_rate: u64,
    pub connections: u32,
    pub stats_mark: Option<(Instant, u64, u64)>,
    /// Ядро запущено мастером без VPN-профиля (только локальный inbound).
    pub inbound_only: bool,
    /// Автопереключение сервера: неудачные проверки доступности сервера и время последней проверки/смены.
    pub health_failures: u32,
    pub health_probe_at: Option<Instant>,
    pub last_auto_switch: Option<Instant>,
    /// Сервер, который оборвался и на который нужно вернуться, как только
    /// его порт снова начнёт отвечать. Живёт только до ручного выбора профиля.
    pub auto_recovery_target: Option<String>,
    pub recovery_probe_at: Option<Instant>,
    /// Последний удачный возврат: (id, когда). Используется как антидребезг.
    pub recent_recovery: Option<(String, Instant)>,
    /// После каждого подключения заново определяем страну выхода (важно для каскадов).
    pub exit_lookup_pending: bool,
}

impl Default for CoreRuntime {
    fn default() -> Self {
        Self {
            phase: CorePhase::Stopped,
            message: "Отключено".to_string(),
            last_error: None,
            started_at: None,
            system_proxy_applied: false,
            tun_active: false,
            sing_box: None,
            xray: None,
            xray_port: None,
            active_profile_id: None,
            active_profile_name: None,
            download_total: 0,
            upload_total: 0,
            download_rate: 0,
            upload_rate: 0,
            connections: 0,
            stats_mark: None,
            inbound_only: false,
            health_failures: 0,
            health_probe_at: None,
            last_auto_switch: None,
            auto_recovery_target: None,
            recovery_probe_at: None,
            recent_recovery: None,
            exit_lookup_pending: false,
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupRulesFile {
    entry: RegistryEntry,
    srs_base64: String,
    #[serde(default)]
    source_json_base64: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupBundle {
    format: String,
    version: u32,
    created_at: u64,
    settings: Settings,
    profiles: Vec<ProfileInternal>,
    subscriptions: Vec<Subscription>,
    state: PersistedState,
    #[serde(default)]
    rules_files: Vec<BackupRulesFile>,
}

pub struct Inner {
    pub settings: Settings,
    pub profiles: Vec<ProfileInternal>,
    pub subscriptions: Vec<Subscription>,
    pub active_profile_id: Option<String>,
    pub enabled_rule_sets: Vec<String>,
    pub domain_rules: Vec<DomainRule>,
    pub app_rules: Vec<AppRule>,
    pub imported_registry: Vec<RegistryEntry>,
    pub doctor: Option<DoctorReport>,
    pub runtime: CoreRuntime,
    pub rule_sets_revision: u64,
}

impl Inner {
    pub fn active_profile(&self) -> Option<&ProfileInternal> {
        self.active_profile_id
            .as_ref()
            .and_then(|id| self.profiles.iter().find(|p| &p.profile.id == id))
    }
}

pub struct ImportAddResult {
    pub imported: u32,
    pub failed: u32,
    pub errors: Vec<String>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub resources_dir: PathBuf,
    pub portable: bool,
    pub is_admin: bool,
    pub cores: Mutex<CoresInfo>,
    pub version: String,
    pub inner: Mutex<Inner>,
    pub op_lock: Mutex<()>,
    /// Сериализует установку/снятие Discord-интеграции с выходом из приложения.
    /// Без этого фоновый наблюдатель мог успеть загрузить перехват уже после
    /// того, как выход начал возвращать Discord в исходное состояние.
    pub discord_lock: Mutex<()>,
    /// Выход может быть запрошен одновременно крестиком, треем и `run()`.
    /// Тяжёлую остановку выполняем ровно один раз.
    pub shutdown_started: AtomicBool,
    /// Кэш списка правил: не читает файлы на каждый кадр/опрос.
    pub rule_sets_cache: Mutex<(u64, Vec<RuleSetInfo>)>,
    /// Временные проверки профилей поднимают собственные ядра, поэтому их
    /// нельзя запускать параллельно: иначе они будут спорить за порты/память.
    pub probe_lock: Mutex<()>,
}

// ---------------------------------------------------------------------------
// Вспомогательные функции
// ---------------------------------------------------------------------------

fn parse_singbox_version(s: &str) -> Option<String> {
    s.lines().find_map(|l| {
        l.trim()
            .strip_prefix("sing-box version ")
            .map(|rest| rest.split_whitespace().next().unwrap_or("").to_string())
    }).filter(|v| !v.is_empty())
}

fn parse_xray_version(s: &str) -> Option<String> {
    s.lines().find_map(|l| {
        let t = l.trim();
        if t.starts_with("Xray ") {
            t.split_whitespace().nth(1).map(|v| v.trim_start_matches('v').to_string())
        } else {
            None
        }
    }).filter(|v| !v.is_empty())
}

fn detect_cores(resources_dir: &Path) -> CoresInfo {
    let sb = paths::sing_box_path(resources_dir);
    let xr = paths::xray_path(resources_dir);
    let sb_avail = sb.is_file();
    let xr_avail = xr.is_file();
    let sb_ver = if sb_avail {
        util::run_cmd(&sb, &["version"], Duration::from_secs(6))
            .ok()
            .and_then(|o| parse_singbox_version(&o.stdout))
    } else {
        None
    };
    let xr_ver = if xr_avail {
        util::run_cmd(&xr, &["version"], Duration::from_secs(6))
            .ok()
            .and_then(|o| parse_xray_version(&o.stdout))
    } else {
        None
    };
    CoresInfo {
        sing_box: CoreInfo {
            name: "sing-box".to_string(),
            available: sb_avail,
            version: sb_ver,
            path: Some(sb.to_string_lossy().to_string()),
        },
        xray: CoreInfo {
            name: "xray".to_string(),
            available: xr_avail,
            version: xr_ver,
            path: Some(xr.to_string_lossy().to_string()),
        },
    }
}

fn kill_child(child: &mut Child) {
    let _ = child.kill();
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() > Duration::from_millis(800) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }
    let _ = child.wait();
}

fn kill_children(sb: &mut Option<Child>, xr: &mut Option<Child>) {
    if let Some(c) = sb.as_mut() {
        kill_child(c);
    }
    if let Some(c) = xr.as_mut() {
        kill_child(c);
    }
    *sb = None;
    *xr = None;
}

fn ensure_active_selection(inner: &mut Inner) {
    let exists = inner
        .active_profile_id
        .as_ref()
        .map(|id| inner.profiles.iter().any(|p| &p.profile.id == id))
        .unwrap_or(false);
    if !exists {
        inner.active_profile_id = inner.profiles.first().map(|p| p.profile.id.clone());
    }
}

fn recompute_subscription_counts(inner: &mut Inner) {
    let profiles = &inner.profiles;
    for sub in inner.subscriptions.iter_mut() {
        sub.profile_count = profiles
            .iter()
            .filter(|p| p.profile.group_id.as_deref() == Some(sub.id.as_str()))
            .count() as u32;
    }
}

fn valid_domain(v: &str) -> bool {
    if v.is_empty() || v.len() > 253 || v.starts_with('.') || v.ends_with('.') {
        return false;
    }
    v.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || c == '-'
            || c == '.'
            || c == '_'
            || (!c.is_ascii() && c.is_alphanumeric())
    })
}

fn canonical_cidr(v: &str) -> Result<String, String> {
    let v = v.trim();
    let (ip_part, prefix_part) = match v.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (v, None),
    };
    let ip: std::net::IpAddr = ip_part
        .parse()
        .map_err(|_| format!("«{v}» не является IP-адресом или подсетью"))?;
    let max = if ip.is_ipv4() { 32u8 } else { 128u8 };
    let prefix = match prefix_part {
        Some(p) => p
            .parse::<u8>()
            .map_err(|_| format!("«{v}»: некорректная длина маски"))?,
        None => max,
    };
    if prefix > max {
        return Err(format!("«{v}»: длина маски больше {max}"));
    }
    Ok(format!("{ip}/{prefix}"))
}

/// Нормализация значения доменного/IP-правила. Возвращает (значение, тип).
pub fn normalize_domain_rule(value: &str, kind: Option<&str>) -> Result<(String, DomainKind), String> {
    let mut raw = value.trim().to_string();
    if raw.is_empty() {
        return Err("Укажите домен, IP-адрес или подсеть.".to_string());
    }
    if raw.contains("://") {
        // Пользователь мог вставить полный URL — берём только хост.
        if let Ok(u) = url::Url::parse(&raw) {
            if let Some(h) = u.host_str() {
                raw = h.to_string();
            }
        }
    }
    if raw.contains('/') && !raw.contains(' ') {
        // Возможно, это CIDR; «example.com/path» без схемы тоже встречается.
        if let Ok(c) = canonical_cidr(&raw) {
            let kind_is_domain = matches!(kind, Some("domain") | Some("keyword"));
            if !kind_is_domain {
                return Ok((c, DomainKind::Cidr));
            }
        }
    }
    let explicit = kind.map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty());
    match explicit.as_deref() {
        Some("domain") => {
            let v = raw.trim().trim_start_matches("*.").trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
            if !valid_domain(&v) || !v.contains('.') {
                return Err(format!("Некорректный домен: «{}».", util::truncate_chars(&raw, 80)));
            }
            Ok((v, DomainKind::Domain))
        }
        Some("keyword") => {
            let v = raw.trim().trim_matches('*').trim_matches('.').to_ascii_lowercase();
            if v.is_empty() || v.chars().any(|c| c.is_whitespace()) {
                return Err("Некорректное ключевое слово: не должно быть пустым или содержать пробелы.".to_string());
            }
            Ok((v, DomainKind::Keyword))
        }
        Some("ip") => {
            let ip: std::net::IpAddr = raw
                .trim()
                .parse()
                .map_err(|_| format!("«{}» не является IP-адресом.", util::truncate_chars(&raw, 80)))?;
            Ok((ip.to_string(), DomainKind::Ip))
        }
        Some("cidr") => Ok((canonical_cidr(&raw)?, DomainKind::Cidr)),
        Some(other) => Err(format!("Неизвестный тип правила «{other}».")),
        None => {
            let v = raw.as_str();
            if let Ok(ip) = v.parse::<std::net::IpAddr>() {
                return Ok((ip.to_string(), DomainKind::Ip));
            }
            if v.contains('/') {
                if let Ok(c) = canonical_cidr(v) {
                    return Ok((c, DomainKind::Cidr));
                }
            }
            if v.chars().any(|c| c.is_whitespace()) {
                return Err("Значение не должно содержать пробелы. Для нескольких правил добавьте их по одному.".to_string());
            }
            let lower = v.trim().trim_end_matches('.').to_ascii_lowercase();
            if lower.starts_with('*') || lower.contains('*') {
                if let Some(rest) = lower.strip_prefix("*.") {
                    if valid_domain(rest) && rest.contains('.') {
                        return Ok((rest.to_string(), DomainKind::Domain));
                    }
                }
                let kw = lower.trim_matches('*').trim_matches('.').to_string();
                if !kw.is_empty() {
                    return Ok((kw, DomainKind::Keyword));
                }
            }
            if valid_domain(&lower) && lower.contains('.') {
                return Ok((lower, DomainKind::Domain));
            }
            if lower.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !lower.is_empty() {
                return Ok((lower, DomainKind::Keyword));
            }
            Err(format!("Не удалось определить тип правила для «{}». Укажите домен, IP или подсеть.", util::truncate_chars(&raw, 80)))
        }
    }
}

fn public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_ip(&std::net::IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast())
        }
    }
}

// ---------------------------------------------------------------------------
// AppState
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownMode {
    /// Пользователь закрыл ShelbyThrone: Discord возвращается в сток.
    Exit,
    /// Внутренний перезапуск того же приложения: Discord-прокси остаётся на месте.
    Restart,
    /// Подмена exe/resources установщиком: помощник нужно остановить.
    Update,
}

impl AppState {
    pub fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn lock_op(&self) -> MutexGuard<'_, ()> {
        self.op_lock.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn lock_discord(&self) -> MutexGuard<'_, ()> {
        self.discord_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn log(&self, level: &str, message: &str) {
        util::app_log(&self.data_dir, level, message);
    }

    /// Сбросить системный DNS-кэш именно через `ipconfig /flushdns` и записать
    /// результат в журнал. Ошибку возвращаем вызывающему, чтобы её было видно
    /// в итоговом сообщении операции, а не только в логе.
    pub fn flush_dns_cache_for(&self, reason: &str) -> Result<(), String> {
        match crate::win::flush_dns_cache() {
            Ok(()) => {
                self.log(
                    "info",
                    &format!("DNS-кэш Windows сброшен: ipconfig /flushdns ({reason})"),
                );
                Ok(())
            }
            Err(e) => {
                let msg = format!(
                    "Не удалось сбросить DNS-кэш Windows через ipconfig /flushdns ({reason}): {e}"
                );
                self.log("error", &msg);
                Err(msg)
            }
        }
    }

    pub fn current_settings(&self) -> Settings {
        self.lock_inner().settings.clone()
    }

    /// Применить настройку Discord: поднять локальный SOCKS5-шлюз и загрузить
    /// наш модуль перехвата в уже работающие процессы Discord.
    pub fn apply_discord_helper_blocking(&self) -> Result<String, String> {
        self.apply_discord_helper_inner(false)
    }

    /// Явное переключение тумблера «Discord через VPN». В отличие от
    /// фонового обновления настроек всегда перезапускает открытый Discord:
    /// включение — уже с нашим перехватом, выключение — в обычном режиме.
    pub fn apply_discord_helper_after_toggle_blocking(&self) -> Result<String, String> {
        self.apply_discord_helper_inner(true)
    }

    fn apply_discord_helper_inner(&self, force_restart: bool) -> Result<String, String> {
        let _discord = self.lock_discord();
        if self.shutdown_started.load(Ordering::SeqCst) {
            return Err("ShelbyThrone уже завершает работу — Discord не изменяется".to_string());
        }
        let settings = self.current_settings();
        if !settings.discord_helper {
            let msg = self.restore_discord_stock_blocking(true, force_restart)?;
            self.log("info", &format!("Discord-прокси: {msg}"));
            return Ok(msg);
        }
        // При явном включении сбрасываем кэш ДО перезапуска Discord: иначе
        // новый процесс успеет снова получить старые реальные адреса.
        if force_restart {
            let _ = self.flush_dns_cache_for("включение Discord-прокси");
        }

        let port = crate::discord_helper::ensure(&settings, &self.data_dir, &self.resources_dir)?;
        crate::discord_proxy::write_runtime_config(&self.resources_dir, port)?;
        let saved = crate::discord_proxy::last_launch_path(&self.data_dir);
        let running = crate::discord_proxy::running_clients();
        let paths = crate::discord_proxy::launch_paths(&running, saved.as_deref());
        crate::discord_proxy::remember_launch_paths(&self.data_dir, &paths);
        let specs = crate::discord_proxy::injected_launch_specs(&running, saved.as_deref());
        let pending = running.iter().any(|client| !client.injected);

        // Явное включение и уже открытый Discord: закрываем его, загружаем
        // модуль в новые процессы и открываем те же самые основные клиенты.
        if !running.is_empty() && (force_restart || pending) {
            crate::discord_proxy::close_discord_blocking().map_err(|e| {
                format!("Не удалось закрыть Discord для включения Discord-прокси: {e}")
            })?;
            let launched = crate::discord_proxy::relaunch_injected(&self.resources_dir, &specs);
            let success = launched.is_ok();
            let msg = match launched {
                Ok(n) => format!(
                    "локальный шлюз 127.0.0.1:{port}; Discord перезапущен с перехватом ({n})"
                ),
                Err(e) => format!(
                    "локальный шлюз 127.0.0.1:{port}; Discord не подтвердил загрузку перехвата: {e}"
                ),
            };
            self.log(if success { "info" } else { "error" }, &format!("Discord-прокси: {msg}"));
            return if success { Ok(msg) } else { Err(msg) };
        }

        let outcome = crate::discord_proxy::inject_running(&self.resources_dir)?;
        let detail = crate::discord_proxy::summary_injected(&outcome);
        let msg = format!("локальный шлюз 127.0.0.1:{port}; {detail}");
        self.log("info", &format!("Discord-прокси: {msg}"));
        if outcome.errors.is_empty() {
            Ok(msg)
        } else {
            Err(msg)
        }
    }

    /// Фоновый шаг наблюдателя: поддерживает локальный шлюз, обновляет
    /// настройку и внедряет модуль в появившиеся позже процессы Discord.
    pub fn maintain_discord_proxy_blocking(&self) -> Result<String, String> {
        let _discord = self.lock_discord();
        if self.shutdown_started.load(Ordering::SeqCst) {
            return Ok(String::new());
        }
        // Помним последний реально использованный клиент даже при выключенной
        // опции: после ручного запуска Electron/Sunbird и переключения
        // тумблера перезапускать нужно именно его, а не исходный Phoenix.
        crate::discord_proxy::remember_active_client(&self.data_dir);
        let settings = self.current_settings();
        if !settings.discord_helper {
            return Ok(String::new());
        }
        let port = crate::discord_helper::ensure(&settings, &self.data_dir, &self.resources_dir)?;
        crate::discord_proxy::write_runtime_config(&self.resources_dir, port)?;
        let outcome = crate::discord_proxy::inject_running(&self.resources_dir)?;
        if outcome.attempted == 0 {
            return Ok(String::new());
        }
        let msg = format!(
            "локальный шлюз 127.0.0.1:{port}; {}",
            crate::discord_proxy::summary_injected(&outcome)
        );
        self.log("info", &format!("Discord-прокси: {msg}"));
        if outcome.errors.is_empty() {
            Ok(msg)
        } else {
            Err(msg)
        }
    }

    /// Вернуть Discord в исходное состояние: закрыть его, если он открыт,
    /// выгрузить наш перехват вместе с процессом, убрать настройку и погасить
    /// локальный SOCKS5-шлюз. Если Discord был открыт, запускаем те же
    /// основные клиенты уже обычным способом.
    fn restore_discord_stock_blocking(
        &self,
        relaunch: bool,
        force_running_reset: bool,
    ) -> Result<String, String> {
        let mut notes: Vec<String> = Vec::new();
        let saved = crate::discord_proxy::last_launch_path(&self.data_dir);
        let running = crate::discord_proxy::running_clients();
        let paths = crate::discord_proxy::launch_paths(&running, saved.as_deref());
        crate::discord_proxy::remember_launch_paths(&self.data_dir, &paths);
        let proxy_installed = crate::discord_proxy::runtime_installed(&self.resources_dir)
            || running.iter().any(|client| client.injected)
            || self.current_settings().discord_helper;
        let should_close = relaunch
            && !running.is_empty()
            && (force_running_reset || proxy_installed);
        let mut closed = false;
        let mut errors: Vec<String> = Vec::new();
        if should_close {
            match crate::discord_proxy::close_discord_blocking() {
                Ok(()) => {
                    closed = true;
                    notes.push("Discord закрыт на время очистки".to_string());
                }
                Err(e) => errors.push(format!(
                    "Не удалось закрыть Discord для восстановления исходного состояния: {e}"
                )),
            }
        }

        match crate::discord_proxy::remove_runtime_config(&self.resources_dir) {
            Ok(()) => notes.push("настройка Discord-прокси удалена".to_string()),
            Err(e) => errors.push(e),
        }
        let helper = crate::discord_helper::disable(&self.data_dir, &self.resources_dir);
        match helper {
            Ok(msg) => notes.push(msg),
            Err(e) => errors.push(e),
        }
        if let Err(e) = self.flush_dns_cache_for("выключение Discord-прокси") {
            errors.push(e);
        }

        if crate::discord_proxy::running_clients().iter().any(|client| client.injected) {
            errors.push("после выключения остался процесс с загруженным перехватом".to_string());
        }

        // Открываем Discord даже при ошибке остановки уже ненужного шлюза:
        // отсутствие интеграции не должно оставлять пользователя без клиента.
        let mut launch_error: Option<String> = None;
        if relaunch && closed && !paths.is_empty() {
            match crate::discord_proxy::relaunch_stock(&paths) {
                Ok(0) => None,
                Ok(n) => {
                    notes.push(format!("Discord снова открыт в обычном режиме ({n})"));
                    None
                }
                Err(e) => Some(format!(
                    "Discord очищен, но не запустился автоматически: {e}"
                )),
            }
        } else {
            None
        };

        let msg = notes.join("; ");
        if !errors.is_empty() {
            return Err(format!("{msg}; {}", errors.join("; ")));
        }
        if let Some(e) = launch_error {
            return Err(format!("{msg}; {e}"));
        }
        Ok(msg)
    }

    /// Перечитать версии ядер после обновления. Остальные места читают
    /// снимок через `snapshot()`, поэтому изменения сразу попадают в интерфейс.
    pub fn refresh_cores(&self) {
        let fresh = detect_cores(&self.resources_dir);
        *self.cores.lock().unwrap_or_else(|e| e.into_inner()) = fresh;
    }

    /// Обновить один компонент. Активное ядро временно останавливается, а после
    /// замены запускается снова (уже новой версией). При ошибке установки
    /// возвращается рабочая версия и VPN поднимается обратно.
    pub fn update_component_blocking(
        &self,
        id: crate::updates::ComponentId,
    ) -> Result<String, String> {
        let _op = self.lock_op();
        let active = {
            let inner = self.lock_inner();
            inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some()
        };
        if active {
            let _ = self.stop_core_locked(true);
        }
        let result = crate::updates::install_component(id, &self.data_dir, &self.resources_dir);
        self.refresh_cores();
        if active {
            if let Err(e) = self.start_core_locked(true) {
                self.log("error", &format!("После обновления не удалось вернуть VPN: {e}"));
            }
        }
        if result.is_ok() && self.current_settings().discord_helper {
            match self.apply_discord_helper_blocking() {
                Ok(msg) => self.log("info", &format!("Обновление Discord-компонента: {msg}")),
                Err(e) => self.log(
                    "warn",
                    &format!("компонент обновлён, но применить настройки Discord не удалось: {e}"),
                ),
            }
        }
        if let Ok(msg) = &result {
            self.log("info", msg);
        } else if let Err(e) = &result {
            self.log("error", &format!("Обновление компонента: {e}"));
        }
        result
    }

    pub fn runtime_phase(&self) -> CorePhase {
        self.lock_inner().runtime.phase
    }

    pub fn core_running(&self) -> bool {
        self.runtime_phase() == CorePhase::Running
    }

    /// PID'ы текущих (не осиротевших) процессов ядер.
    pub fn protected_core_pids(&self) -> Vec<u32> {
        let g = self.lock_inner();
        let mut v = Vec::new();
        if let Some(c) = g.runtime.sing_box.as_ref() {
            v.push(c.id());
        }
        if let Some(c) = g.runtime.xray.as_ref() {
            v.push(c.id());
        }
        v
    }

    pub fn cores_dir(&self) -> PathBuf {
        self.resources_dir.join("cores")
    }

    fn persisted(inner: &Inner) -> PersistedState {
        PersistedState {
            active_profile_id: inner.active_profile_id.clone(),
            enabled_rule_sets: Some(inner.enabled_rule_sets.clone()),
            domain_rules: inner.domain_rules.clone(),
            app_rules: inner.app_rules.clone(),
            doctor: inner.doctor.clone(),
        }
    }

    pub fn save_state_locked(&self, inner: &Inner) -> Result<(), String> {
        store::save_state(&self.data_dir, &Self::persisted(inner))
    }
    pub fn save_settings_locked(&self, inner: &Inner) -> Result<(), String> {
        store::save_settings(&self.data_dir, &inner.settings)
    }

    // -----------------------------------------------------------------------
    // Загрузка / сохранение (bootstrap)
    // -----------------------------------------------------------------------

    pub fn bootstrap() -> Result<Arc<AppState>, String> {
        let data_dir = paths::resolve_data_dir();
        let resources_dir = paths::resolve_resources_dir();
        paths::ensure_dirs(&data_dir)
            .map_err(|e| format!("Не удалось создать каталог данных {}: {e}", data_dir.display()))?;
        util::app_log(
            &data_dir,
            "info",
            &format!("=== ShelbyThrone {} запуск ===", paths::APP_VERSION),
        );
        let mut settings = store::load_settings(&data_dir);
        if let Err(e) = settings.validate() {
            util::app_log(&data_dir, "warn", &format!("Настройки исправлены: {e}"));
            store::sanitize_settings(&mut settings);
        }
        let profiles = store::load_profiles(&data_dir);
        let mut subscriptions = store::load_subscriptions(&data_dir);
        let persisted = store::load_state(&data_dir);
        let mut active_profile_id = persisted.active_profile_id.clone();
        if let Some(id) = &active_profile_id {
            if !profiles.iter().any(|p| &p.profile.id == id) {
                active_profile_id = None;
            }
        }
        let enabled_rule_sets = persisted
            .enabled_rule_sets
            .clone()
            .unwrap_or_else(|| vec![DEFAULT_RULESET.to_string()]);
        let imported_registry = store::load_registry(&data_dir.join("rulesets").join("registry.json"));
        {
            let mut counts: HashMap<&str, u32> = HashMap::new();
            for p in &profiles {
                if let Some(g) = &p.profile.group_id {
                    *counts.entry(g.as_str()).or_insert(0) += 1;
                }
            }
            for s in subscriptions.iter_mut() {
                s.profile_count = counts.get(s.id.as_str()).copied().unwrap_or(0);
            }
        }
        let cores = detect_cores(&resources_dir);
        let is_admin = util::is_admin();
        let portable = paths::is_portable(&data_dir);
        let inner = Inner {
            settings,
            profiles,
            subscriptions,
            active_profile_id,
            enabled_rule_sets,
            // Записи старого автосканера больше не используются.
            domain_rules: persisted
                .domain_rules
                .iter()
                .filter(|r| r.source == RuleSource::Manual)
                .cloned()
                .collect(),
            app_rules: persisted.app_rules.clone(),
            imported_registry,
            doctor: persisted.doctor.clone(),
            runtime: CoreRuntime::default(),
            rule_sets_revision: 0,
        };
        let state = Arc::new(AppState {
            data_dir: data_dir.clone(),
            resources_dir: resources_dir.clone(),
            portable,
            is_admin,
            cores: Mutex::new(cores.clone()),
            version: paths::APP_VERSION.to_string(),
        inner: Mutex::new(inner),
        op_lock: Mutex::new(()),
        discord_lock: Mutex::new(()),
        shutdown_started: AtomicBool::new(false),
        rule_sets_cache: Mutex::new((u64::MAX, Vec::new())),
        probe_lock: Mutex::new(()),
    });
        {
            let g = state.lock_inner();
            store::save_settings(&data_dir, &g.settings)?;
            store::save_profiles(&data_dir, &g.profiles)?;
            store::save_subscriptions(&data_dir, &g.subscriptions)?;
            state.save_state_locked(&g)?;
        }
        util::app_log(
            &data_dir,
            "info",
            &format!(
                "Данные: {}; ресурсы: {}; portable: {}; администратор: {}; sing-box: {} ({}), xray: {} ({})",
                data_dir.display(),
                resources_dir.display(),
                portable,
                is_admin,
                cores.sing_box.available,
                cores.sing_box.version.clone().unwrap_or_else(|| "версия неизвестна".into()),
                cores.xray.available,
                cores.xray.version.clone().unwrap_or_else(|| "версия неизвестна".into()),
            ),
        );
        match system_proxy::recover_on_startup(&data_dir) {
            Ok(true) => util::app_log(&data_dir, "info", "Восстановлены прежние настройки системного прокси после прошлого запуска"),
            Ok(false) => {}
            Err(e) => util::app_log(&data_dir, "warn", &format!("Проверка системного прокси при старте: {e}")),
        }
        // Если прошлый запуск приложения завершился аварийно, осиротевшие sing-box/xray
        // могут держать порты и TUN-адаптер. Убираем их, когда других копий приложения нет.
        let app_exe_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_default();
        if app_exe_name.eq_ignore_ascii_case("ShelbyThrone.exe") {
            let other_instances = crate::win::process_ids_named("ShelbyThrone.exe")
                .into_iter()
                .filter(|pid| *pid != std::process::id())
                .count();
            if other_instances == 0 {
                let protect = vec![std::process::id()];
                let killed = crate::win::kill_owned_core_processes(&state.cores_dir(), &protect);
                if !killed.is_empty() {
                    util::app_log(
                        &data_dir,
                        "warn",
                        &format!("Убраны осиротевшие ядра прошлого запуска: {}", killed.join(", ")),
                    );
                }
                // Помощник Discord не должен переживать ни выход, ни аварийное
                // завершение ShelbyThrone. Оставшийся от прошлой копии процесс
                // останавливаем; текущая копия при необходимости поднимет свой.
                let killed_helpers = crate::discord_helper::kill_orphan_helpers();
                if killed_helpers > 0 {
                    util::app_log(
                        &data_dir,
                        "warn",
                        &format!("Убраны фоновые помощники Discord прошлого запуска: {killed_helpers}"),
                    );
                }
                if is_admin {
                    let removed = crate::win::remove_stale_tun_adapters();
                    if !removed.is_empty() {
                        util::app_log(
                            &data_dir,
                            "info",
                            &format!("Убраны старые TUN-адаптеры: {}", removed.join(", ")),
                        );
                    }
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            let enabled = state.current_settings().launch_at_login;
            if let Err(e) = crate::autostart::apply(enabled, &exe) {
                util::app_log(&data_dir, "warn", &format!("Автозапуск: {e}"));
            }
            // Версии до 1.1.5 оставляли помощник в автозапуске. Эта запись
            // больше не нужна: убираем её даже при включённом «Discord через VPN».
            if let Err(e) = crate::discord_helper::clear_autostart() {
                util::app_log(&data_dir, "warn", &format!("Автозапуск помощника Discord: {e}"));
            }
        }
        Ok(state)
    }

    // -----------------------------------------------------------------------
    // Снимок состояния
    // -----------------------------------------------------------------------

    pub fn snapshot(&self) -> AppSnapshot {
        let inner = self.lock_inner();
        let rule_sets = self.cached_rule_sets(&inner);
        let now = now_ms();
        let uptime = inner
            .runtime
            .started_at
            .map(|t| now.saturating_sub(t) / 1000)
            .unwrap_or(0);
        let status = CoreStatus {
            phase: inner.runtime.phase,
            message: inner.runtime.message.clone(),
            mode: inner.settings.mode,
            active_profile_id: inner.runtime.active_profile_id.clone(),
            active_profile_name: inner.runtime.active_profile_name.clone(),
            mixed_port: inner.settings.mixed_port,
            system_proxy_applied: inner.runtime.system_proxy_applied,
            tun_active: inner.runtime.tun_active,
            started_at: inner.runtime.started_at,
            uptime_secs: uptime,
            download_bytes: inner.runtime.download_total,
            upload_bytes: inner.runtime.upload_total,
            download_rate: inner.runtime.download_rate,
            upload_rate: inner.runtime.upload_rate,
            connections: inner.runtime.connections,
            last_error: inner.runtime.last_error.clone(),
        };
        AppSnapshot {
            version: self.version.clone(),
            os: util::os_name(),
            data_dir: self.data_dir.to_string_lossy().to_string(),
            resources_dir: self.resources_dir.to_string_lossy().to_string(),
            portable: self.portable,
            is_admin: self.is_admin,
            cores: self.cores.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            status,
            settings: inner.settings.clone(),
            profiles: inner.profiles.iter().map(|p| p.profile.clone()).collect(),
            subscriptions: inner.subscriptions.clone(),
            active_profile_id: inner.active_profile_id.clone(),
            rule_sets,
            domain_rules: inner.domain_rules.clone(),
            app_rules: inner.app_rules.clone(),
            doctor: inner.doctor.clone(),
        }
    }

    fn cached_rule_sets(&self, inner: &Inner) -> Vec<RuleSetInfo> {
        let revision = inner.rule_sets_revision;
        let enabled = inner.enabled_rule_sets.clone();
        let mut cache = self.rule_sets_cache.lock().unwrap();
        if cache.0 != revision {
            cache.1 = store::list_rule_sets(&self.data_dir, &self.resources_dir, &[])
                .into_iter()
                .map(|r| r.info)
                .collect();
            cache.0 = revision;
        }
        let mut out = cache.1.clone();
        drop(cache);
        for item in &mut out {
            item.enabled = enabled.iter().any(|id| id == &item.id);
        }
        out
    }

    pub fn logs(&self, limit: usize) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        let limit = limit.min(5000);
        let max_bytes = (limit * 600).clamp(64 * 1024, 4 * 1024 * 1024);
        let sources: [(&str, PathBuf); 3] = [
            ("app", paths::app_log_path(&self.data_dir)),
            ("core", paths::core_log_path(&self.data_dir)),
            ("xray", paths::xray_log_path(&self.data_dir)),
        ];
        let mut entries: Vec<(i64, usize, usize, String)> = Vec::new();
        for (order, (name, path)) in sources.iter().enumerate() {
            let lines = util::read_tail_lines(path, limit, max_bytes);
            for (idx, line) in lines.into_iter().enumerate() {
                let ts = util::parse_time_secs(&line).unwrap_or(0);
                entries.push((ts, order, idx, format!("{name} | {line}")));
            }
        }
        entries.sort_by_key(|e| (e.0, e.1, e.2));
        let skip = entries.len().saturating_sub(limit);
        entries.into_iter().skip(skip).map(|e| e.3).collect()
    }

    // -----------------------------------------------------------------------
    // Логи ядер
    // -----------------------------------------------------------------------

    pub fn core_log_tail(&self, lines: usize) -> String {
        util::read_tail_lines(&paths::core_log_path(&self.data_dir), lines, 64 * 1024).join("\n")
    }
    pub fn xray_log_tail(&self, lines: usize) -> String {
        util::read_tail_lines(&paths::xray_log_path(&self.data_dir), lines, 64 * 1024).join("\n")
    }
    pub fn log_tail(&self, lines: usize) -> String {
        let mut parts: Vec<String> = Vec::new();
        let core = self.core_log_tail(lines);
        if !core.trim().is_empty() {
            parts.push(core);
        }
        let xray = self.xray_log_tail(lines);
        if !xray.trim().is_empty() {
            parts.push(format!("[xray]\n{xray}"));
        }
        parts.join("\n")
    }

    // -----------------------------------------------------------------------
    // Жизненный цикл ядра
    // -----------------------------------------------------------------------

    fn take_processes(&self) -> (Option<Child>, Option<Child>, bool) {
        let mut inner = self.lock_inner();
        let sb = inner.runtime.sing_box.take();
        let xr = inner.runtime.xray.take();
        let applied = inner.runtime.system_proxy_applied;
        inner.runtime.system_proxy_applied = false;
        inner.runtime.tun_active = false;
        inner.runtime.xray_port = None;
        (sb, xr, applied)
    }

    fn proxy_apply(&self, settings: &Settings) -> Result<bool, String> {
        if settings.tun_enabled {
            match system_proxy::restore(&self.data_dir) {
                Ok(out) => {
                    if out != system_proxy::RestoreOutcome::NoBackup {
                        self.log("info", &format!("TUN активен — системный прокси не нужен: {}", out.describe()));
                    }
                }
                Err(e) => self.log("warn", &format!("Не удалось восстановить системный прокси: {e}")),
            }
            return Ok(false);
        }
        if settings.system_proxy {
            system_proxy::apply(&self.data_dir, settings.mixed_port)?;
            self.log("info", &format!("Системный прокси установлен: 127.0.0.1:{}", settings.mixed_port));
            Ok(true)
        } else {
            match system_proxy::restore(&self.data_dir) {
                Ok(out) => {
                    if out != system_proxy::RestoreOutcome::NoBackup {
                        self.log("info", &format!("Системный прокси: {}", out.describe()));
                    }
                }
                Err(e) => self.log("warn", &format!("Не удалось восстановить системный прокси: {e}")),
            }
            Ok(false)
        }
    }

    fn fail_core(&self, message: &str) {
        {
            let mut inner = self.lock_inner();
            inner.runtime.phase = CorePhase::Error;
            inner.runtime.message = "Ошибка запуска ядра".to_string();
            inner.runtime.last_error = Some(message.to_string());
            inner.runtime.started_at = None;
            inner.runtime.active_profile_id = None;
            inner.runtime.active_profile_name = None;
            inner.runtime.system_proxy_applied = false;
            inner.runtime.tun_active = false;
            inner.runtime.sing_box = None;
            inner.runtime.xray = None;
            inner.runtime.xray_port = None;
            inner.runtime.inbound_only = false;
            inner.runtime.download_total = 0;
            inner.runtime.upload_total = 0;
            inner.runtime.download_rate = 0;
            inner.runtime.upload_rate = 0;
            inner.runtime.connections = 0;
            inner.runtime.stats_mark = None;
            inner.runtime.health_failures = 0;
            inner.runtime.health_probe_at = None;
        }
        self.log("error", &format!("Ошибка запуска ядра: {message}"));
    }

    /// Остановить ядро, убить процессы, восстановить системный прокси.
    /// Вызывать, удерживая op_lock и НЕ удерживая inner.
    fn restore_proxy_after_core(&self) -> Option<String> {
        match system_proxy::restore(&self.data_dir) {
            Ok(out) => {
                if out != system_proxy::RestoreOutcome::NoBackup {
                    self.log("info", &format!("Системный прокси: {}", out.describe()));
                }
                None
            }
            Err(e) => {
                self.log("warn", &format!("Не удалось восстановить системный прокси: {e}"));
                Some(e)
            }
        }
    }

    pub fn stop_core_locked(&self, set_stopped: bool) -> Result<(), String> {
        let was_active = {
            let inner = self.lock_inner();
            inner.runtime.phase.is_active()
                || inner.runtime.sing_box.is_some()
                || inner.runtime.xray.is_some()
        };
        {
            let mut inner = self.lock_inner();
            inner.runtime.phase = CorePhase::Stopping;
            inner.runtime.message = "Остановка…".to_string();
        }
        let was_tun = {
            let inner = self.lock_inner();
            inner.runtime.tun_active
        };
        let (mut sb, mut xr, applied) = self.take_processes();
        let mut restore_err: Option<String> = None;
        // В режиме системного прокси сначала возвращаем настройки Windows, чтобы
        // интернет стал напрямую доступен ещё до завершения старых процессов.
        if applied && !was_tun {
            restore_err = self.restore_proxy_after_core();
        }
        kill_children(&mut sb, &mut xr);
        if applied && was_tun {
            restore_err = self.restore_proxy_after_core();
        }
        // После остановки VPN Windows ещё какое-то время отдаёт приложениям
        // адреса, полученные через VPN-DNS. Они могут быть недоступны или
        // медленны через другой VPN (например, роутерный). Принудительно
        // сбрасываем кэш через ipconfig /flushdns: это надёжно работает
        // только из-под администратора (манифест exe это обеспечивает).
        if was_active {
            if let Err(e) = self.flush_dns_cache_for("выключение VPN") {
                if restore_err.is_none() {
                    restore_err = Some(e);
                }
            }
        }
        if was_tun {
            // Пока TUN только что удалён, часть DNS-ответов могла ещё лететь
            // в Windows и заново попасть в кэш уже после первого flushdns.
            // Один отложенный повтор гарантирует, что к моменту следующего
            // запроса приложения увидят DNS роутера (Forkop), а не старые
            // ответы sing-box. Само ядро к этому моменту уже остановлено.
            let dir = self.data_dir.clone();
            let _ = std::thread::Builder::new()
                .name("shelby-dns-cleanup".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(1500));
                    match crate::win::flush_dns_cache() {
                        Ok(()) => util::app_log(
                            &dir,
                            "info",
                            "DNS-кэш Windows сброшен повторно: ipconfig /flushdns (после остановки TUN)",
                        ),
                        Err(e) => util::app_log(
                            &dir,
                            "warn",
                            &format!(
                                "Повторный сброс DNS-кэша после остановки TUN не удался: {e}"
                            ),
                        ),
                    }
                });
        }
        {
            let mut inner = self.lock_inner();
            inner.runtime.sing_box = None;
            inner.runtime.xray = None;
            inner.runtime.xray_port = None;
            inner.runtime.started_at = None;
            inner.runtime.active_profile_id = None;
            inner.runtime.active_profile_name = None;
            inner.runtime.system_proxy_applied = false;
            inner.runtime.tun_active = false;
            inner.runtime.download_total = 0;
            inner.runtime.upload_total = 0;
            inner.runtime.download_rate = 0;
            inner.runtime.upload_rate = 0;
            inner.runtime.connections = 0;
            inner.runtime.stats_mark = None;
            inner.runtime.phase = if set_stopped {
                CorePhase::Stopped
            } else {
                CorePhase::Stopping
            };
            inner.runtime.message = if set_stopped {
                "Отключено".to_string()
            } else {
                "Перезапуск…".to_string()
            };
            inner.runtime.last_error = restore_err.clone();
            if set_stopped {
                inner.runtime.inbound_only = false;
            }
        }
        match restore_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Запуск ядра. Вызывать, удерживая op_lock и не удерживая inner.
    /// `allow_without_profile` — разрешить локальный inbound без VPN-профиля (мастер).
    pub fn start_core_locked(&self, allow_without_profile: bool) -> Result<(), String> {
        let (settings, profile, enabled, domain_rules, app_rules, all_profiles) = {
            let inner = self.lock_inner();
            (
                inner.settings.clone(),
                inner.active_profile().cloned(),
                inner.enabled_rule_sets.clone(),
                inner.domain_rules.clone(),
                inner.app_rules.clone(),
                inner.profiles.clone(),
            )
        };
        // Убираем предыдущие процессы (предыдущее соединение).
        let _ = self.stop_core_locked(false);
        {
            let mut inner = self.lock_inner();
            inner.runtime.phase = CorePhase::Starting;
            inner.runtime.message = "Запуск ядра…".to_string();
            inner.runtime.last_error = None;
            inner.runtime.inbound_only = profile.is_none();
        }
        if profile.is_none() && !allow_without_profile {
            let msg = "Не выбран активный профиль. Добавьте подписку или ссылку и выберите профиль."
                .to_string();
            self.fail_core(&msg);
            return Err(msg);
        }
        if settings.tun_enabled && !self.is_admin {
            let msg = "Для TUN нужны права администратора. Выберите TUN в приложении — ShelbyThrone сам перезапустится с правами администратора."
                .to_string();
            self.fail_core(&msg);
            return Err(msg);
        }
        if settings.tun_enabled {
            let removed = crate::win::remove_stale_tun_adapters();
            if !removed.is_empty() {
                self.log(
                    "info",
                    &format!("Убраны старые TUN-адаптеры: {}", removed.join(", ")),
                );
            }
        }
        let singbox = paths::sing_box_path(&self.resources_dir);
        if !singbox.is_file() {
            let msg = format!(
                "Ядро sing-box не найдено: {}. Проверьте папку resources/cores.",
                singbox.display()
            );
            self.fail_core(&msg);
            return Err(msg);
        }
        let runtime_dir = self.data_dir.join("runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);
        let _ = std::fs::create_dir_all(self.data_dir.join("logs"));

        let mode = settings.mode;
        let mut xray_child: Option<Child> = None;
        let mut xray_port: Option<u16> = None;

        let prep: Result<(), String> = (|| {
            if let Some(p) = &profile {
                if mode != RouteMode::Direct && p.profile.core == CoreKind::Xray {
                    let xr_bin = paths::xray_path(&self.resources_dir);
                    if !xr_bin.is_file() {
                        return Err(format!(
                            "Для профиля «{}» нужен Xray-помощник, но xray.exe не найден: {}.",
                            p.profile.name,
                            xr_bin.display()
                        ));
                    }
                    let port = util::find_free_port(&[settings.mixed_port, settings.clash_port])
                        .ok_or_else(|| "Не удалось подобрать свободный локальный порт для Xray.".to_string())?;
                    let cfg = config_xray::build_xray_config(p, port)?;
                    let cfg_path = paths::xray_config_path(&self.data_dir);
                    util::write_json(&cfg_path, &cfg)?;
                    // Проверка Xray — только в debug-сборке. В release лишний запуск
                    // процесса замедляет каждое подключение/переключение режима.
                    if cfg!(debug_assertions) {
                        let check = util::run_cmd(
                            &xr_bin,
                            &["run", "-test", "-config", cfg_path.to_str().unwrap_or_default()],
                            Duration::from_secs(15),
                        )?;
                        if !check.success {
                            return Err(format!(
                                "Конфигурация Xray не прошла проверку: {}",
                                util::truncate_chars(&check.combined_tail(12), 1500)
                            ));
                        }
                    }
                    let log_file = std::fs::File::create(paths::xray_log_path(&self.data_dir))
                        .map_err(|e| format!("Не удалось создать лог Xray: {e}"))?;
                    let log_err = log_file
                        .try_clone()
                        .map_err(|e| format!("Не удалось подготовить лог Xray: {e}"))?;
                    let mut cmd = Command::new(&xr_bin);
                    cmd.arg("run")
                        .arg("-c")
                        .arg(&cfg_path)
                        .current_dir(&runtime_dir)
                        .stdin(Stdio::null())
                        .stdout(Stdio::from(log_file))
                        .stderr(Stdio::from(log_err));
                    let assets = self.resources_dir.join("xray-assets");
                    if assets.is_dir() {
                        cmd.env("XRAY_LOCATION_ASSET", assets);
                    }
                    util::apply_no_window(&mut cmd);
                    let mut child = cmd.spawn().map_err(|e| format!("Не удалось запустить Xray: {e}"))?;
                    let start = Instant::now();
                    let mut ready = false;
                    loop {
                        match child.try_wait() {
                            Ok(Some(st)) => {
                                return Err(format!(
                                    "Xray-помощник завершился сразу после запуска (код {:?}).\n{}",
                                    st.code(),
                                    util::truncate_chars(&self.xray_log_tail(8), 1200)
                                ));
                            }
                            Ok(None) => {}
                            Err(_) => {}
                        }
                        if util::tcp_port_open("127.0.0.1", port, 150) {
                            ready = true;
                            break;
                        }
                        if start.elapsed() > Duration::from_secs(5) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if !ready {
                        kill_child(&mut child);
                        return Err(format!(
                            "Xray-помощник не открыл локальный SOCKS-порт {port} за 5 с.\n{}",
                            util::truncate_chars(&self.xray_log_tail(8), 1200)
                        ));
                    }
                    xray_port = Some(port);
                    xray_child = Some(child);
                }
            }
            let refs: Vec<RuleSetRef> =
                store::list_rule_sets(&self.data_dir, &self.resources_dir, &enabled)
                    .into_iter()
                    .filter(|r| r.info.enabled)
                    .map(|r| RuleSetRef {
                        tag: r.info.id,
                        path: r.path,
                    })
                    .collect();
            let core_log = paths::core_log_path(&self.data_dir);
            let mut cfg = config_singbox::build_config(&ConfigInput {
                settings: &settings,
                profile: profile.as_ref(),
                xray_port,
                rule_sets: &refs,
                domain_rules: &domain_rules,
                app_rules: &app_rules,
                core_log: &core_log,
            })?;
            if settings.tun_enabled {
                // Фоновые проверки других серверов не должны уходить в этот
                // же TUN (иначе пинг измеряется через активный VPN и врёт).
                let extra = config_singbox::all_server_tun_excludes(&all_profiles);
                config_singbox::add_tun_excludes(&mut cfg, &extra);
            }
            let cfg_path = paths::sing_box_config_path(&self.data_dir);
            util::write_json(&cfg_path, &cfg)?;
            // В release не проверяем весь конфиг через отдельный sing-box: это
            // заново парсит десятки крупных .srs и даёт паузу в несколько секунд
            // при каждом переключении режима. Ошибку всё равно покажет run.
            if cfg!(debug_assertions) {
                let check = util::run_cmd(
                    &singbox,
                    &["check", "-c", cfg_path.to_str().unwrap_or_default()],
                    Duration::from_secs(25),
                )?;
                if !check.success {
                    return Err(format!(
                        "Конфигурация sing-box не прошла проверку: {}",
                        util::truncate_chars(&check.combined_tail(14), 1600)
                    ));
                }
            }
            Ok(())
        })();
        if let Err(e) = prep {
            if let Some(mut c) = xray_child.take() {
                kill_child(&mut c);
            }
            self.fail_core(&e);
            return Err(e);
        }

        // Лог sing-box перезаписываем на каждый запуск; stdout/stderr тоже идут туда.
        let core_log_file = match std::fs::File::create(paths::core_log_path(&self.data_dir)) {
            Ok(f) => f,
            Err(e) => {
                if let Some(mut c) = xray_child.take() {
                    kill_child(&mut c);
                }
                let msg = format!("Не удалось создать файл лога ядра: {e}");
                self.fail_core(&msg);
                return Err(msg);
            }
        };
        let log_err = core_log_file.try_clone();
        let mut sb_cmd = Command::new(&singbox);
        sb_cmd
            .arg("run")
            .arg("-c")
            .arg(paths::sing_box_config_path(&self.data_dir))
            .current_dir(&runtime_dir)
            .stdin(Stdio::null());
        match log_err {
            Ok(e) => {
                sb_cmd.stdout(Stdio::from(core_log_file)).stderr(Stdio::from(e));
            }
            Err(_) => {
                sb_cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        util::apply_no_window(&mut sb_cmd);
        let mut sb_child = match sb_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if let Some(mut c) = xray_child.take() {
                    kill_child(&mut c);
                }
                let msg = format!("Не удалось запустить sing-box: {e}");
                self.fail_core(&msg);
                return Err(msg);
            }
        };
        // Ждём готовности mixed-порта (до 10 с).
        let start = Instant::now();
        let mut ready = false;
        let mut exited_code: Option<Option<i32>> = None;
        loop {
            match sb_child.try_wait() {
                Ok(Some(st)) => {
                    exited_code = Some(st.code());
                    break;
                }
                Ok(None) => {}
                Err(_) => {}
            }
            if util::tcp_port_open("127.0.0.1", settings.mixed_port, 150) {
                ready = true;
                break;
            }
            if start.elapsed() > Duration::from_secs(10) {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if !ready {
            kill_child(&mut sb_child);
            if let Some(mut c) = xray_child.take() {
                kill_child(&mut c);
            }
            let tail = util::truncate_chars(&self.log_tail(10), 1400);
            let msg = match exited_code {
                Some(code) => format!(
                    "Ядро sing-box завершилось при запуске (код {}).\n{}",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "неизвестен".to_string()),
                    tail
                ),
                None => format!(
                    "Ядро sing-box не открыло порт 127.0.0.1:{} за 10 с.\n{}",
                    settings.mixed_port, tail
                ),
            };
            self.fail_core(&msg);
            return Err(msg);
        }
        let applied = match self.proxy_apply(&settings) {
            Ok(v) => v,
            Err(e) => {
                kill_child(&mut sb_child);
                if let Some(mut c) = xray_child.take() {
                    kill_child(&mut c);
                }
                let _ = system_proxy::restore(&self.data_dir);
                self.fail_core(&e);
                return Err(e);
            }
        };
        let sb_pid = sb_child.id();
        let xr_pid = xray_child.as_ref().map(|c| c.id());
        let profile_name = profile.as_ref().map(|p| p.profile.name.clone());
        {
            let mut inner = self.lock_inner();
            inner.runtime.sing_box = Some(sb_child);
            inner.runtime.xray = xray_child;
            inner.runtime.xray_port = xray_port;
            inner.runtime.phase = CorePhase::Running;
            inner.runtime.started_at = Some(now_ms());
            inner.runtime.health_failures = 0;
            inner.runtime.health_probe_at = None;
            inner.runtime.system_proxy_applied = applied;
            inner.runtime.tun_active = settings.tun_enabled;
            inner.runtime.active_profile_id = profile.as_ref().map(|p| p.profile.id.clone());
            inner.runtime.active_profile_name = profile_name.clone();
            inner.runtime.inbound_only = profile.is_none();
            inner.runtime.exit_lookup_pending = profile.is_some();
            inner.runtime.message = match &profile_name {
                Some(n) => format!("Подключено: {n}"),
                None => "Локальный прокси запущен (без VPN-профиля)".to_string(),
            };
            inner.runtime.last_error = None;
            inner.runtime.download_total = 0;
            inner.runtime.upload_total = 0;
            inner.runtime.download_rate = 0;
            inner.runtime.upload_rate = 0;
            inner.runtime.connections = 0;
            inner.runtime.stats_mark = None;
        }
        self.log(
            "info",
            &format!(
                "Ядро запущено: sing-box PID {}{}, профиль: {}, режим: {}, TUN: {}",
                sb_pid,
                xr_pid.map(|p| format!(", Xray PID {p}")).unwrap_or_default(),
                profile_name.as_deref().unwrap_or("без профиля"),
                settings.mode.as_str(),
                settings.tun_enabled
            ),
        );
        // После подъёма VPN приложения должны брать новые адреса, а не
        // застрявшие в кэше ответы DNS. Сброс не должен отменять уже
        // успешное подключение, но ошибка обязательно попадёт в журнал.
        let _ = self.flush_dns_cache_for("включение VPN");
        Ok(())
    }

    pub fn connect_blocking(&self) -> Result<(), String> {
        let _op = self.lock_op();
        // Сбрасываем кэш и перед стартом: приложения не должны успеть
        // использовать старые адреса до того, как поднимется VPN.
        let _ = self.flush_dns_cache_for("включение VPN");
        self.start_core_locked(false)
    }

    pub fn disconnect_blocking(&self) -> Result<(), String> {
        let _op = self.lock_op();
        let _ = self.stop_core_locked(true);
        self.clear_auto_failover_state();
        self.log("info", "Соединение отключено пользователем");
        Ok(())
    }

    /// Поднять VPN, когда Discord запускается при уже включённой опции
    /// «Discord через VPN». Вызывается только в момент появления Discord:
    /// ручное отключение VPN при открытом Discord не должно сразу же
    /// переподключаться в фоне.
    pub fn auto_connect_for_discord_blocking(&self) -> Result<bool, String> {
        {
            let inner = self.lock_inner();
            if !inner.settings.discord_helper
                || !matches!(inner.runtime.phase, CorePhase::Stopped | CorePhase::Error)
                || inner.active_profile_id.is_none()
            {
                return Ok(false);
            }
        }
        let _op = self.lock_op();
        // Пока ждали op_lock, настройку могли выключить или VPN уже успели
        // запустить из другого места — повторяем проверку под блокировкой.
        {
            let inner = self.lock_inner();
            if !inner.settings.discord_helper
                || !matches!(inner.runtime.phase, CorePhase::Stopped | CorePhase::Error)
                || inner.active_profile_id.is_none()
            {
                return Ok(false);
            }
        }
        self.log("info", "Discord запущен: автоматически включаю VPN");
        let _ = self.flush_dns_cache_for("автозапуск VPN для Discord");
        self.start_core_locked(false)
            .map(|_| true)
            .map_err(|e| format!("Не удалось автоматически включить VPN для Discord: {e}"))
    }

    /// Ручной выбор профиля или отключение сбрасывают память автопереключения:
    /// пользователь сам решил, куда подключаться, и возвращать его на старый
    /// сервер без спроса нельзя.
    pub fn clear_auto_failover_state(&self) {
        let mut inner = self.lock_inner();
        let rt = &mut inner.runtime;
        rt.health_failures = 0;
        rt.health_probe_at = None;
        rt.last_auto_switch = None;
        rt.auto_recovery_target = None;
        rt.recovery_probe_at = None;
        rt.recent_recovery = None;
    }

    /// Переключить роль профиля: основной ↔ резервный.
    pub fn toggle_profile_primary_blocking(&self, id: &str) -> Result<bool, String> {
        let _op = self.lock_op();
        let (name, primary, profiles) = {
            let mut inner = self.lock_inner();
            let Some(pos) = inner.profiles.iter().position(|p| p.profile.id == id) else {
                return Err("Профиль не найден. Возможно, он уже удалён.".to_string());
            };
            let primary = !inner.profiles[pos].profile.primary;
            inner.profiles[pos].profile.primary = primary;
            let name = inner.profiles[pos].profile.name.clone();
            (name, primary, inner.profiles.clone())
        };
        store::save_profiles(&self.data_dir, &profiles)?;
        self.log(
            "info",
            &format!(
                "Профиль «{name}» назначен {}",
                if primary { "основным" } else { "резервным" }
            ),
        );
        Ok(primary)
    }

    /// Перезапуск работающего ядра с текущими настройками/правилами (для применения изменений).
    pub fn restart_core_blocking(&self) -> Result<(), String> {
        let _op = self.lock_op();
        self.restart_core_assume_locked()
    }

    /// То же, но вызывающий уже удерживает op_lock.
    fn restart_core_assume_locked(&self) -> Result<(), String> {
        let active = {
            let inner = self.lock_inner();
            inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some()
        };
        if !active {
            return Ok(());
        }
        let res = self.start_core_locked(true);
        match &res {
            Ok(()) => self.log("info", "Ядро перезапущено с новыми настройками"),
            Err(e) => self.log("error", &format!("Не удалось перезапустить ядро: {e}")),
        }
        res
    }

    fn shutdown_inner(&self, mode: ShutdownMode) {
        if self.shutdown_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let _op = self.lock_op();
        let _ = self.stop_core_locked(true);
        let _discord = self.lock_discord();
        match mode {
            ShutdownMode::Update => {
                // Установщик обновления заменяет resources вместе с exe помощника,
                // поэтому на время обновления его нужно остановить. Новая версия
                // ShelbyThrone при запуске снова поднимет помощник.
                crate::discord_helper::stop_helper(&self.data_dir, &self.resources_dir);
            }
            ShutdownMode::Restart => {
                // Перезапуск — не выход: новый экземпляр сразу подхватит прокси.
            }
            ShutdownMode::Exit => {
                // Выход из ShelbyThrone — полный сток Discord: выгрузить
                // перехват, удалить настройку и погасить локальный шлюз.
                // Открытый Discord закрывается только на время восстановления
                // и затем запускается снова уже без прокси-обвязки.
                match self.restore_discord_stock_blocking(true, false) {
                    Ok(msg) => self.log("info", &format!("Discord при выходе: {msg}")),
                    Err(e) => self.log(
                        "error",
                        &format!("Не удалось полностью вернуть Discord в исходное состояние: {e}"),
                    ),
                }
            }
        }
        self.log("info", "ShelbyThrone завершает работу");
    }

    /// Полная остановка (выход из приложения).
    pub fn shutdown(&self) {
        self.shutdown_inner(ShutdownMode::Exit);
    }

    /// Остановка ядра перед внутренним перезапуском без снятия Discord-прокси.
    pub fn shutdown_for_restart(&self) {
        self.shutdown_inner(ShutdownMode::Restart);
    }

    /// Остановка перед заменой exe/resources установщиком обновления.
    pub fn shutdown_for_update(&self) {
        self.shutdown_inner(ShutdownMode::Update);
    }

    // -----------------------------------------------------------------------
    // Проверка живости процессов и статистика
    // -----------------------------------------------------------------------

    pub fn check_core_health(&self) {
        let exited: Option<(String, Option<i32>, u32)> = {
            let mut inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running {
                return;
            }
            let mut found: Option<(String, Option<i32>, u32)> = None;
            if let Some(sb) = inner.runtime.sing_box.as_mut() {
                if let Ok(Some(st)) = sb.try_wait() {
                    found = Some(("sing-box".to_string(), st.code(), sb.id()));
                }
            }
            if found.is_none() {
                if let Some(xr) = inner.runtime.xray.as_mut() {
                    if let Ok(Some(st)) = xr.try_wait() {
                        found = Some(("Xray".to_string(), st.code(), xr.id()));
                    }
                }
            }
            found
        };
        let Some((name, code, pid)) = exited else {
            return;
        };
        let _op = self.lock_op();
        // Убеждаемся, что это всё ещё тот же процесс (соединение могли успеть перезапустить).
        let still_same = {
            let inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running {
                false
            } else if name == "sing-box" {
                inner.runtime.sing_box.as_ref().map(|c| c.id()) == Some(pid)
            } else {
                inner.runtime.xray.as_ref().map(|c| c.id()) == Some(pid)
            }
        };
        if !still_same {
            return;
        }
        let tail = util::truncate_chars(&self.log_tail(8), 1200);
        let _ = self.stop_core_locked(false);
        let msg = format!(
            "Ядро {name} неожиданно завершилось (код {}).{}\n{}",
            code.map(|c| c.to_string()).unwrap_or_else(|| "неизвестен".to_string()),
            if tail.trim().is_empty() { String::new() } else { "\nПоследние строки лога:".to_string() },
            tail
        );
        {
            let mut inner = self.lock_inner();
            inner.runtime.phase = CorePhase::Error;
            inner.runtime.message = format!("Ядро {name} остановилось");
            inner.runtime.last_error = Some(msg.clone());
            inner.runtime.inbound_only = false;
        }
        self.log(
            "error",
            &format!("Ядро {name} завершилось неожиданно; системный прокси восстановлен: {}", util::truncate_chars(&msg, 600)),
        );
        drop(_op);
        let _ = self.try_auto_switch("ядро неожиданно завершилось", false);
    }

    /// Порядок автопереключения: сначала основные серверы, затем резервные.
    /// Внутри группы порядок циклический — следующий после текущего.
    fn failover_candidates(profiles: &[ProfileInternal], active_id: &str) -> Vec<String> {
        let Some(active) = profiles.iter().find(|p| p.profile.id == active_id) else {
            return profiles.iter().map(|p| p.profile.id.clone()).collect();
        };
        let mut out = Vec::new();
        let push = |out: &mut Vec<String>, p: &ProfileInternal| {
            if p.profile.id != active_id {
                out.push(p.profile.id.clone());
            }
        };
        if active.profile.primary {
            let mut passed = false;
            for p in profiles {
                if p.profile.id == active_id {
                    passed = true;
                    continue;
                }
                if p.profile.primary && passed {
                    push(&mut out, p);
                }
            }
            for p in profiles {
                if p.profile.primary && p.profile.id != active_id && !out.contains(&p.profile.id) {
                    push(&mut out, p);
                }
            }
            for p in profiles {
                if !p.profile.primary {
                    push(&mut out, p);
                }
            }
        } else {
            for p in profiles {
                if p.profile.primary {
                    push(&mut out, p);
                }
            }
            let mut passed = false;
            for p in profiles {
                if p.profile.id == active_id {
                    passed = true;
                    continue;
                }
                if !p.profile.primary && passed {
                    push(&mut out, p);
                }
            }
            for p in profiles {
                if !p.profile.primary
                    && p.profile.id != active_id
                    && !out.contains(&p.profile.id)
                {
                    push(&mut out, p);
                }
            }
        }
        out
    }

    /// Попытаться переключиться на следующий профиль: основные важнее
    /// резервных, а старый сервер запоминается для возврата после оживления.
    /// Вызывается только вне блокировок.
    fn try_auto_switch(&self, reason: &str, respect_cooldown: bool) -> bool {
        let (enabled, profiles, active_id) = {
            let inner = self.lock_inner();
            (
                inner.settings.auto_switch,
                inner.profiles.clone(),
                inner.active_profile_id.clone(),
            )
        };
        if !enabled || profiles.len() < 2 {
            return false;
        }
        let Some(active_id) = active_id else {
            return false;
        };
        let Some(active) = profiles.iter().find(|p| p.profile.id == active_id) else {
            return false;
        };
        let candidates = Self::failover_candidates(&profiles, &active_id);
        if candidates.is_empty() {
            return false;
        }
        let old_name = active.profile.name.clone();
        {
            let mut inner = self.lock_inner();
            if inner.active_profile_id.as_deref() != Some(active_id.as_str()) {
                return false;
            }
            if respect_cooldown {
                if let Some(t) = inner.runtime.last_auto_switch {
                    // Не дёргаем серверы туда-сюда на каждом тике, но 10 секунд
                    // вместо прежних пяти минут — достаточный зазор.
                    if t.elapsed() < AUTO_SWITCH_COOLDOWN {
                        return false;
                    }
                }
            }
            let now = Instant::now();
            inner.runtime.last_auto_switch = Some(now);
            inner.runtime.health_failures = 0;
            inner.runtime.health_probe_at = Some(now);
            // Первый оборвавшийся сервер — цель возврата. Если затем упадёт
            // и резервный, цель не меняется: ждём именно исходный основной.
            if inner.runtime.auto_recovery_target.is_none() {
                inner.runtime.auto_recovery_target = Some(active_id.clone());
            }
            inner.runtime.recovery_probe_at = Some(now + RECOVERY_PROBE_INTERVAL);
        }
        // Если первый кандидат не поднялся, пробуем следующий по приоритету,
        // а не оставляем пользователя с мёртвым ядром. Это важно для быстрого
        // перебора резервных серверов.
        let mut last_error: Option<String> = None;
        for next_id in candidates {
            let next_name = profiles
                .iter()
                .find(|p| p.profile.id == next_id)
                .map(|p| p.profile.name.clone())
                .unwrap_or_else(|| next_id.clone());
            self.log(
                "warn",
                &format!(
                    "Автопереключение ({reason}): профиль «{old_name}» заменён на «{next_name}»"
                ),
            );
            let select_error = self.set_active_profile_blocking(Some(next_id.clone())).err();
            if let Some(e) = &select_error {
                self.log(
                    "error",
                    &format!("Автопереключение на «{next_name}» не удалось: {e}"),
                );
                last_error = Some(e.clone());
            }
            let running = self.lock_inner().runtime.phase == CorePhase::Running;
            if running {
                return true;
            }
            if let Err(e) = self.connect_blocking() {
                self.log(
                    "error",
                    &format!("Автопереключение: не удалось подключиться к «{next_name}»: {e}"),
                );
                last_error = Some(e);
            } else {
                return true;
            }
        }
        if let Some(e) = last_error {
            self.log(
                "error",
                &format!("Автопереключение не удалось ни для одного сервера: {e}"),
            );
        }
        false
    }

    /// Раз в 30 секунд проверять, ожил ли оборвавшийся сервер (настоящим
    /// запросом через его туннель), и сразу возвращаться на него, даже если
    /// сейчас работает резервный.
    fn try_recover_previous_blocking(&self) -> bool {
        let (target_id, active_id, target_profile, settings) = {
            let mut inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running
                || !inner.settings.auto_switch
                || inner.settings.mode == RouteMode::Direct
            {
                return false;
            }
            let Some(target_id) = inner.runtime.auto_recovery_target.clone() else {
                return false;
            };
            let Some(active_id) = inner.runtime.active_profile_id.clone() else {
                return false;
            };
            if active_id == target_id {
                inner.runtime.auto_recovery_target = None;
                inner.runtime.recovery_probe_at = None;
                return false;
            }
            let Some(target_profile) = inner
                .profiles
                .iter()
                .find(|p| p.profile.id == target_id)
                .cloned()
            else {
                inner.runtime.auto_recovery_target = None;
                inner.runtime.recovery_probe_at = None;
                return false;
            };
            let now = Instant::now();
            // Если этот же сервер уже «оживал», но снова сломался, не
            // переключаемся туда каждые пять секунд: ждём минуту стабильности.
            if let Some((id, at)) = &inner.runtime.recent_recovery {
                if id == &target_id && at.elapsed() < RECOVERY_RETRY_AFTER_BOUNCE {
                    let until = *at + RECOVERY_RETRY_AFTER_BOUNCE;
                    if inner.runtime.recovery_probe_at.map(|t| t < until).unwrap_or(true) {
                        inner.runtime.recovery_probe_at = Some(until);
                    }
                    return false;
                }
            }
            if let Some(t) = inner.runtime.recovery_probe_at {
                if now < t {
                    return false;
                }
            }
            // Отметим начало пробы сразу, чтобы следующий тик не запустил её
            // параллельно. Следующая попытка — через интервал восстановления.
            inner.runtime.recovery_probe_at = Some(now + RECOVERY_PROBE_INTERVAL);
            (
                target_id,
                active_id,
                target_profile,
                inner.settings.clone(),
            )
        };
        let alive = {
            let _probe_guard = self.probe_lock.lock().unwrap_or_else(|e| e.into_inner());
            crate::probe::probe_profile_blocking(
                &self.data_dir,
                &self.resources_dir,
                &settings,
                &target_profile,
            )
            .is_ok()
        };
        if !alive {
            return false;
        }
        // Пока пробовали порт, пользователь мог вручную выбрать другой профиль.
        {
            let inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running
                || !inner.settings.auto_switch
                || inner.runtime.active_profile_id.as_deref() != Some(active_id.as_str())
                || inner.active_profile_id.as_deref() != Some(active_id.as_str())
            {
                return false;
            }
        }
        let target_name = {
            let inner = self.lock_inner();
            inner
                .profiles
                .iter()
                .find(|p| p.profile.id == target_id)
                .map(|p| p.profile.name.clone())
                .unwrap_or_else(|| target_id.clone())
        };
        self.log(
            "info",
            &format!(
                "Сервер «{target_name}» снова проходит проверку через VPN — возвращаю его основным"
            ),
        );
        if let Err(e) = self.set_active_profile_blocking(Some(target_id.clone())) {
            self.log("error", &format!("Не удалось вернуться на «{target_name}»: {e}"));
            // Проверка прошла, но полноценно подняться не удалось. Не оставляем
            // человека с ошибкой: уходим обратно на резервный и не пробуем этот
            // же «оживший» сервер снова целую минуту.
            {
                let mut inner = self.lock_inner();
                inner.runtime.recent_recovery = Some((target_id, Instant::now()));
                inner.runtime.recovery_probe_at = Some(
                    Instant::now() + RECOVERY_RETRY_AFTER_BOUNCE,
                );
            }
            let _ = self.try_auto_switch("не удалось вернуться на основной сервер", false);
            return false;
        }
        {
            let mut inner = self.lock_inner();
            inner.runtime.auto_recovery_target = None;
            inner.runtime.recovery_probe_at = None;
            inner.runtime.last_auto_switch = Some(Instant::now());
            inner.runtime.health_probe_at = Some(Instant::now());
            inner.runtime.recent_recovery = Some((target_id, Instant::now()));
        }
        true
    }

    /// Проверка доступности текущего TCP-сервера раз в две секунды. Четыре
    /// неудачи подряд (примерно 6–8 секунд) запускают автопереключение.
    /// UDP-протоколы (Hysteria/TUIC/WireGuard) проверяются по падению процесса.
    /// Проверка, что через активный туннель реально проходит HTTP-запрос
    /// (а не только отвечает локальный SOCKS5-порт).
    fn exit_ping_blocking(port: u16) -> Option<u64> {
        crate::latency::proxy_http_ping_rtt(port, Duration::from_secs(2)).ok()
    }

    /// Число для колонки «пинг»: прямой TCP-пинг до точки входа, если его
    /// удалось измерить. HTTP-время через выход оставляем только запасным
    /// вариантом — оно включает путь до сайта и обратно и в разы больше.
    fn display_latency(server: &str, port: u16, fallback_http_ms: u64) -> u64 {
        crate::latency::direct_tcp_rtt(server, port, Duration::from_millis(1500))
            .unwrap_or(fallback_http_ms)
    }

    fn health_probe_tick(&self) {
        // Сначала проверяем, не ожил ли сервер, с которого мы ушли.
        if self.try_recover_previous_blocking() {
            return;
        }
        let (proxy_url, auto_switch, profile_count, active_id, server, port) = {
            let mut inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running
                || inner.settings.mode == RouteMode::Direct
            {
                return;
            }
            let Some(active_id) = inner.active_profile_id.clone() else {
                return;
            };
            let now = Instant::now();
            if let Some(t) = inner.runtime.health_probe_at {
                if now.duration_since(t) < HEALTH_PROBE_INTERVAL {
                    return;
                }
            }
            inner.runtime.health_probe_at = Some(now);
            let (server, port) = inner
                .profiles
                .iter()
                .find(|p| p.profile.id == active_id)
                .map(|p| (p.profile.server.clone(), p.profile.port))
                .unwrap_or_default();
            (
                inner.settings.mixed_port,
                inner.settings.auto_switch,
                inner.profiles.len(),
                active_id,
                server,
                port,
            )
        };
        // Проверяем реальный HTTP-выход через текущий туннель, а не только
        // мгновенный ответ локального SOCKS5-порта.
        let measured = Self::exit_ping_blocking(proxy_url);
        let ok = measured.is_some();
        let ms = measured
            .map(|http_ms| Self::display_latency(&server, port, http_ms))
            .unwrap_or(0);
        let now = now_ms();
        let mut save_profiles = false;
        let failures = {
            let mut inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running
                || inner.active_profile_id.as_deref() != Some(active_id.as_str())
            {
                return;
            }
            if ok {
                if let Some(p) = inner.profiles.iter_mut().find(|p| p.profile.id == active_id) {
                    p.profile.latency_ms = Some(ms);
                    p.profile.tested_at = Some(now);
                    save_profiles = true;
                }
                inner.runtime.health_failures = 0;
                0
            } else {
                inner.runtime.health_failures = inner.runtime.health_failures.saturating_add(1);
                let failures = inner.runtime.health_failures;
                if failures >= HEALTH_FAILURE_THRESHOLD {
                    if let Some(p) = inner.profiles.iter_mut().find(|p| p.profile.id == active_id) {
                        p.profile.latency_ms = None;
                        p.profile.tested_at = Some(now);
                        save_profiles = true;
                    }
                }
                failures
            }
        };
        if save_profiles {
            let profiles = {
                let inner = self.lock_inner();
                inner.profiles.clone()
            };
            let _ = store::save_profiles(&self.data_dir, &profiles);
        }
        if auto_switch && profile_count >= 2 && failures >= HEALTH_FAILURE_THRESHOLD {
            self.log(
                "warn",
                "Через текущий сервер нет выхода в интернет — пробую автопереключение",
            );
            let _ = self.try_auto_switch("сервер перестал отвечать", true);
        }
    }

    /// Профили, для которых ещё не определена страна сервера.
    pub fn profiles_without_country(&self) -> Vec<String> {
        let inner = self.lock_inner();
        inner
            .profiles
            .iter()
            .filter(|p| p.profile.country.is_none() && p.profile.country_code.is_none())
            .map(|p| p.profile.id.clone())
            .collect()
    }

    /// Фоновое определение страны сервера по его IP (ipwho.is, при недоступности — country.is).
    /// Вызывать из отдельного потока: сеть может занять несколько секунд.
    pub fn lookup_profile_country_blocking(&self, profile_id: &str) -> bool {
        let (host, port) = {
            let inner = self.lock_inner();
            let Some(p) = inner.profiles.iter().find(|p| p.profile.id == profile_id) else {
                return false;
            };
            (p.profile.server.clone(), p.profile.port)
        };
        let host = host.trim();
        if host.is_empty() {
            return false;
        }
        let ip = if let Ok(ip) = host.parse::<IpAddr>() {
            Some(ip)
        } else {
            format!("{host}:{port}")
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
                .map(|a| a.ip())
        };
        let Some(ip) = ip else {
            return false;
        };
        let mut country: Option<String> = None;
        let mut code: Option<String> = None;
        let mut city: Option<String> = None;
        // ipwho.is отдаёт и название страны, и код, и город.
        if let Ok(resp) = http::get(
            &format!("https://ipwho.is/{ip}"),
            Duration::from_secs(6),
            Some("ShelbyThrone/1.0"),
        ) {
            if resp.status == 200 {
                if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
                    if v.get("success").and_then(|x| x.as_bool()) != Some(false) {
                        country = v.get("country").and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                        code = v.get("country_code").and_then(|x| x.as_str()).map(|s| s.trim().to_uppercase()).filter(|s| s.len() == 2);
                        city = v.get("city").and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    }
                }
            }
        }
        if country.is_none() && code.is_none() {
            if let Ok(resp) = http::get(
                &format!("https://api.country.is/{ip}"),
                Duration::from_secs(5),
                Some("ShelbyThrone/1.0"),
            ) {
                if resp.status == 200 {
                    if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
                        code = v
                            .get("country")
                            .and_then(|x| x.as_str())
                            .map(|s| s.trim().to_uppercase())
                            .filter(|s| s.len() == 2);
                    }
                }
            }
        }
        if country.is_none() && code.is_none() {
            return false;
        }
        let _op = self.lock_op();
        let mut inner = self.lock_inner();
        let Some(p) = inner.profiles.iter_mut().find(|p| p.profile.id == profile_id) else {
            return false;
        };
        p.profile.country = country;
        p.profile.country_code = code;
        p.profile.city = city;
        let profiles = inner.profiles.clone();
        drop(inner);
        if let Err(e) = store::save_profiles(&self.data_dir, &profiles) {
            self.log("warn", &format!("Не удалось сохранить страну профиля: {e}"));
            return false;
        }
        drop(_op);
        self.log(
            "info",
            &format!(
                "Страна сервера {}: {}",
                util::truncate_chars(host, 80),
                profiles
                    .iter()
                    .find(|p| p.profile.id == profile_id)
                    .and_then(|p| p.profile.country_code.clone().or_else(|| p.profile.country.clone()))
                    .unwrap_or_else(|| "?".to_string())
            ),
        );
        true
    }

    /// Нужно ли определить страну фактического выхода для активного профиля.
    pub fn exit_country_needed(&self) -> bool {
        let inner = self.lock_inner();
        inner.runtime.phase == CorePhase::Running
            && inner
                .active_profile()
                .map(|p| {
                    inner.runtime.exit_lookup_pending
                        || (p.profile.exit_country.is_none() && p.profile.exit_country_code.is_none())
                })
                .unwrap_or(false)
    }

    /// Определить страну выхода через сам VPN (важно для каскадов, когда сервер
    /// находится в одной стране, а выход — в другой). Запрос идёт через локальный
    /// прокси и принудительно маршрутизируется в proxy.
    pub fn lookup_exit_country_blocking(&self) -> bool {
        let (profile_id, proxy_url) = {
            let inner = self.lock_inner();
            if inner.runtime.phase != CorePhase::Running {
                return false;
            }
            let Some(active) = inner.active_profile() else {
                return false;
            };
            if !inner.runtime.exit_lookup_pending
                && (active.profile.exit_country.is_some() || active.profile.exit_country_code.is_some())
            {
                return false;
            }
            (
                active.profile.id.clone(),
                format!("http://127.0.0.1:{}", inner.settings.mixed_port),
            )
        };
        let mut country: Option<String> = None;
        let mut code: Option<String> = None;
        let mut city: Option<String> = None;
        if let Ok(resp) = http::get_via_proxy(
            "https://ipwho.is/",
            &proxy_url,
            Duration::from_secs(8),
        ) {
            if resp.status == 200 {
                if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
                    if v.get("success").and_then(|x| x.as_bool()) != Some(false) {
                        country = v.get("country").and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                        code = v.get("country_code").and_then(|x| x.as_str()).map(|s| s.trim().to_uppercase()).filter(|s| s.len() == 2);
                        city = v.get("city").and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    }
                }
            }
        }
        if country.is_none() && code.is_none() {
            if let Ok(resp) = http::get_via_proxy(
                "https://api.country.is/",
                &proxy_url,
                Duration::from_secs(6),
            ) {
                if resp.status == 200 {
                    if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
                        code = v
                            .get("country")
                            .and_then(|x| x.as_str())
                            .map(|s| s.trim().to_uppercase())
                            .filter(|s| s.len() == 2);
                    }
                }
            }
        }
        if country.is_none() && code.is_none() {
            return false;
        }
        let _op = self.lock_op();
        let mut inner = self.lock_inner();
        // Пока шёл запрос, пользователь мог отключиться или сменить профиль.
        if inner.runtime.phase != CorePhase::Running
            || inner.active_profile_id.as_deref() != Some(profile_id.as_str())
        {
            return false;
        }
        let Some(p) = inner.profiles.iter_mut().find(|p| p.profile.id == profile_id) else {
            return false;
        };
        p.profile.exit_country = country;
        p.profile.exit_country_code = code;
        p.profile.exit_city = city;
        inner.runtime.exit_lookup_pending = false;
        let profiles = inner.profiles.clone();
        drop(inner);
        if let Err(e) = store::save_profiles(&self.data_dir, &profiles) {
            self.log("warn", &format!("Не удалось сохранить страну выхода: {e}"));
            return false;
        }
        self.log(
            "info",
            &format!(
                "Страна выхода: {}",
                profiles
                    .iter()
                    .find(|p| p.profile.id == profile_id)
                    .and_then(|p| p.profile.exit_country_code.clone().or_else(|| p.profile.exit_country.clone()))
                    .unwrap_or_else(|| "?".to_string())
            ),
        );
        true
    }

    /// Один тик фонового монитора: проверка процессов + статистика Clash API.
    pub fn monitor_tick(&self) {
        self.check_core_health();
        let (running, clash_port) = {
            let inner = self.lock_inner();
            (inner.runtime.phase == CorePhase::Running, inner.settings.clash_port)
        };
        if !running {
            return;
        }
        let url = format!("http://127.0.0.1:{clash_port}/connections");
        let stats = http::get(&url, Duration::from_millis(800), None)
            .ok()
            .filter(|r| r.status == 200)
            .and_then(|r| serde_json::from_str::<Value>(&r.body).ok());
        // Ошибка Clash API не должна выключать контроль живости и
        // автопереключение: иначе зависший API оставляет мёртвый VPN.
        if let Some(v) = stats {
            let dl = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
            let ul = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(0);
            let conns = v
                .get("connections")
                .and_then(|x| x.as_array())
                .map(|a| a.len())
                .unwrap_or(0) as u32;
            let now = Instant::now();
            let mut inner = self.lock_inner();
            if inner.runtime.phase == CorePhase::Running {
                let rt = &mut inner.runtime;
                if let Some((mark, pdl, pul)) = rt.stats_mark {
                    let dt = now.duration_since(mark).as_secs_f64();
                    if dt > 0.05 {
                        if dl >= pdl {
                            rt.download_rate = ((dl - pdl) as f64 / dt) as u64;
                        } else {
                            rt.download_rate = 0;
                        }
                        if ul >= pul {
                            rt.upload_rate = ((ul - pul) as f64 / dt) as u64;
                        } else {
                            rt.upload_rate = 0;
                        }
                    }
                }
                rt.stats_mark = Some((now, dl, ul));
                rt.download_total = dl;
                rt.upload_total = ul;
                rt.connections = conns;
            }
        }
        self.health_probe_tick();
    }

    // -----------------------------------------------------------------------
    // Настройки
    // -----------------------------------------------------------------------

    pub fn update_settings(&self, new_settings: Settings) -> Result<(), String> {
        new_settings.validate()?;
        if new_settings.tun_enabled && !self.is_admin {
            return Err("Для TUN нужны права администратора.".to_string());
        }
        let _op = self.lock_op();
        let prev_discord_helper = self.current_settings().discord_helper;
        let mut restart = false;
        let mut proxy_changed = false;
        let mut launch_changed = false;
        let mut was_active = false;
        {
            let mut inner = self.lock_inner();
            let old = inner.settings.clone();
            restart = old.mode != new_settings.mode
                || old.mixed_port != new_settings.mixed_port
                || old.clash_port != new_settings.clash_port
                || old.dns_mode != new_settings.dns_mode
                || old.dns_server != new_settings.dns_server
                || old.mtu != new_settings.mtu
                || old.tun_enabled != new_settings.tun_enabled
                || old.tun_stack != new_settings.tun_stack
                || old.allow_lan != new_settings.allow_lan
                || old.log_level != new_settings.log_level
                || old.discord_helper != new_settings.discord_helper;
            proxy_changed = old.system_proxy != new_settings.system_proxy;
            launch_changed = old.launch_at_login != new_settings.launch_at_login;
            was_active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            if old.auto_switch != new_settings.auto_switch {
                let rt = &mut inner.runtime;
                rt.health_failures = 0;
                rt.health_probe_at = None;
                rt.auto_recovery_target = None;
                rt.recovery_probe_at = None;
                rt.recent_recovery = None;
                rt.last_auto_switch = None;
            }
            inner.settings = new_settings.clone();
            self.save_settings_locked(&inner)?;
        }
        if launch_changed {
            if let Ok(exe) = std::env::current_exe() {
                match crate::autostart::apply(new_settings.launch_at_login, &exe) {
                    Ok(()) => self.log(
                        "info",
                        if new_settings.launch_at_login {
                            "Автозапуск включён"
                        } else {
                            "Автозапуск выключен"
                        },
                    ),
                    Err(e) => self.log("warn", &format!("Автозапуск: {e}")),
                }
            }
        }
        if was_active && restart {
            let res = self.start_core_locked(true);
            match res {
                Ok(()) => self.log("info", "Настройки применены: ядро перезапущено"),
                Err(e) => self.log("error", &format!("Не удалось применить настройки (перезапуск ядра): {e}")),
            }
        } else if was_active && proxy_changed {
            let running = {
                let inner = self.lock_inner();
                inner.runtime.phase == CorePhase::Running
            };
            if running {
                match self.proxy_apply(&new_settings) {
                    Ok(applied) => {
                        let mut inner = self.lock_inner();
                        inner.runtime.system_proxy_applied = applied;
                    }
                    Err(e) => {
                        self.log("error", &format!("Системный прокси: {e}"));
                        let mut inner = self.lock_inner();
                        inner.runtime.last_error = Some(e);
                    }
                }
            }
        }
        self.log("info", "Настройки сохранены");
        // При включении «Discord через VPN» сначала поднимаем ядро, и только
        // потом перезапускаем Discord. Если VPN поднять не удалось, возвращаем
        // тумблер в выключенное состояние и не трогаем Discord.
        if !prev_discord_helper && new_settings.discord_helper {
            let (needs_core, has_profile) = {
                let inner = self.lock_inner();
                (
                    !inner.runtime.phase.is_active() && inner.runtime.sing_box.is_none(),
                    inner.active_profile_id.is_some(),
                )
            };
            if needs_core {
                let failure = if !has_profile {
                    Some("не выбран активный VPN-профиль".to_string())
                } else {
                    self.log(
                        "info",
                        "Discord через VPN включён: подключаю VPN до перезапуска Discord",
                    );
                    let _ = self.flush_dns_cache_for("включение Discord-прокси");
                    match self.start_core_locked(false) {
                        Ok(()) => {
                            self.log("info", "VPN для Discord подключён автоматически");
                            None
                        }
                        Err(e) => Some(e),
                    }
                };
                if let Some(e) = failure {
                    let rollback = {
                        let mut inner = self.lock_inner();
                        inner.settings.discord_helper = false;
                        self.save_settings_locked(&inner)
                    };
                    let msg = format!(
                        "Discord через VPN не включён: не удалось автоматически подключить VPN: {e}"
                    );
                    self.log("error", &msg);
                    if let Err(save_error) = rollback {
                        self.log(
                            "error",
                            &format!("Не удалось вернуть настройку Discord через VPN: {save_error}"),
                        );
                    }
                    return Err(msg);
                }
            }
        }
        if prev_discord_helper != new_settings.discord_helper {
            let applied = self.apply_discord_helper_after_toggle_blocking();
            if let Err(e) = applied {
                self.log("warn", &format!("Помощник Discord: {e}"));
            }
        } else if prev_discord_helper || new_settings.discord_helper {
            if let Err(e) = self.apply_discord_helper_blocking() {
                self.log("warn", &format!("Помощник Discord: {e}"));
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Профили / подписки
    // -----------------------------------------------------------------------

    pub fn set_active_profile_blocking(&self, id: Option<String>) -> Result<(), String> {
        let _op = self.lock_op();
        let mut was_active = false;
        let mut same_running = false;
        {
            let mut inner = self.lock_inner();
            if let Some(id) = &id {
                if !inner.profiles.iter().any(|p| &p.profile.id == id) {
                    return Err("Профиль не найден. Возможно, он был удалён.".to_string());
                }
            }
            same_running = inner.runtime.phase == CorePhase::Running
                && inner.runtime.active_profile_id == id
                && id.is_some();
            inner.active_profile_id = id.clone();
            self.save_state_locked(&inner)?;
            was_active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
        }
        if id.is_none() && was_active {
            let _ = self.stop_core_locked(true);
        } else if was_active && !same_running {
            self.start_core_locked(true)?;
        }
        Ok(())
    }

    pub fn delete_profile_blocking(&self, id: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let mut stop = false;
        {
            let mut inner = self.lock_inner();
            let Some(pos) = inner.profiles.iter().position(|p| p.profile.id == id) else {
                return Err("Профиль не найден. Возможно, он уже удалён.".to_string());
            };
            let removed = inner.profiles.remove(pos);
            if inner.runtime.active_profile_id.as_deref() == Some(id) {
                stop = true;
            }
            recompute_subscription_counts(&mut inner);
            ensure_active_selection(&mut inner);
            if let Err(e) = store::save_profiles(&self.data_dir, &inner.profiles) {
                return Err(e);
            }
            let _ = self.save_state_locked(&inner);
            let _ = store::save_subscriptions(&self.data_dir, &inner.subscriptions);
            self.log(
                "info",
                &format!("Профиль удалён: {} ({})", removed.profile.name, removed.profile.protocol),
            );
        }
        if stop {
            let _ = self.stop_core_locked(true);
        }
        Ok(())
    }

    pub fn delete_subscription_blocking(&self, id: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let mut stop = false;
        {
            let mut inner = self.lock_inner();
            let Some(pos) = inner.subscriptions.iter().position(|s| s.id == id) else {
                return Err("Подписка не найдена. Возможно, она уже удалена.".to_string());
            };
            let sub = inner.subscriptions.remove(pos);
            let removed_ids: Vec<String> = inner
                .profiles
                .iter()
                .filter(|p| p.profile.group_id.as_deref() == Some(id))
                .map(|p| p.profile.id.clone())
                .collect();
            if inner
                .runtime
                .active_profile_id
                .as_ref()
                .map(|a| removed_ids.contains(a))
                .unwrap_or(false)
            {
                stop = true;
            }
            inner.profiles.retain(|p| p.profile.group_id.as_deref() != Some(id));
            ensure_active_selection(&mut inner);
            if let Err(e) = store::save_profiles(&self.data_dir, &inner.profiles) {
                return Err(e);
            }
            store::save_subscriptions(&self.data_dir, &inner.subscriptions)?;
            let _ = self.save_state_locked(&inner);
            self.log(
                "info",
                &format!("Подписка удалена: {} (профилей: {})", sub.name, removed_ids.len()),
            );
        }
        if stop {
            let _ = self.stop_core_locked(true);
        }
        Ok(())
    }

    pub fn import_share_text_blocking(&self, text: &str) -> Result<ImportAddResult, String> {
        let parsed = parse::parse_share_text(text);
        self.add_imported(parsed, None)
    }

    fn add_imported(
        &self,
        parsed: parse::ParseOutput,
        group: Option<(&str, &str)>,
    ) -> Result<ImportAddResult, String> {
        let _op = self.lock_op();
        let mut errors = parsed.errors;
        if parsed.profiles.is_empty() {
            if errors.is_empty() {
                errors.push("Не найдено ни одного профиля".to_string());
            }
            let failed = errors.len() as u32;
            self.log("warn", &format!("Импорт: профили не найдены (ошибок: {failed})"));
            return Ok(ImportAddResult {
                imported: 0,
                failed,
                errors,
            });
        }
        let mut inner = self.lock_inner();
        let start_idx = inner.profiles.len();
        let mut added = 0u32;
        for p in parsed.profiles {
            let rec = ProfileInternal::new(
                uuid::Uuid::new_v4().to_string(),
                p.name,
                p.server,
                p.port,
                p.config,
                group.map(|_| ProfileSource::Subscription).unwrap_or(ProfileSource::Import),
                group.map(|(id, _)| id.to_string()),
                group.map(|(_, name)| name.to_string()),
            );
            inner.profiles.push(rec);
            added += 1;
        }
        ensure_active_selection(&mut inner);
        if let Err(e) = store::save_profiles(&self.data_dir, &inner.profiles) {
            inner.profiles.truncate(start_idx);
            errors.push(format!("Не удалось сохранить профили: {e}"));
            return Ok(ImportAddResult {
                imported: 0,
                failed: errors.len() as u32,
                errors,
            });
        }
        let _ = self.save_state_locked(&inner);
        let failed = errors.len() as u32;
        drop(inner);
        self.log("info", &format!("Импортировано профилей: {added}, ошибок: {failed}"));
        Ok(ImportAddResult {
            imported: added,
            failed,
            errors,
        })
    }

    fn subscription_name(name: Option<String>, url: &str) -> String {
        if let Some(n) = name {
            let t = n.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        if !url.is_empty() {
            if let Ok(u) = url::Url::parse(url) {
                if let Some(h) = u.host_str() {
                    return format!("Подписка {h}");
                }
            }
        }
        "Подписка".to_string()
    }

    fn fetch_subscription(url: &str) -> Result<String, String> {
        let u = url.trim();
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err("Некорректный адрес подписки: ожидается http:// или https://.".to_string());
        }
        let resp = http::get(u, Duration::from_secs(25), Some("ShelbyThrone/1.0"))
            .map_err(|e| format!("Не удалось загрузить подписку: {}", util::truncate_chars(&e, 300)))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("Сервер подписки вернул HTTP {}.", resp.status));
        }
        if resp.body.trim().is_empty() {
            return Err("Сервер подписки вернул пустой ответ.".to_string());
        }
        Ok(resp.body)
    }

    pub fn import_subscription_blocking(
        &self,
        url: &str,
        name: Option<String>,
    ) -> Result<ImportAddResult, String> {
        let url = url.trim().to_string();
        let content = Self::fetch_subscription(&url)?;
        let parsed = parse::parse_content(&content);
        if parsed.profiles.is_empty() {
            let reason = parsed
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "не найдено ни одного профиля".to_string());
            return Err(format!(
                "Не удалось распознать профили подписки: {}",
                util::truncate_chars(&reason, 300)
            ));
        }
        self.store_subscription(&url, name, parsed, None)
    }

    pub fn import_subscription_text_blocking(
        &self,
        name: &str,
        content: &str,
    ) -> Result<ImportAddResult, String> {
        let parsed = parse::parse_content(content);
        if parsed.profiles.is_empty() {
            let reason = parsed
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "не найдено ни одного профиля".to_string());
            return Err(format!(
                "Не удалось распознать профили: {}",
                util::truncate_chars(&reason, 300)
            ));
        }
        let name = Self::subscription_name(
            if name.trim().is_empty() { None } else { Some(name.to_string()) },
            "",
        );
        self.store_subscription("", Some(name), parsed, None)
    }

    pub fn refresh_subscription_blocking(&self, id: &str) -> Result<ImportAddResult, String> {
        let sub = {
            let inner = self.lock_inner();
            inner.subscriptions.iter().find(|s| s.id == id).cloned()
        };
        let Some(sub) = sub else {
            return Err("Подписка не найдена. Возможно, она была удалена.".to_string());
        };
        if sub.url.trim().is_empty() {
            let msg = "Подписка добавлена из текста и не может быть обновлена по URL.".to_string();
            let mut inner = self.lock_inner();
            if let Some(s) = inner.subscriptions.iter_mut().find(|s| s.id == id) {
                s.last_error = Some(msg.clone());
            }
            let _ = store::save_subscriptions(&self.data_dir, &inner.subscriptions);
            return Err(msg);
        }
        let content = match Self::fetch_subscription(&sub.url) {
            Ok(c) => c,
            Err(e) => {
                let msg = util::truncate_chars(&e, 400);
                let mut inner = self.lock_inner();
                if let Some(s) = inner.subscriptions.iter_mut().find(|s| s.id == id) {
                    s.last_error = Some(msg.clone());
                }
                let _ = store::save_subscriptions(&self.data_dir, &inner.subscriptions);
                self.log("warn", &format!("Не удалось обновить подписку «{}»: {msg}", sub.name));
                return Err(msg);
            }
        };
        let parsed = parse::parse_content(&content);
        if parsed.profiles.is_empty() {
            let reason = parsed
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "не найдено ни одного профиля".to_string());
            let msg = format!(
                "Не удалось распознать профили подписки: {}",
                util::truncate_chars(&reason, 300)
            );
            let mut inner = self.lock_inner();
            if let Some(s) = inner.subscriptions.iter_mut().find(|s| s.id == id) {
                s.last_error = Some(msg.clone());
            }
            let _ = store::save_subscriptions(&self.data_dir, &inner.subscriptions);
            return Err(msg);
        }
        let result = self.store_subscription(&sub.url, Some(sub.name.clone()), parsed, Some(id))?;
        // Если активный профиль принадлежит этой подписке и ядро запущено — переподключаемся.
        let should_reconnect = {
            let inner = self.lock_inner();
            let active_group = inner.active_profile().and_then(|p| p.profile.group_id.clone());
            inner.runtime.phase.is_active() && active_group.as_deref() == Some(id)
        };
        if should_reconnect {
            let _ = self.restart_core_blocking();
        }
        Ok(result)
    }

    fn store_subscription(
        &self,
        url: &str,
        name: Option<String>,
        parsed: parse::ParseOutput,
        existing_id: Option<&str>,
    ) -> Result<ImportAddResult, String> {
        let _op = self.lock_op();
        let mut errors = parsed.errors;
        let failed = errors.len() as u32;
        let sub_name = Self::subscription_name(name, url);
        let sub_id = existing_id
            .map(|s| s.to_string())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let now = now_ms();

        // Детерминированные id профилей (стабильны при обновлении подписки).
        let mut used: HashMap<String, u32> = HashMap::new();
        let mut new_profiles: Vec<ProfileInternal> = Vec::new();
        for p in parsed.profiles {
            let canonical = format!(
                "{}|{}|{}|{}",
                p.name,
                p.server,
                p.port,
                serde_json::to_string(&p.config).unwrap_or_default()
            );
            let base = format!("{sub_id}-{}", util::short_hash(&canonical));
            let counter = used.entry(base.clone()).or_insert(0);
            *counter += 1;
            let id = if *counter == 1 {
                base.clone()
            } else {
                format!("{base}-{}", *counter)
            };
            new_profiles.push(ProfileInternal::new(
                id,
                p.name,
                p.server,
                p.port,
                p.config,
                ProfileSource::Subscription,
                Some(sub_id.clone()),
                Some(sub_name.clone()),
            ));
        }
        if new_profiles.is_empty() {
            if errors.is_empty() {
                errors.push("В подписке не найдено ни одного профиля".to_string());
            }
            return Ok(ImportAddResult {
                imported: 0,
                failed: errors.len() as u32,
                errors,
            });
        }
        let last_error = if errors.is_empty() {
            None
        } else {
            Some(format!(
                "Не распознано записей: {} ({})",
                errors.len(),
                util::truncate_chars(&errors.first().cloned().unwrap_or_default(), 150)
            ))
        };

        let mut inner = self.lock_inner();
        // Сохраняем замеры задержки и роль «основной / резервный» для профилей
        // с теми же стабильными id — обновление подписки не должно их сбрасывать.
        let mut old_latency: HashMap<String, (Option<u64>, Option<u64>, bool)> = HashMap::new();
        for old in inner.profiles.iter() {
            old_latency.insert(
                old.profile.id.clone(),
                (
                    old.profile.latency_ms,
                    old.profile.tested_at,
                    old.profile.primary,
                ),
            );
        }
        for p in new_profiles.iter_mut() {
            if let Some((lat, tested, primary)) = old_latency.get(&p.profile.id) {
                p.profile.latency_ms = *lat;
                p.profile.tested_at = *tested;
                p.profile.primary = *primary;
            }
        }
        let imported = new_profiles.len() as u32;
        let was_there = inner.subscriptions.iter().position(|s| s.id == sub_id);
        let old_ids: Vec<String> = inner
            .profiles
            .iter()
            .filter(|p| p.profile.group_id.as_deref() == Some(sub_id.as_str()))
            .map(|p| p.profile.id.clone())
            .collect();
        if old_ids.contains(&inner.active_profile_id.clone().unwrap_or_default()) {
            inner.active_profile_id = None;
        }
        inner.profiles.retain(|p| p.profile.group_id.as_deref() != Some(sub_id.as_str()));
        inner.profiles.extend(new_profiles);
        match was_there {
            Some(pos) => {
                let s = &mut inner.subscriptions[pos];
                s.name = sub_name.clone();
                s.url = url.to_string();
                s.profile_count = imported;
                s.updated_at = now;
                s.last_error = last_error;
            }
            None => {
                inner.subscriptions.push(Subscription {
                    id: sub_id.clone(),
                    name: sub_name.clone(),
                    url: url.to_string(),
                    profile_count: imported,
                    updated_at: now,
                    auto_update: true,
                    last_error,
                });
            }
        }
        ensure_active_selection(&mut inner);
        store::save_profiles(&self.data_dir, &inner.profiles)?;
        store::save_subscriptions(&self.data_dir, &inner.subscriptions)?;
        let _ = self.save_state_locked(&inner);
        drop(inner);
        self.log(
            "info",
            &format!(
                "Подписка «{sub_name}»: профилей {imported}, ошибок {failed}, {}",
                if existing_id.is_some() { "обновлена" } else { "добавлена" }
            ),
        );
        Ok(ImportAddResult {
            imported,
            failed,
            errors,
        })
    }

    pub fn test_profile_blocking(&self, id: &str) -> ProfileTestResult {
        let profile = {
            let inner = self.lock_inner();
            inner.profiles.iter().find(|p| p.profile.id == id).cloned()
        };
        let Some(p) = profile else {
            return ProfileTestResult {
                id: id.to_string(),
                latency_ms: None,
                ok: false,
                error: Some("Профиль не найден. Возможно, он был удалён.".to_string()),
            };
        };
        let (exit_proxy, settings) = {
            let inner = self.lock_inner();
            let active = inner.runtime.phase == CorePhase::Running
                && inner.settings.mode != RouteMode::Direct
                && inner.active_profile_id.as_deref() == Some(id);
            (
                active.then_some(inner.settings.mixed_port),
                inner.settings.clone(),
            )
        };
        let result: Result<u64, String> = if let Some(port) = exit_proxy {
            match Self::exit_ping_blocking(port) {
                Some(http_ms) => Ok(Self::display_latency(
                    &p.profile.server,
                    p.profile.port,
                    http_ms,
                )),
                None => Err(
                    "Проверка через VPN не удалась: VPN-выход не ответил через локальный прокси"
                        .to_string(),
                ),
            }
        } else {
            // Неактивный сервер проверяем через его собственный временный
            // туннель: открытый TCP-порт ещё не доказывает, что VPN работает.
            let _probe_guard = self.probe_lock.lock().unwrap_or_else(|e| e.into_inner());
            crate::probe::probe_profile_blocking(
                &self.data_dir,
                &self.resources_dir,
                &settings,
                &p,
            )
            .map(|http_ms| Self::display_latency(&p.profile.server, p.profile.port, http_ms))
        };
        let (ok, ms, err) = match result {
            Ok(ms) => (true, ms, None),
            Err(e) => (false, 0, Some(e)),
        };
        let now = now_ms();
        {
            let mut inner = self.lock_inner();
            if let Some(rec) = inner.profiles.iter_mut().find(|x| x.profile.id == id) {
                rec.profile.tested_at = Some(now);
                rec.profile.latency_ms = if ok { Some(ms) } else { None };
            }
            let _ = store::save_profiles(&self.data_dir, &inner.profiles);
        }
        ProfileTestResult {
            id: id.to_string(),
            latency_ms: if ok { Some(ms) } else { None },
            ok,
            error: err,
        }
    }

    // -----------------------------------------------------------------------
    // Наборы правил
    // -----------------------------------------------------------------------

    pub fn set_rule_set_enabled_blocking(&self, rule_set_id: &str, enabled: bool) -> Result<(), String> {
        let _op = self.lock_op();
        let mut changed = false;
        let mut active = false;
        {
            let mut inner = self.lock_inner();
            let all = store::list_rule_sets(&self.data_dir, &self.resources_dir, &inner.enabled_rule_sets);
            if !all.iter().any(|r| r.info.id == rule_set_id) {
                return Err(format!("Набор правил «{rule_set_id}» не найден."));
            }
            if enabled {
                if !inner.enabled_rule_sets.iter().any(|x| x == rule_set_id) {
                    inner.enabled_rule_sets.push(rule_set_id.to_string());
                    changed = true;
                }
            } else {
                let before = inner.enabled_rule_sets.len();
                inner.enabled_rule_sets.retain(|x| x != rule_set_id);
                changed = inner.enabled_rule_sets.len() != before;
            }
            if changed {
                self.save_state_locked(&inner)?;
            }
            active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
        }
        if changed {
            self.log(
                "info",
                &format!("Набор правил «{rule_set_id}» {}", if enabled { "включён" } else { "выключен" }),
            );
            if active {
                let _ = self.restart_core_assume_locked();
            }
        }
        Ok(())
    }

    pub fn import_rule_set_blocking(&self, path: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let src = Path::new(path);
        if !src.is_file() {
            return Err(format!("Файл не найден: {}", util::truncate_chars(path, 200)));
        }
        let ext = src
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "srs" && ext != "json" {
            return Err("Поддерживаются только файлы .srs и .json (исходник правил sing-box).".to_string());
        }
        let stem = src
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "ruleset".to_string());
        let dest_dir = self.data_dir.join("rulesets");
        std::fs::create_dir_all(&dest_dir).map_err(|e| format!("Не удалось создать папку правил: {e}"))?;
        let existing_ids: Vec<String> = {
            let inner = self.lock_inner();
            inner.imported_registry.iter().map(|e| e.id.clone()).collect()
        };
        let slug = {
            let s = util::slugify(&stem, 32);
            if s.is_empty() { "ruleset".to_string() } else { s }
        };
        let mut id = format!("imported-{slug}");
        let mut n = 2;
        while existing_ids.iter().any(|e| e == &id) {
            id = format!("imported-{slug}-{n}");
            n += 1;
        }
        let file_name = format!("{id}.srs");
        let dest = dest_dir.join(&file_name);
        match ext.as_str() {
            "srs" => {
                let bytes = std::fs::read(src).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
                if bytes.len() < 3 || &bytes[..3] != b"SRS" {
                    return Err("Файл не является набором правил sing-box: отсутствует сигнатура SRS.".to_string());
                }
                util::atomic_write(&dest, &bytes)
                    .map_err(|e| format!("Не удалось записать файл правил: {e}"))?;
            }
            "json" => {
                // Проверяем, что это JSON, и компилируем sing-box.
                let bytes = std::fs::read(src).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
                let v: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("Файл не является корректным JSON: {e}"))?;
                if !v.is_object() {
                    return Err("JSON-файл набора правил должен быть объектом (rules / …).".to_string());
                }
                let sb = paths::sing_box_path(&self.resources_dir);
                if !sb.is_file() {
                    return Err("sing-box не найден — компиляция .json в .srs невозможна.".to_string());
                }
                let out = util::run_cmd(
                    &sb,
                    &["rule-set", "compile", path, "-o", dest.to_str().unwrap_or_default()],
                    Duration::from_secs(30),
                )?;
                if !out.success {
                    let _ = std::fs::remove_file(&dest);
                    return Err(format!(
                        "Не удалось скомпилировать набор правил: {}",
                        util::truncate_chars(&out.combined_tail(10), 1200)
                    ));
                }
                if !dest.is_file() {
                    return Err("sing-box не создал скомпилированный набор правил.".to_string());
                }
            }
            _ => unreachable!(),
        }
        let entry = RegistryEntry {
            id: id.clone(),
            name: stem.clone(),
            description: "Импортированный набор правил".to_string(),
            file: file_name,
            category: "imported".to_string(),
            source: "import".to_string(),
            source_url: String::new(),
            entry_count: None,
            default_enabled: false,
        };
        let was_active;
        {
            let mut inner = self.lock_inner();
            inner.imported_registry.push(entry);
            inner.rule_sets_revision = inner.rule_sets_revision.wrapping_add(1);
            store::save_imported_registry(&self.data_dir, &inner.imported_registry)?;
            if !inner.enabled_rule_sets.contains(&id) {
                inner.enabled_rule_sets.push(id.clone());
            }
            self.save_state_locked(&inner)?;
            was_active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
        }
        self.log("info", &format!("Набор правил импортирован: {stem} ({id})"));
        if was_active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    /// Создать локальный список правил из введённых пользователем доменов/IP (как «свой .srs»).
    /// Список компилируется в настоящий `.srs`, сохраняется в data, включается и получает
    /// собственный переключатель в разделе «Правила».
    pub fn create_local_list_blocking(&self, name: &str, entries_text: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Укажите название списка.".to_string());
        }
        if name.chars().count() > 60 {
            return Err("Название списка слишком длинное (максимум 60 символов).".to_string());
        }
        let mut domains: Vec<String> = Vec::new();
        let mut keywords: Vec<String> = Vec::new();
        let mut cidrs: Vec<String> = Vec::new();
        for line in entries_text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            for token in line.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                let token = token.trim();
                if token.is_empty() || token.starts_with('#') {
                    continue;
                }
                let (value, kind) = normalize_domain_rule(token, None)?;
                match kind {
                    DomainKind::Domain => {
                        let v = value.trim_start_matches("*.").trim().to_ascii_lowercase();
                        if !domains.contains(&v) {
                            domains.push(v);
                        }
                    }
                    DomainKind::Keyword => {
                        let v = value.trim_matches('*').trim().to_ascii_lowercase();
                        if !keywords.contains(&v) {
                            keywords.push(v);
                        }
                    }
                    DomainKind::Ip => {
                        let suffix = if value.contains(':') { "/128" } else { "/32" };
                        let v = format!("{value}{suffix}");
                        if !cidrs.contains(&v) {
                            cidrs.push(v);
                        }
                    }
                    DomainKind::Cidr => {
                        if !cidrs.contains(&value) {
                            cidrs.push(value);
                        }
                    }
                }
            }
        }
        let entry_count = domains.len() + keywords.len() + cidrs.len();
        if entry_count == 0 {
            return Err("Добавьте хотя бы один домен, IP-адрес или подсеть (по одному в строке).".to_string());
        }
        let mut rules: Vec<Value> = Vec::new();
        if !domains.is_empty() {
            rules.push(serde_json::json!({"domain_suffix": domains}));
        }
        if !keywords.is_empty() {
            rules.push(serde_json::json!({"domain_keyword": keywords}));
        }
        if !cidrs.is_empty() {
            rules.push(serde_json::json!({"ip_cidr": cidrs}));
        }
        let source = serde_json::json!({"version": 3, "rules": rules});
        let _op = self.lock_op();
        let dir = self.data_dir.join("rulesets");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку правил: {e}"))?;
        let id = {
            let existing: Vec<String> = self
                .lock_inner()
                .imported_registry
                .iter()
                .map(|e| e.id.clone())
                .collect();
            let slug = {
                let s = util::slugify(name, 24);
                if s.is_empty() { "list".to_string() } else { s }
            };
            let mut id = format!("local-{slug}");
            let mut n = 2;
            while existing.iter().any(|x| x == &id) {
                id = format!("local-{slug}-{n}");
                n += 1;
            }
            id
        };
        let source_path = dir.join(format!("{id}.json"));
        let srs_path = dir.join(format!("{id}.srs"));
        util::write_json(&source_path, &source)?;
        let sb = paths::sing_box_path(&self.resources_dir);
        if !sb.is_file() {
            let _ = std::fs::remove_file(&source_path);
            return Err("sing-box не найден — компиляция списка невозможна.".to_string());
        }
        let out = util::run_cmd(
            &sb,
            &["rule-set", "compile", source_path.to_str().unwrap_or_default(), "-o", srs_path.to_str().unwrap_or_default()],
            Duration::from_secs(30),
        )?;
        if !out.success || !srs_path.is_file() {
            let _ = std::fs::remove_file(&source_path);
            let _ = std::fs::remove_file(&srs_path);
            return Err(format!(
                "Не удалось скомпилировать список: {}",
                util::truncate_chars(&out.combined_tail(8), 900)
            ));
        }
        if let Ok(bytes) = std::fs::read(&srs_path) {
            if bytes.len() < 3 || &bytes[..3] != b"SRS" {
                let _ = std::fs::remove_file(&source_path);
                let _ = std::fs::remove_file(&srs_path);
                return Err("sing-box создал некорректный файл правил.".to_string());
            }
        }
        let entry = RegistryEntry {
            id: id.clone(),
            name: name.to_string(),
            description: format!("Локальный список · {entry_count} записей"),
            file: format!("{id}.srs"),
            category: "local".to_string(),
            source: "local".to_string(),
            source_url: String::new(),
            entry_count: Some(entry_count as u64),
            default_enabled: false,
        };
        let was_active;
        {
            let mut inner = self.lock_inner();
            inner.imported_registry.push(entry);
            inner.rule_sets_revision = inner.rule_sets_revision.wrapping_add(1);
            store::save_imported_registry(&self.data_dir, &inner.imported_registry)?;
            if !inner.enabled_rule_sets.contains(&id) {
                inner.enabled_rule_sets.push(id.clone());
            }
            self.save_state_locked(&inner)?;
            was_active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
        }
        self.log("info", &format!("Создан локальный список правил «{name}» ({id}), записей: {entry_count}"));
        if was_active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(format!("Локальный список «{name}» создан: {entry_count} записей."))
    }

    pub fn remove_rule_set_blocking(&self, rule_set_id: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let mut active = false;
        {
            let mut inner = self.lock_inner();
        let Some(pos) = inner.imported_registry.iter().position(|e| e.id == rule_set_id) else {
            return Err("Можно удалить только импортированный или локальный набор правил.".to_string());
        };
        let entry = inner.imported_registry.remove(pos);
        inner.rule_sets_revision = inner.rule_sets_revision.wrapping_add(1);
        let file_path = self.data_dir.join("rulesets").join(&entry.file);
        let _ = std::fs::remove_file(&file_path);
        if entry.category == "local" {
            let _ = std::fs::remove_file(self.data_dir.join("rulesets").join(format!("{}.json", rule_set_id)));
        }
            store::save_imported_registry(&self.data_dir, &inner.imported_registry)?;
            inner.enabled_rule_sets.retain(|x| x != rule_set_id);
            self.save_state_locked(&inner)?;
            active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            let name = entry.name.clone();
            drop(inner);
            self.log("info", &format!("Набор правил удалён: {name} ({rule_set_id})"));
        }
        if active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Доменные и прикладные правила
    // -----------------------------------------------------------------------

    pub fn add_domain_rule_blocking(&self, value: &str, kind: Option<&str>) -> Result<(), String> {
        let (value, kind) = normalize_domain_rule(value, kind)?;
        let _op = self.lock_op();
        let mut active = false;
        {
            let mut inner = self.lock_inner();
            let exists = inner
                .domain_rules
                .iter()
                .any(|r| r.value.eq_ignore_ascii_case(&value));
            if !exists {
                inner.domain_rules.push(DomainRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    value: value.clone(),
                    kind,
                    source: RuleSource::Manual,
                    note: String::new(),
                    created_at: now_ms(),
                });
                self.save_state_locked(&inner)?;
                active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            }
            if !exists {
                self.log("info", &format!("Добавлено правило: {value} ({})", kind.as_str()));
            }
        }
        if active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    pub fn remove_domain_rule_blocking(&self, id: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let mut active = false;
        {
            let mut inner = self.lock_inner();
            let Some(pos) = inner.domain_rules.iter().position(|r| r.id == id) else {
                return Err("Правило не найдено. Возможно, оно уже удалено.".to_string());
            };
            let removed = inner.domain_rules.remove(pos);
            self.save_state_locked(&inner)?;
            active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            drop(inner);
            self.log("info", &format!("Правило удалено: {} ({})", removed.value, removed.kind.as_str()));
        }
        if active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    pub fn add_app_rules_blocking(&self, apps: Vec<AppCandidate>) -> Result<(), String> {
        if apps.is_empty() {
            return Err("Не выбрано ни одного приложения.".to_string());
        }
        let _op = self.lock_op();
        let mut changed = false;
        let mut active = false;
        {
            let mut inner = self.lock_inner();
            for app in apps {
                let mut name = app.process_name.trim().to_string();
                if name.is_empty() {
                    if let Some(p) = &app.path {
                        name = Path::new(p)
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default();
                    }
                }
                if name.contains('\\') || name.contains('/') {
                    name = Path::new(&name)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or(name);
                }
                name = name.trim().trim_matches('"').to_string();
                if name.is_empty() {
                    continue;
                }
                if !name.contains('.') {
                    name.push_str(".exe");
                }
                if inner.app_rules.iter().any(|r| r.process_name.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                let path = app
                    .path
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty());
                inner.app_rules.push(AppRule {
                    id: uuid::Uuid::new_v4().to_string(),
                    process_name: name.clone(),
                    path,
                    source: AppRuleSource::Manual,
                    created_at: now_ms(),
                });
                changed = true;
                self.log("info", &format!("Добавлено правило приложения: {name}"));
            }
            if changed {
                self.save_state_locked(&inner)?;
                active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            }
        }
        if !changed {
            return Err("Не удалось добавить приложения: не указано имя процесса.".to_string());
        }
        if active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    pub fn remove_app_rule_blocking(&self, id: &str) -> Result<(), String> {
        let _op = self.lock_op();
        let mut active = false;
        {
            let mut inner = self.lock_inner();
            let Some(pos) = inner.app_rules.iter().position(|r| r.id == id) else {
                return Err("Правило приложения не найдено. Возможно, оно уже удалено.".to_string());
            };
            let removed = inner.app_rules.remove(pos);
            self.save_state_locked(&inner)?;
            active = inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some();
            drop(inner);
            self.log("info", &format!("Правило приложения удалено: {}", removed.process_name));
        }
        if active {
            let _ = self.restart_core_assume_locked();
        }
        Ok(())
    }

    /// Обновить встроенные публичные списки: `forkop-lists` и `allow-domains`.
    /// Скачивает `.srs`, сверяет sha256 из метаданных релиза и подменяет файлы только после
    /// успешной загрузки всех списков. Ядро перезапускается не более одного раза.
    pub fn update_forkop_lists_blocking(&self) -> Result<String, String> {
        let _op = self.lock_op();
        let lists: Vec<(String, String, PathBuf)> = {
            let inner = self.lock_inner();
            store::list_rule_sets(&self.data_dir, &self.resources_dir, &inner.enabled_rule_sets)
                .into_iter()
                .filter(|r| r.info.category == "forkop")
                .map(|r| (r.info.file_name.clone(), r.info.source.clone(), r.path.clone()))
                .collect()
        };
        if lists.is_empty() {
            return Err("Встроенные публичные списки не найдены.".to_string());
        }
        let sources = [
            ("forkop-lists", "https://api.github.com/repos/ushan0v/forkop-lists/releases/latest"),
            ("allow-domains", "https://api.github.com/repos/itdoginfo/allow-domains/releases/latest"),
        ];
        let ua = Some("ShelbyThrone/1.0");
        let mut downloads: Vec<(String, PathBuf, Vec<u8>)> = Vec::new();
        let mut updated_sources: Vec<(String, String)> = Vec::new();
        for (source, api) in sources {
            let items: Vec<(String, String, PathBuf)> = lists
                .iter()
                .filter(|(_, s, _)| s == source)
                .cloned()
                .collect();
            if items.is_empty() {
                continue;
            }
            let resp = http::get(api, Duration::from_secs(30), ua)
                .map_err(|e| format!("Не удалось получить информацию о релизе {source}: {e}"))?;
            let release: Value = serde_json::from_str(&resp.body)
                .map_err(|e| format!("Некорректный ответ GitHub для {source}: {e}"))?;
            let tag = release
                .get("tag_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let assets = release
                .get("assets")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if assets.is_empty() || tag.is_empty() {
                return Err(format!("В последнем релизе {source} не найдено файлов."));
            }
            for (file_name, _, path) in &items {
                let asset_name = if source == "forkop-lists" {
                    file_name.strip_prefix("forkop-").unwrap_or(file_name).to_string()
                } else {
                    file_name.clone()
                };
                let Some(asset) = assets.iter().find(|a| {
                    a.get("name").and_then(|v| v.as_str()) == Some(asset_name.as_str())
                }) else {
                    return Err(format!("В релизе {source} {tag} отсутствует файл {asset_name}"));
                };
                let url = asset
                    .get("browser_download_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if url.is_empty() {
                    return Err(format!("У файла {asset_name} нет ссылки на скачивание."));
                }
                let bytes = http::get_bytes(url, Duration::from_secs(90), ua)
                    .map_err(|e| format!("Не удалось скачать {asset_name}: {e}"))?;
                if bytes.len() < 3 || &bytes[..3] != b"SRS" {
                    return Err(format!("Файл {asset_name} не является бинарным .srs."));
                }
                if let Some(expected) = asset
                    .get("digest")
                    .and_then(|v| v.as_str())
                    .and_then(|d| d.strip_prefix("sha256:"))
                {
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes);
                    let got = format!("{:x}", hasher.finalize());
                    if !got.eq_ignore_ascii_case(expected) {
                        return Err(format!("Контрольная сумма {asset_name} не совпала."));
                    }
                }
                downloads.push((file_name.clone(), path.clone(), bytes));
            }
            updated_sources.push((source.to_string(), tag));
        }
        if downloads.is_empty() {
            return Err("Не найдено подходящих публичных списков для обновления.".to_string());
        }
        for (file_name, path, bytes) in &downloads {
            util::write_bytes(path, bytes)
                .map_err(|e| format!("Не удалось обновить {file_name}: {e}"))?;
        }
        let meta = serde_json::json!({
            "updatedAt": now_ms(),
            "lists": downloads.len(),
            "sources": updated_sources,
        });
        let _ = util::write_json(
            &self.data_dir.join("rulesets").join("global_update.json"),
            &meta,
        );
        {
            let mut inner = self.lock_inner();
            inner.rule_sets_revision = inner.rule_sets_revision.wrapping_add(1);
        }
        let active = {
            let inner = self.lock_inner();
            inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some()
        };
        let mut msg = format!(
            "Публичные списки обновлены ({} шт.): {}.",
            downloads.len(),
            updated_sources
                .iter()
                .map(|(source, tag)| format!("{source} {tag}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if active {
            match self.restart_core_assume_locked() {
                Ok(()) => msg.push_str(" Ядро перезапущено с новыми списками."),
                Err(e) => msg.push_str(&format!(" Не удалось перезапустить ядро: {e}")),
            }
        }
        self.log("info", &msg);
        Ok(msg)
    }

    /// Экспорт настроек, профилей, подписок, правил и импортированных/локальных `.srs`
    /// в один JSON-файл для переноса на другой компьютер.
    pub fn export_backup_blocking(&self, path: &str) -> Result<String, String> {
        let _op = self.lock_op();
        let (settings, profiles, subscriptions, persisted, registry) = {
            let inner = self.lock_inner();
            (
                inner.settings.clone(),
                inner.profiles.clone(),
                inner.subscriptions.clone(),
                Self::persisted(&inner),
                inner.imported_registry.clone(),
            )
        };
        let dir = self.data_dir.join("rulesets");
        let mut rules_files: Vec<BackupRulesFile> = Vec::new();
        for entry in registry {
            let safe_file = Path::new(&entry.file)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let Ok(bytes) = std::fs::read(dir.join(&safe_file)) else {
                continue;
            };
            if bytes.len() < 3 || &bytes[..3] != b"SRS" {
                continue;
            }
            let source_json_base64 = if entry.category == "local" {
                std::fs::read(dir.join(format!("{}.json", entry.id)))
                    .ok()
                    .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
            } else {
                None
            };
            rules_files.push(BackupRulesFile {
                entry,
                srs_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                source_json_base64,
            });
        }
        let profile_count = profiles.len();
        let sub_count = subscriptions.len();
        let lists_count = rules_files.len();
        let bundle = BackupBundle {
            format: "shelbythrone-backup".to_string(),
            version: 1,
            created_at: now_ms(),
            settings,
            profiles,
            subscriptions,
            state: persisted,
            rules_files,
        };
        util::write_json(Path::new(path), &bundle)
            .map_err(|e| format!("Не удалось сохранить резервную копию: {e}"))?;
        self.log(
            "info",
            &format!("Экспортирована резервная копия: профилей {profile_count}, подписок {sub_count}, списков {lists_count}"),
        );
        Ok(format!(
            "Сохранено: {profile_count} профилей, {sub_count} подписок, {lists_count} списков правил."
        ))
    }

    /// Импорт ранее экспортированной резервной копии. После импорта профили и настройки
    /// заменяются; VPN нужно подключить заново.
    pub fn import_backup_blocking(&self, path: &str) -> Result<String, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
        let mut bundle: BackupBundle = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Файл не является резервной копией ShelbyThrone: {e}"))?;
        if bundle.format != "shelbythrone-backup" || bundle.version != 1 {
            return Err("Неподдерживаемый формат резервной копии.".to_string());
        }
        bundle.settings.validate()?;
        if bundle.settings.tun_enabled && !self.is_admin {
            bundle.settings.tun_enabled = false;
            bundle.settings.system_proxy = true;
        }
        let _op = self.lock_op();
        let active = {
            let inner = self.lock_inner();
            inner.runtime.phase.is_active() || inner.runtime.sing_box.is_some()
        };
        if active {
            let _ = self.stop_core_locked(true);
        }
        let dir = self.data_dir.join("rulesets");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку правил: {e}"))?;
        for rf in &bundle.rules_files {
            let safe_file = Path::new(&rf.entry.file)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if safe_file.is_empty() {
                continue;
            }
            let srs = base64::engine::general_purpose::STANDARD
                .decode(rf.srs_base64.as_bytes())
                .map_err(|e| format!("Повреждён файл правил {}: {e}", safe_file))?;
            if srs.len() < 3 || &srs[..3] != b"SRS" {
                return Err(format!("Файл правил {} повреждён.", safe_file));
            }
            util::atomic_write(&dir.join(&safe_file), &srs)
                .map_err(|e| format!("Не удалось записать {safe_file}: {e}"))?;
            if let Some(src) = &rf.source_json_base64 {
                if let Ok(src_bytes) = base64::engine::general_purpose::STANDARD.decode(src.as_bytes()) {
                    let _ = util::atomic_write(&dir.join(format!("{}.json", rf.entry.id)), &src_bytes);
                }
            }
        }
        let profile_count = bundle.profiles.len();
        let sub_count = bundle.subscriptions.len();
        let list_count = bundle.rules_files.len();
        {
            let mut inner = self.lock_inner();
            inner.settings = bundle.settings.clone();
            inner.profiles = bundle.profiles.clone();
            inner.subscriptions = bundle.subscriptions.clone();
            inner.active_profile_id = bundle.state.active_profile_id.clone();
            inner.enabled_rule_sets = bundle
                .state
                .enabled_rule_sets
                .clone()
                .unwrap_or_else(|| vec![DEFAULT_RULESET.to_string()]);
            inner.domain_rules = bundle.state.domain_rules.clone();
            inner.app_rules = bundle.state.app_rules.clone();
            inner.doctor = bundle.state.doctor.clone();
            inner.imported_registry = bundle.rules_files.iter().map(|rf| rf.entry.clone()).collect();
            inner.rule_sets_revision = inner.rule_sets_revision.wrapping_add(1);
            if let Some(id) = &inner.active_profile_id {
                if !inner.profiles.iter().any(|p| &p.profile.id == id) {
                    inner.active_profile_id = None;
                }
            }
            ensure_active_selection(&mut inner);
            let available: Vec<String> = store::list_rule_sets(&self.data_dir, &self.resources_dir, &[])
                .into_iter()
                .map(|r| r.info.id)
                .collect();
            inner.enabled_rule_sets.retain(|id| available.contains(id));
            store::save_profiles(&self.data_dir, &inner.profiles)?;
            store::save_subscriptions(&self.data_dir, &inner.subscriptions)?;
            store::save_imported_registry(&self.data_dir, &inner.imported_registry)?;
            self.save_settings_locked(&inner)?;
            self.save_state_locked(&inner)?;
        }
        if let Ok(exe) = std::env::current_exe() {
            let _ = crate::autostart::apply(bundle.settings.launch_at_login, &exe);
        }
        self.log(
            "info",
            &format!("Импортирована резервная копия: профилей {profile_count}, подписок {sub_count}, списков {list_count}"),
        );
        Ok(format!(
            "Импортировано: {profile_count} профилей, {sub_count} подписок, {list_count} списков правил. Нажмите «Подключиться»."
        ))
    }

    /// Сохранить отчёт мастера в состояние.
    pub fn set_doctor_report(&self, report: DoctorReport) {
        let mut inner = self.lock_inner();
        inner.doctor = Some(report);
        let _ = self.save_state_locked(&inner);
    }

    /// Сохранить настройки без перезапуска (мастер сам управляет ядром).
    pub fn set_settings_raw(&self, settings: &Settings) -> Result<(), String> {
        let mut inner = self.lock_inner();
        inner.settings = settings.clone();
        self.save_settings_locked(&inner)
    }

    /// Сохранить состояние (используется сканером и мастером).
    pub fn persist_state(&self) -> Result<(), String> {
        let inner = self.lock_inner();
        self.save_state_locked(&inner)
    }
}

/// Проверка, является ли IP публичным (используется сканером).
pub fn ip_is_public(ip_str: &str) -> bool {
    ip_str
        .parse::<std::net::IpAddr>()
        .map(|ip| public_ip(&ip))
        .unwrap_or(false)
}

#[cfg(test)]
mod failover_tests {
    use super::*;

    fn profile(id: &str, primary: bool) -> ProfileInternal {
        let mut p = ProfileInternal::new(
            id.to_string(),
            id.to_string(),
            "example.com".to_string(),
            443,
            NodeConfig::default(),
            ProfileSource::Manual,
            None,
            None,
        );
        p.profile.primary = primary;
        p
    }

    #[test]
    fn primary_servers_are_tried_before_reserves() {
        let profiles = vec![
            profile("primary-1", true),
            profile("reserve-1", false),
            profile("primary-2", true),
            profile("reserve-2", false),
        ];
        assert_eq!(
            AppState::failover_candidates(&profiles, "primary-1"),
            vec!["primary-2", "reserve-1", "reserve-2"]
        );
        assert_eq!(
            AppState::failover_candidates(&profiles, "primary-2"),
            vec!["primary-1", "reserve-1", "reserve-2"]
        );
    }

    #[test]
    fn reserve_failure_prefers_any_primary_over_another_reserve() {
        let profiles = vec![
            profile("primary-1", true),
            profile("primary-2", true),
            profile("reserve-1", false),
            profile("reserve-2", false),
        ];
        assert_eq!(
            AppState::failover_candidates(&profiles, "reserve-1"),
            vec!["primary-1", "primary-2", "reserve-2"]
        );
    }

    #[test]
    fn single_active_profile_has_no_candidates() {
        let profiles = vec![profile("only", true)];
        assert!(AppState::failover_candidates(&profiles, "only").is_empty());
    }

    #[test]
    fn primary_fails_over_to_reserve_and_reserve_points_back_to_primary() {
        // Пользовательская схема: основной → резервный при обрыве,
        // резервный → основной, пока основной недоступен.
        let profiles = vec![
            profile("main", true),
            profile("backup-1", false),
            profile("backup-2", false),
        ];
        assert_eq!(
            AppState::failover_candidates(&profiles, "main"),
            vec!["backup-1", "backup-2"]
        );
        assert_eq!(
            AppState::failover_candidates(&profiles, "backup-1"),
            vec!["main", "backup-2"]
        );
    }
}
