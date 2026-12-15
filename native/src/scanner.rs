//! Real-time сканер проблемных доменов/IP.
//! Источники: Clash API /connections, инкрементальное чтение logs/core.log, TCP-таблица Windows.
//! Новые цели проверяются напрямую (TCP 443/80) с коротким таймаутом; при достижении порога
//! создаётся ScannerHit и (при scannerAutoAdd) правило source=scanner в domainRules.
//! При выключенном сканере поток не делает ничего, кроме ожидания.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::http;
use crate::models::*;
use crate::paths;
use crate::state::{self, AppState, Inner};
use crate::util;
use crate::win;

pub const COVERAGE_NOTE: &str = "Сканер анализирует соединения через Clash API, ошибки в логе ядра и TCP-таблицу Windows, а новые домены и IP проверяет напрямую. UDP/QUIC-трафик и приложения, работающие мимо TUN, могут не попасть в анализ: полный охват даёт TUN или полный режим с запущенным ядром. При выключенном сканере фоновый анализ остановлен.";

const PROBE_TIMEOUT_MS: u64 = 1500;
const PROBES_PER_TICK: usize = 2;
const MANUAL_TIMEOUT_MS: u64 = 800;
const MANUAL_MAX_TARGETS: usize = 64;
const MANUAL_WORKERS: usize = 16;
const PROBE_RETRY_SECS: u64 = 45;
const PROBE_OK_TTL_SECS: u64 = 600;
const RESTART_DEBOUNCE_SECS: u64 = 3;
const DNS_CACHE_REFRESH_SECS: u64 = 10;
const MAX_CANDIDATES: usize = 400;
const MAX_ACTIVE_HITS: usize = 200;
const MAX_IP_HOSTS: usize = 4000;
const CANDIDATE_TTL_SECS: u64 = 900;

#[derive(Debug, Clone)]
pub struct Candidate {
    pub target: String,
    pub kind: String,
    pub source: ScannerSource,
    pub score: u32,
    pub observations: u32,
    pub first_seen: u64,
    pub last_seen: u64,
    pub reason: String,
    pub last_probe: Option<Instant>,
    pub probe_failures: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ProbeCache {
    pub at: Instant,
    pub ok: bool,
}

/// Несохраняемое состояние сканера (кандидаты, кэш проверок, смещение лога).
#[derive(Debug, Default)]
pub struct ScannerRuntime {
    pub candidates: HashMap<String, Candidate>,
    pub probe_cache: HashMap<String, ProbeCache>,
    pub ip_hosts: HashMap<String, String>,
    /// IP → домен из кэша DNS Windows (нужен, чтобы видеть домены прямого трафика,
    /// который не проходит через ядро и виден только как TCP-соединение).
    pub dns_cache: HashMap<String, String>,
    pub dns_cache_at: Option<Instant>,
    pub log_offset: Option<u64>,
    pub last_auto_restart: Option<Instant>,
    pub pending_restart: bool,
    pub last_state_save: Option<Instant>,
}

impl ScannerRuntime {
    pub fn reset_transient(&mut self) {
        self.candidates.clear();
        self.probe_cache.clear();
        self.ip_hosts.clear();
        self.dns_cache.clear();
        self.dns_cache_at = None;
        self.log_offset = None;
        self.pending_restart = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Timeout,
    Refused,
    Reset,
    Dns,
    Unreachable,
    Eof,
    Other,
}

impl ErrorKind {
    fn label(&self) -> &'static str {
        match self {
            ErrorKind::Timeout => "таймаут подключения",
            ErrorKind::Refused => "соединение отклонено",
            ErrorKind::Reset => "соединение сброшено",
            ErrorKind::Dns => "ошибка DNS",
            ErrorKind::Unreachable => "сеть недоступна",
            ErrorKind::Eof => "соединение закрыто",
            ErrorKind::Other => "ошибка подключения",
        }
    }

    fn log_delta(&self, sens: ScannerSensitivity) -> u32 {
        let (timeout, refused, dns, other) = match sens {
            ScannerSensitivity::Low => (2, 1, 1, 1),
            ScannerSensitivity::Normal => (3, 2, 2, 1),
            ScannerSensitivity::High => (4, 3, 3, 2),
        };
        match self {
            ErrorKind::Timeout => timeout,
            ErrorKind::Refused | ErrorKind::Reset => refused,
            ErrorKind::Dns => dns,
            ErrorKind::Unreachable => refused,
            ErrorKind::Eof | ErrorKind::Other => other,
        }
    }

    fn probe_delta(&self, sens: ScannerSensitivity) -> u32 {
        let (timeout, other) = match sens {
            ScannerSensitivity::Low => (2, 1),
            ScannerSensitivity::Normal => (3, 2),
            ScannerSensitivity::High => (4, 3),
        };
        match self {
            ErrorKind::Timeout => timeout,
            ErrorKind::Dns => timeout,
            _ => other,
        }
    }
}

static RE_IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static RE_DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+(?:xn--[a-zA-Z0-9-]{2,59}|[a-zA-Z]{2,24})\b").unwrap()
});

struct LogEvent {
    kind: ErrorKind,
    domains: Vec<String>,
    ips: Vec<String>,
}

// ---------------------------------------------------------------------------
// Поток сканера
// ---------------------------------------------------------------------------

pub fn run_scanner(state: Arc<AppState>) {
    loop {
        std::thread::sleep(Duration::from_millis(700));
        let enabled = { state.lock_inner().settings.scanner_enabled };
        if !enabled {
            let mut inner = state.lock_inner();
            let rt = &mut inner.scanner_rt;
            if rt.log_offset.is_some()
                || !rt.candidates.is_empty()
                || !rt.probe_cache.is_empty()
                || !rt.ip_hosts.is_empty()
                || rt.pending_restart
            {
                rt.reset_transient();
            }
            continue;
        }
        scan_tick(&state);
    }
}

/// Ручная проверка «Проверить сейчас»: быстро проверяет текущие вкладки/приложения и свежий
/// DNS-кэш, не дожидаясь фоновых порогов. Работает даже при выключенном автосканере.
/// Возвращает (сколько целей проверено, сколько проблемных найдено). Правила не применяет.
pub fn check_now(state: &AppState) -> Result<(usize, usize), String> {
    let (settings, running, active_server) = {
        let inner = state.lock_inner();
        (
            inner.settings.clone(),
            inner.runtime.phase == CorePhase::Running,
            inner
                .active_profile()
                .map(|p| p.profile.server.clone())
                .unwrap_or_default(),
        )
    };
    let active_server = active_server.trim().to_ascii_lowercase();
    let active_server_ip = if active_server.parse::<std::net::IpAddr>().is_ok() {
        active_server.clone()
    } else {
        String::new()
    };
    let dns_server = settings.dns_server.to_ascii_lowercase();

    let mut ordered: Vec<(String, String, ScannerSource)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |target: String, kind: &str, source: ScannerSource| {
        let key = target.trim().to_lowercase();
        if key.is_empty() || seen.contains(&key) {
            return;
        }
        seen.insert(key);
        ordered.push((target, kind.to_string(), source));
    };
    let skip_host = |h: &str| {
        let h = h.to_ascii_lowercase();
        h.is_empty()
            || h == active_server
            || h == active_server_ip
            || h == dns_server
            || !valid_host_target(&h)
            || bad_domain_token(&h)
    };

    // 1) Активные соединения через ядро (Clash API). Сначала домены, потом IP без домена.
    let mut clash_conns: Vec<Value> = Vec::new();
    if running {
        if let Ok(conns) = fetch_clash_connections(settings.clash_port) {
            clash_conns = conns;
        }
    }
    let mut ip_hosts: HashMap<String, String> = HashMap::new();
    for c in &clash_conns {
        let Some(md) = c.get("metadata") else { continue };
        let host = md
            .get("host")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|h| !skip_host(h));
        let ip = md
            .get("destinationIP")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|ip| state::ip_is_public(ip));
        if let (Some(h), Some(ip)) = (&host, &ip) {
            if ip != &active_server_ip {
                ip_hosts.entry(ip.clone()).or_insert_with(|| h.clone());
            }
        }
    }
    for c in &clash_conns {
        let Some(md) = c.get("metadata") else { continue };
        if let Some(host) = md
            .get("host")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
        {
            if !skip_host(&host) {
                add(host, "domain", ScannerSource::Connections);
            }
            continue;
        }
        if let Some(ip) = md
            .get("destinationIP")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
        {
            if state::ip_is_public(&ip) && ip != active_server_ip {
                add(ip, "ip", ScannerSource::Connections);
            }
        }
    }

    // 2) Кэш DNS Windows + TCP-таблица: прямые соединения приложений/браузера.
    let dns_entries = parse_dns_cache_entries(&win::ipconfig_displaydns());
    let mut dns_map: HashMap<String, String> = HashMap::new();
    for (ip, host) in &dns_entries {
        dns_map.entry(ip.clone()).or_insert_with(|| host.clone());
    }
    for (ip, host) in &ip_hosts {
        dns_map.insert(ip.clone(), host.clone());
    }
    let mut seen_ips: HashSet<String> = HashSet::new();
    for c in win::tcp_outbound_connections() {
        if !state::ip_is_public(&c.remote_ip) || c.remote_ip == active_server_ip {
            continue;
        }
        if !seen_ips.insert(c.remote_ip.clone()) {
            continue;
        }
        if let Some(host) = dns_map.get(&c.remote_ip) {
            if !skip_host(host) {
                add(host.clone(), "domain", ScannerSource::OsSocket);
            }
        } else {
            add(c.remote_ip.clone(), "ip", ScannerSource::OsSocket);
        }
    }

    // 3) Незавершённые кандидаты фонового сканера (уже видели ошибки).
    let candidates: Vec<(String, String, ScannerSource)> = {
        let inner = state.lock_inner();
        inner
            .scanner_rt
            .candidates
            .values()
            .filter(|c| c.score > 0)
            .map(|c| (c.target.clone(), c.kind.clone(), c.source))
            .collect()
    };
    for (target, kind, source) in candidates {
        if target == active_server || target == active_server_ip {
            continue;
        }
        if kind == "ip" {
            if state::ip_is_public(&target) {
                add(target, "ip", source);
            }
        } else if !skip_host(&target) {
            add(target, "domain", source);
        }
    }

    // 4) Остальные домены из свежего DNS-кэша: вкладки могли уже закрыться, но проблема осталась.
    for (_ip, host) in &dns_entries {
        if !skip_host(host) {
            add(host.clone(), "domain", ScannerSource::OsSocket);
        }
    }
    drop(add);

    let targets: Vec<(String, String, ScannerSource)> = ordered
        .into_iter()
        .take(MANUAL_MAX_TARGETS)
        .collect();
    let n = targets.len();
    if n == 0 {
        let existing = state.lock_inner().scanner_hits.len();
        return Ok((0, existing));
    }

    // Параллельная прямая проверка: не ждём фоновых порогов и 45-секундных повторов.
    let timeout = Duration::from_millis(MANUAL_TIMEOUT_MS);
    let next = AtomicUsize::new(0);
    let problems: Mutex<Vec<(String, String, ScannerSource, String)>> = Mutex::new(Vec::new());
    let workers = MANUAL_WORKERS.min(n);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let (target, kind, source) = &targets[i];
                let (ok, err) = probe_direct(target, kind, timeout);
                if !ok {
                    problems
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((
                            target.clone(),
                            kind.clone(),
                            *source,
                            format!("Прямая проверка не пройдена: {}", err.label()),
                        ));
                }
            });
        }
    });
    let mut found = problems.into_inner().unwrap_or_else(|e| e.into_inner());
    found.sort_by(|a, b| a.0.cmp(&b.0));

    let now = crate::models::now_ms();
    let mut inner = state.lock_inner();
    // Ручная проверка показывает актуальную картину: старые неприменённые находки заменяются.
    inner.scanner_hits.clear();
    for (target, kind, source, reason) in found {
        let auto_added = inner
            .domain_rules
            .iter()
            .any(|r| r.source == RuleSource::Scanner && r.value.eq_ignore_ascii_case(&target));
        inner.scanner_hits.push(ScannerHit {
            id: uuid::Uuid::new_v4().to_string(),
            target,
            kind,
            reason,
            source,
            score: 100,
            first_seen_at: now,
            last_seen_at: now,
            occurrences: 1,
            auto_added,
        });
    }
    inner.scanner_hits.truncate(MAX_ACTIVE_HITS);
    inner.scanner_last_scan_at = Some(now);
    inner.scanner_scanned_connections = inner.scanner_scanned_connections.saturating_add(n as u64);
    inner.scanner_rt.dns_cache = dns_map;
    inner.scanner_rt.dns_cache_at = Some(Instant::now());
    let problems_count = inner.scanner_hits.len();
    let _ = state.save_state_locked(&inner);
    drop(inner);
    state.log(
        "info",
        &format!("Ручная проверка сканера: проверено {n}, проблемных {problems_count}"),
    );
    Ok((n, problems_count))
}

struct Observation {
    target: String,
    kind: String,
    source: ScannerSource,
    delta: u32,
    reason: String,
}

fn scan_tick(state: &Arc<AppState>) {
    let (settings, running, active_server) = {
        let inner = state.lock_inner();
        if !inner.settings.scanner_enabled {
            return;
        }
        (
            inner.settings.clone(),
            inner.runtime.phase == CorePhase::Running,
            inner
                .active_profile()
                .map(|p| p.profile.server.clone())
                .unwrap_or_default(),
        )
    };
    let active_server = active_server.trim().to_lowercase();
    let active_server_ip = if active_server.parse::<std::net::IpAddr>().is_ok() {
        active_server.clone()
    } else {
        String::new()
    };
    let sens = settings.scanner_sensitivity;
    let threshold = settings.scanner_error_threshold;
    let mut observations: Vec<Observation> = Vec::new();
    let mut dirty = false;

    // 1) Clash API /connections
    if running {
        if let Ok(conns) = fetch_clash_connections(settings.clash_port) {
            let total = conns.len() as u64;
            {
                let mut inner = state.lock_inner();
                inner.scanner_scanned_connections =
                    inner.scanner_scanned_connections.saturating_add(total);
            }
            let _ = &mut dirty;
            for c in conns {
                let Some(md) = c.get("metadata") else { continue };
                let host = md
                    .get("host")
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|h| valid_host_target(h));
                let ip = md
                    .get("destinationIP")
                    .and_then(|x| x.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|ip| state::ip_is_public(ip));
                if let (Some(h), Some(ipstr)) = (&host, &ip) {
                    let mut inner = state.lock_inner();
                    if inner.scanner_rt.ip_hosts.len() < MAX_IP_HOSTS {
                        inner.scanner_rt.ip_hosts.insert(ipstr.clone(), h.clone());
                    }
                }
                if let Some(h) = host {
                    if h == active_server || h == active_server_ip {
                        continue;
                    }
                    observations.push(Observation {
                        target: h,
                        kind: "domain".to_string(),
                        source: ScannerSource::Connections,
                        delta: 0,
                        reason: String::new(),
                    });
                } else if let Some(ipstr) = ip {
                    if ipstr == active_server_ip {
                        continue;
                    }
                    observations.push(Observation {
                        target: ipstr,
                        kind: "ip".to_string(),
                        source: ScannerSource::Connections,
                        delta: 0,
                        reason: String::new(),
                    });
                }
            }
        }
    }

    // 2) Инкрементальное чтение лога ядра
    let log_path = paths::core_log_path(&state.data_dir);
    let lines = {
        let mut inner = state.lock_inner();
        let offset = inner.scanner_rt.log_offset.unwrap_or(0);
        let (lines, off) = read_new_lines(&log_path, offset);
        inner.scanner_rt.log_offset = Some(off);
        lines
    };
    for line in &lines {
        if let Some(ev) = parse_log_event(line) {
            if let Some((target, kind)) = pick_log_target(
                &ev,
                &active_server,
                &active_server_ip,
                &settings.dns_server.to_ascii_lowercase(),
            ) {
                if target == active_server || target == active_server_ip {
                    continue;
                }
                observations.push(Observation {
                    target,
                    kind,
                    source: ScannerSource::CoreLog,
                    delta: ev.kind.log_delta(sens),
                    reason: format!("Ошибка ядра: {}", ev.kind.label()),
                });
            }
        }
    }

    // 3) TCP-таблица Windows + кэш DNS (IP → домен)
    let ip_hosts = {
        let mut inner = state.lock_inner();
        let now_i = Instant::now();
        let need_refresh = inner
            .scanner_rt
            .dns_cache_at
            .map(|t| now_i.duration_since(t) >= Duration::from_secs(DNS_CACHE_REFRESH_SECS))
            .unwrap_or(true);
        if need_refresh && cfg!(windows) {
            let text = win::ipconfig_displaydns();
            if !text.trim().is_empty() {
                inner.scanner_rt.dns_cache = parse_dns_cache_entries(&text).into_iter().collect();
            }
            inner.scanner_rt.dns_cache_at = Some(now_i);
        }
        // Приоритет у связки из Clash API/лога ядра, дополняем её кэшем DNS.
        let mut merged = inner.scanner_rt.ip_hosts.clone();
        if cfg!(windows) {
            for (ip, host) in &inner.scanner_rt.dns_cache {
                merged.entry(ip.clone()).or_insert_with(|| host.clone());
            }
        }
        merged
    };
    if !ip_hosts.is_empty() || cfg!(windows) {
        let mut seen: HashMap<String, ()> = HashMap::new();
        for c in win::tcp_outbound_connections() {
            if !state::ip_is_public(&c.remote_ip) {
                continue;
            }
            if c.remote_ip == active_server_ip || seen.contains_key(&c.remote_ip) {
                continue;
            }
            seen.insert(c.remote_ip.clone(), ());
            if let Some(h) = ip_hosts.get(&c.remote_ip) {
                if h == &active_server {
                    continue;
                }
                observations.push(Observation {
                    target: h.clone(),
                    kind: "domain".to_string(),
                    source: ScannerSource::OsSocket,
                    delta: 0,
                    reason: String::new(),
                });
            } else {
                observations.push(Observation {
                    target: c.remote_ip.clone(),
                    kind: "ip".to_string(),
                    source: ScannerSource::OsSocket,
                    delta: 0,
                    reason: String::new(),
                });
            }
        }
    }

    // 4) Регистрация кандидатов и применение наблюдений
    let (rules_changed, hits_changed) = apply_observations(state, observations, threshold);

    // 5) Активная прямая проверка кандидатов
    let mut probe_obs: Vec<Observation> = Vec::new();
    let probes = select_probes(state);
    for (key, target, kind, source) in probes {
        let (ok, err_kind) = probe_direct(&target, &kind, Duration::from_millis(PROBE_TIMEOUT_MS));
        let now_i = Instant::now();
        {
            let mut inner = state.lock_inner();
            inner.scanner_rt.probe_cache.insert(key.clone(), ProbeCache { at: now_i, ok });
            if let Some(c) = inner.scanner_rt.candidates.get_mut(&key) {
                c.last_probe = Some(now_i);
                if !ok {
                    c.probe_failures = c.probe_failures.saturating_add(1);
                }
            }
            if ok {
                // Успешная проверка сбрасывает счётчик последовательных неудач.
                inner.scanner_rt.candidates.remove(&key);
            }
        }
        if !ok {
            probe_obs.push(Observation {
                target,
                kind,
                source,
                delta: err_kind.probe_delta(sens),
                reason: format!("Прямая проверка не пройдена: {}", err_kind.label()),
            });
        }
    }
    let mut rules_changed = rules_changed;
    let mut hits_changed = hits_changed;
    if !probe_obs.is_empty() {
        let (rc, hc) = apply_observations(state, probe_obs, threshold);
        rules_changed = rules_changed || rc;
        hits_changed = hits_changed || hc;
    }

    // 6) Уборка устаревших кандидатов
    {
        let mut inner = state.lock_inner();
        let now = crate::models::now_ms();
        let ttl_ms = CANDIDATE_TTL_SECS * 1000;
        inner
            .scanner_rt
            .candidates
            .retain(|_, c| now.saturating_sub(c.last_seen) < ttl_ms);
        if inner.scanner_rt.candidates.len() > MAX_CANDIDATES {
            let mut keys: Vec<(String, u64)> = inner
                .scanner_rt
                .candidates
                .iter()
                .map(|(k, c)| (k.clone(), c.first_seen))
                .collect();
            keys.sort_by_key(|(_, t)| *t);
            let remove_count = keys.len() - MAX_CANDIDATES;
            for (k, _) in keys.into_iter().take(remove_count) {
                inner.scanner_rt.candidates.remove(&k);
            }
        }
        inner.scanner_last_scan_at = Some(now);
    }

    // 7) Сохранение и перезапуск ядра с дебаунсом
    let mut should_restart = false;
    let mut save_now = dirty || rules_changed || hits_changed;
    {
        let mut inner = state.lock_inner();
        if rules_changed {
            inner.scanner_rt.pending_restart = true;
        }
        let active = inner.runtime.phase == CorePhase::Running;
        let elapsed_ok = inner
            .scanner_rt
            .last_auto_restart
            .map(|t| t.elapsed() >= Duration::from_secs(RESTART_DEBOUNCE_SECS))
            .unwrap_or(true);
        if inner.scanner_rt.pending_restart && active && elapsed_ok && inner.settings.scanner_enabled {
            inner.scanner_rt.last_auto_restart = Some(Instant::now());
            inner.scanner_rt.pending_restart = false;
            should_restart = true;
        } else if inner.scanner_rt.pending_restart && !active {
            inner.scanner_rt.pending_restart = false;
        }
        let save_due = inner
            .scanner_rt
            .last_state_save
            .map(|t| t.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if save_now || save_due {
            inner.scanner_rt.last_state_save = Some(Instant::now());
            save_now = true;
        }
    }
    if save_now {
        if let Err(e) = state.persist_state() {
            state.log("warn", &format!("Сканер: не удалось сохранить состояние: {e}"));
        }
    }
    if should_restart {
        match state.restart_core_blocking() {
            Ok(()) => state.log("info", "Сканер: ядро перезапущено с новыми авто-правилами"),
            Err(e) => state.log("warn", &format!("Сканер: не удалось перезапустить ядро: {e}")),
        }
    }
}

/// Регистрация кандидатов (delta=0) и подсчёт очков. Возвращает (rules_changed, hits_changed).
fn apply_observations(
    state: &AppState,
    observations: Vec<Observation>,
    threshold: u32,
) -> (bool, bool) {
    if observations.is_empty() {
        return (false, false);
    }
    let mut inner = state.lock_inner();
    if !inner.settings.scanner_enabled {
        return (false, false);
    }
    let mut hits_changed = false;
    let now = crate::models::now_ms();
    for o in observations {
        let target = o.target.trim().to_string();
        if target.is_empty() {
            continue;
        }
        let key = target.to_lowercase();
        let hit_idx = inner
            .scanner_hits
            .iter()
            .position(|h| h.target.eq_ignore_ascii_case(&target));
        if o.delta == 0 {
            // Только регистрация цели.
            if hit_idx.is_some() {
                continue;
            }
            if let Some(c) = inner.scanner_rt.candidates.get_mut(&key) {
                c.last_seen = now;
                if c.reason.is_empty() && !o.reason.is_empty() {
                    c.reason = o.reason.clone();
                }
            } else {
                inner.scanner_rt.candidates.insert(
                    key,
                    Candidate {
                        target: target.clone(),
                        kind: o.kind.clone(),
                        source: o.source,
                        score: 0,
                        observations: 0,
                        first_seen: now,
                        last_seen: now,
                        reason: o.reason.clone(),
                        last_probe: None,
                        probe_failures: 0,
                    },
                );
            }
            continue;
        }
        if let Some(idx) = hit_idx {
            {
                let h = &mut inner.scanner_hits[idx];
                h.occurrences = h.occurrences.saturating_add(1);
                h.last_seen_at = now;
                h.score = (h.score + o.delta).min(100);
                if !o.reason.is_empty() {
                    h.reason = o.reason.clone();
                }
            }
            hits_changed = true;
            continue;
        }
        // Кандидат: накапливаем очки.
        let mut ready = false;
        {
            let cand = inner
                .scanner_rt
                .candidates
                .entry(key.clone())
                .or_insert_with(|| Candidate {
                    target: target.clone(),
                    kind: o.kind.clone(),
                    source: o.source,
                    score: 0,
                    observations: 0,
                    first_seen: now,
                    last_seen: now,
                    reason: String::new(),
                    last_probe: None,
                    probe_failures: 0,
                });
            cand.score = (cand.score + o.delta).min(100);
            cand.observations = cand.observations.saturating_add(1);
            cand.last_seen = now;
            if !o.reason.is_empty() {
                cand.reason = o.reason.clone();
            }
            if cand.score >= threshold {
                ready = true;
            }
        }
        if ready {
            let new_hit = inner.scanner_rt.candidates.remove(&key).map(|c| ScannerHit {
                id: uuid::Uuid::new_v4().to_string(),
                target: c.target.clone(),
                kind: c.kind.clone(),
                reason: c.reason.clone(),
                source: c.source,
                score: c.score,
                first_seen_at: c.first_seen,
                last_seen_at: now,
                occurrences: c.observations.max(1),
                auto_added: false,
            });
            if let Some(mut hit) = new_hit {
                hits_changed = true;
                // Автоматически правила не применяем: VPN не должен перезапускаться на каждой
                // находке. Пользователь применяет всё найденное одной кнопкой в интерфейсе.
                hit.auto_added = false;
                state.log(
                    "info",
                    &format!(
                        "Сканер нашёл {} (причина: {})",
                        hit.target,
                        util::truncate_chars(&hit.reason, 120)
                    ),
                );
                inner.scanner_hits.insert(0, hit);
                if inner.scanner_hits.len() > MAX_ACTIVE_HITS {
                    inner.scanner_hits.truncate(MAX_ACTIVE_HITS);
                }
            }
            continue;
        }
    }
    (false, hits_changed)
}

/// Добавить авто-правило, если такого значения ещё нет. Возвращает true, если правило добавлено.
pub fn add_scanner_rule(inner: &mut Inner, target: &str, kind: &str, reason: &str) -> bool {
    let (value, kind_enum) = if kind == "ip" {
        match target.trim().parse::<std::net::IpAddr>() {
            Ok(ip) => (ip.to_string(), DomainKind::Ip),
            Err(_) => return false,
        }
    } else {
        let v = target
            .trim()
            .trim_matches('"')
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if v.is_empty() || v.contains(' ') || v.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        (v, DomainKind::Domain)
    };
    if inner
        .domain_rules
        .iter()
        .any(|r| r.value.eq_ignore_ascii_case(&value))
    {
        return false;
    }
    inner.domain_rules.push(DomainRule {
        id: uuid::Uuid::new_v4().to_string(),
        value,
        kind: kind_enum,
        source: RuleSource::Scanner,
        note: util::truncate_chars(reason, 120),
        created_at: crate::models::now_ms(),
    });
    true
}

fn select_probes(state: &AppState) -> Vec<(String, String, String, ScannerSource)> {
    let now_i = Instant::now();
    let inner = state.lock_inner();
    let mut cands: Vec<(&String, &Candidate)> = inner
        .scanner_rt
        .candidates
        .iter()
        .filter(|(_, c)| {
            c.last_probe
                .map(|t| now_i.duration_since(t) >= Duration::from_secs(PROBE_RETRY_SECS))
                .unwrap_or(true)
        })
        .collect();
    cands.sort_by_key(|(_, c)| c.first_seen);
    let mut out = Vec::new();
    for (key, c) in cands {
        if out.len() >= PROBES_PER_TICK {
            break;
        }
        if let Some(pc) = inner.scanner_rt.probe_cache.get(key) {
            let ttl = if pc.ok {
                Duration::from_secs(PROBE_OK_TTL_SECS)
            } else {
                Duration::from_secs(PROBE_RETRY_SECS)
            };
            if now_i.duration_since(pc.at) < ttl {
                continue;
            }
        }
        out.push((key.clone(), c.target.clone(), c.kind.clone(), c.source));
    }
    out
}

// ---------------------------------------------------------------------------
// Clash API
// ---------------------------------------------------------------------------

fn fetch_clash_connections(port: u16) -> Result<Vec<Value>, String> {
    let url = format!("http://127.0.0.1:{port}/connections");
    let resp = http::get(&url, Duration::from_millis(700), None)?;
    if resp.status != 200 {
        return Err(format!("Clash API вернул HTTP {}", resp.status));
    }
    let v: Value = serde_json::from_str(&resp.body).map_err(|e| format!("Clash API: {e}"))?;
    Ok(v.get("connections")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default())
}

fn valid_host_target(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 || h.contains(' ') || !h.contains('.') {
        return false;
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let l = h.to_ascii_lowercase();
    if l == "localhost"
        || l.ends_with(".local")
        || l.ends_with(".lan")
        || l.ends_with(".localdomain")
        || l.ends_with(".internal")
        || l.ends_with(".arpa")
    {
        return false;
    }
    l.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

// ---------------------------------------------------------------------------
// Лог ядра
// ---------------------------------------------------------------------------

/// Прочитать новые строки лога начиная со смещения. Возвращает (строки, новое смещение).
fn read_new_lines(path: &std::path::Path, offset: u64) -> (Vec<String>, u64) {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return (Vec::new(), 0),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < offset {
        // Файл перезаписан (новый запуск ядра).
        if len == 0 {
            return (Vec::new(), 0);
        }
        // Читаем с начала.
        if f.seek(SeekFrom::Start(0)).is_err() {
            return (Vec::new(), 0);
        }
        let to_read = len.min(512 * 1024) as usize;
        let mut buf = vec![0u8; to_read];
        let mut read = 0usize;
        while read < to_read {
            match f.read(&mut buf[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(_) => break,
            }
        }
        buf.truncate(read);
        let end = buf.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(buf.len());
        let text = String::from_utf8_lossy(&buf[..end]);
        return (text.lines().map(|s| s.to_string()).collect(), end as u64);
    }
    let available = len - offset;
    if available == 0 {
        return (Vec::new(), offset);
    }
    let to_read = available.min(512 * 1024) as usize;
    let mut buf = vec![0u8; to_read];
    let mut read = 0usize;
    while read < to_read {
        match f.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(_) => break,
        }
    }
    buf.truncate(read);
    if buf.is_empty() {
        return (Vec::new(), offset);
    }
    let end = buf.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(buf.len());
    let text = String::from_utf8_lossy(&buf[..end]);
    let lines = text.lines().map(|s| s.to_string()).collect();
    (lines, offset + end as u64)
}

fn parse_log_event(line: &str) -> Option<LogEvent> {
    let lower = line.to_ascii_lowercase();
    let triggers = [
        "error",
        "timeout",
        "timed out",
        "deadline exceeded",
        "refused",
        "reset by peer",
        "connection reset",
        "no such host",
        "server misbehaving",
        "network is unreachable",
        "host is unreachable",
        "i/o timeout",
        "connection closed",
        "unexpected eof",
    ];
    if !triggers.iter().any(|t| lower.contains(t)) {
        return None;
    }
    // Строки самого логгера о старте/остановке не являются сетевыми ошибками.
    if lower.contains("sing-box") && !lower.contains("error") && !lower.contains("timeout") {
        return None;
    }
    let kind = if lower.contains("no such host")
        || lower.contains("lookup ")
        || lower.contains("server misbehaving")
        || lower.contains("dns")
    {
        ErrorKind::Dns
    } else if lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline exceeded") {
        ErrorKind::Timeout
    } else if lower.contains("refused") {
        ErrorKind::Refused
    } else if lower.contains("reset") || lower.contains("broken pipe") {
        ErrorKind::Reset
    } else if lower.contains("unreachable") {
        ErrorKind::Unreachable
    } else if lower.contains("eof") || lower.contains("connection closed") {
        ErrorKind::Eof
    } else {
        ErrorKind::Other
    };
    let mut domains = Vec::new();
    for m in RE_DOMAIN.find_iter(line) {
        let d = m.as_str().to_ascii_lowercase();
        if valid_host_target(&d) && !domains.contains(&d) {
            domains.push(d);
        }
    }
    let mut ips = Vec::new();
    for m in RE_IPV4.find_iter(line) {
        if let Ok(ip) = m.as_str().parse::<std::net::IpAddr>() {
            let s = ip.to_string();
            if state::ip_is_public(&s) && !ips.contains(&s) {
                ips.push(s);
            }
        }
    }
    Some(LogEvent { kind, domains, ips })
}

fn bad_domain_token(d: &str) -> bool {
    let last = d.rsplit('.').next().unwrap_or("");
    let bad_tlds = [
        "log", "json", "yaml", "yml", "txt", "srs", "exe", "dll", "go", "mod", "sum", "conf", "cfg",
        "local", "arpa", "invalid", "test", "example", "lan", "internal", "tmp", "bak", "old",
    ];
    if bad_tlds.contains(&last) {
        return true;
    }
    // Имена файлов/пути и типичные технические токены.
    if d.ends_with(".log") || d.starts_with("sing-box") || d.starts_with("xray") {
        return true;
    }
    let first = d.split('.').next().unwrap_or("");
    matches!(
        first,
        "error" | "warn" | "info" | "debug" | "fatal" | "panic" | "github" | "golang" | "schemas"
    )
}

/// Выбрать цель из события лога: последний домен (кроме сервера/подписки/DNS), иначе последний публичный IP.
fn pick_log_target(
    ev: &LogEvent,
    active_server: &str,
    active_server_ip: &str,
    dns_server: &str,
) -> Option<(String, String)> {
    for d in ev.domains.iter().rev() {
        if d == active_server || d == active_server_ip || d == dns_server {
            continue;
        }
        if bad_domain_token(d) {
            continue;
        }
        return Some((d.clone(), "domain".to_string()));
    }
    for ip in ev.ips.iter().rev() {
        if ip == active_server_ip || ip == active_server {
            continue;
        }
        return Some((ip.clone(), "ip".to_string()));
    }
    None
}

/// Разбор `ipconfig /displaydns` (русская/английская Windows): перед каждой записью идёт
/// строка с её именем, затем линия из дефисов и поля записи, среди которых A-запись содержит IPv4.
/// Возвращает пары (IP, домен).
fn parse_dns_cache_entries(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    for i in 0..lines.len() {
        let t = lines[i].trim();
        if t.is_empty() || t.len() < 8 || !t.chars().all(|c| c == '-') {
            continue;
        }
        let mut h = i;
        let mut header = "";
        while h > 0 {
            h -= 1;
            let s = lines[h].trim();
            if !s.is_empty() {
                header = s;
                break;
            }
        }
        let host = match RE_DOMAIN.find(header) {
            Some(m) => {
                let d = m.as_str().to_ascii_lowercase();
                if valid_host_target(&d) {
                    d
                } else {
                    continue;
                }
            }
            None => continue,
        };
        for line in lines.iter().skip(i + 1) {
            let s = line.trim();
            if !s.is_empty() && s.len() >= 8 && s.chars().all(|c| c == '-') {
                break;
            }
            for m in RE_IPV4.find_iter(s) {
                if let Ok(ip) = m.as_str().parse::<std::net::Ipv4Addr>() {
                    let ip_s = ip.to_string();
                    if let Some(existing) = out.iter_mut().find(|(v, _)| v == &ip_s) {
                        existing.1 = host.clone();
                    } else {
                        out.push((ip_s, host.clone()));
                    }
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Активная прямая проверка
// ---------------------------------------------------------------------------

fn classify_connect_error(err: &str) -> ErrorKind {
    let l = err.to_ascii_lowercase();
    if l.contains("dns:") || l.contains("no such host") || l.contains("lookup") || l.contains("failed to lookup") {
        ErrorKind::Dns
    } else if l.contains("timed out") || l.contains("timeout") || l.contains("таймаут") {
        ErrorKind::Timeout
    } else if l.contains("refused") || l.contains("отказано") {
        ErrorKind::Refused
    } else if l.contains("reset") || l.contains("сброс") {
        ErrorKind::Reset
    } else if l.contains("unreachable") || l.contains("недоступ") {
        ErrorKind::Unreachable
    } else {
        ErrorKind::Other
    }
}

/// Прямая TCP-проверка (443, затем 80), без прокси и системных настроек.
fn probe_direct(target: &str, kind: &str, timeout: Duration) -> (bool, ErrorKind) {
    // Для домена TCP-рукопожатие ещё не означает доступность: DPI часто рвёт уже TLS/HTTP.
    // Поэтому проверяем реальный HTTPS-запрос, а при неудаче — HTTP; только при недоступности
    // обоих считаем домен проблемным.
    if kind == "domain" {
        let https_url = format!("https://{target}/");
        let https_err = match http::get(&https_url, timeout, Some("ShelbyThrone/1.0")) {
            Ok(_) => return (true, ErrorKind::Other),
            Err(e) => e,
        };
        let http_url = format!("http://{target}/");
        match http::get(&http_url, timeout, Some("ShelbyThrone/1.0")) {
            Ok(_) => return (true, ErrorKind::Other),
            Err(http_err) => {
                let combined = format!("{https_err} {http_err}");
                return (false, classify_connect_error(&combined));
            }
        }
    }
    let ports: &[u16] = if kind == "ip" { &[443, 80] } else { &[443, 80] };
    let mut last_err = String::new();
    for port in ports {
        let (ok, _ms, err) = util::tcp_connect(target, *port, timeout);
        if ok {
            return (true, ErrorKind::Other);
        }
        if let Some(e) = err {
            last_err = e;
            // Явный отказ в соединении на 443 — тоже пробуем 80, но запоминаем причину.
        }
    }
    (false, classify_connect_error(&last_err))
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_error_timeout() {
        let line = "2026-12-14 21:00:00 ERROR[0000] [1234] outbound/vless[proxy]: connection to blocked.example.com:443: i/o timeout";
        let ev = parse_log_event(line).expect("событие");
        assert_eq!(ev.kind, ErrorKind::Timeout);
        assert!(ev.domains.contains(&"blocked.example.com".to_string()));
        let target = pick_log_target(&ev, "vpn.example.net", "", "1.1.1.1").unwrap();
        assert_eq!(target, ("blocked.example.com".to_string(), "domain".to_string()));
    }

    #[test]
    fn parses_log_error_dns_and_skips_server() {
        let line = "ERROR[0001] lookup vpn.example.net: no such host";
        let ev = parse_log_event(line).unwrap();
        assert_eq!(ev.kind, ErrorKind::Dns);
        assert!(pick_log_target(&ev, "vpn.example.net", "", "1.1.1.1").is_none());
    }

    #[test]
    fn non_error_line_ignored() {
        assert!(parse_log_event("INFO[0000] inbound/mixed[mixed-in]: tcp connection to example.com:443").is_none());
    }

    #[test]
    fn log_ip_target() {
        let line = "ERROR dial tcp 93.184.216.34:443: connect: connection refused";
        let ev = parse_log_event(line).unwrap();
        assert_eq!(ev.kind, ErrorKind::Refused);
        let t = pick_log_target(&ev, "", "", "1.1.1.1").unwrap();
        assert_eq!(t, ("93.184.216.34".to_string(), "ip".to_string()));
    }

    #[test]
    fn ip_public_filter() {
        assert!(!state::ip_is_public("127.0.0.1"));
        assert!(!state::ip_is_public("192.168.1.1"));
        assert!(!state::ip_is_public("10.1.2.3"));
        assert!(!state::ip_is_public("172.16.5.5"));
        assert!(!state::ip_is_public("169.254.1.1"));
        assert!(!state::ip_is_public("::1"));
        assert!(!state::ip_is_public("fe80::1"));
        assert!(state::ip_is_public("8.8.8.8"));
        assert!(state::ip_is_public("93.184.216.34"));
        assert!(!state::ip_is_public("203.0.113.7"));
    }

    #[test]
    fn sensitivity_deltas() {
        assert_eq!(ErrorKind::Timeout.log_delta(ScannerSensitivity::Normal), 3);
        assert_eq!(ErrorKind::Other.log_delta(ScannerSensitivity::High), 2);
        assert_eq!(ErrorKind::Other.log_delta(ScannerSensitivity::Low), 1);
        assert_eq!(ErrorKind::Refused.probe_delta(ScannerSensitivity::Normal), 2);
    }

    #[test]
    fn host_target_validation() {
        assert!(valid_host_target("example.com"));
        assert!(!valid_host_target("localhost"));
        assert!(!valid_host_target("127.0.0.1"));
        assert!(!valid_host_target("router.lan"));
        assert!(!valid_host_target("nodo"));
    }

    #[test]
    fn error_classification() {
        assert_eq!(classify_connect_error("DNS: no such host"), ErrorKind::Dns);
        assert_eq!(classify_connect_error("timed out"), ErrorKind::Timeout);
        assert_eq!(classify_connect_error("connection refused"), ErrorKind::Refused);
        assert_eq!(classify_connect_error("reset by peer"), ErrorKind::Reset);
    }

    #[test]
    fn parses_windows_dns_cache_into_ip_host_pairs() {
        let text = "\r\nWindows IP Configuration\r\n\r\n    blocked.example.com\r\n    ----------------------------------------\r\n    Record Name . . . . . : blocked.example.com\r\n    Record Type . . . . . : 1\r\n    A (Host) Record . . . : 93.184.216.34\r\n\r\n    xn--80aaggvg.xn--p1ai\r\n    ----------------------------------------\r\n    Имя записи . . . . . . : xn--80aaggvg.xn--p1ai\r\n    A (узел) . . . . . . . : 151.101.1.69\r\n";
        let pairs = parse_dns_cache_entries(text);
        assert!(pairs.contains(&("93.184.216.34".to_string(), "blocked.example.com".to_string())), "{pairs:?}");
        assert!(pairs.contains(&("151.101.1.69".to_string(), "xn--80aaggvg.xn--p1ai".to_string())), "{pairs:?}");
    }
}
