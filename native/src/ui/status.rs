//! Человеческие подписи, форматирование чисел и логика статусной строки.

use shelbythrone_lib::models::{AppSnapshot, CorePhase, CoreStatus, RouteMode};

use super::widgets::Tone;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn plural(n: u64, one: &str, few: &str, many: &str) -> String {
    let n100 = n % 100;
    let n10 = n % 10;
    if n100 > 10 && n100 < 20 {
        many.to_string()
    } else if n10 > 1 && n10 < 5 {
        few.to_string()
    } else if n10 == 1 {
        one.to_string()
    } else {
        many.to_string()
    }
}

pub fn join_ru(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        _ => format!("{} и {}", items[..items.len() - 1].join(", "), items[items.len() - 1]),
    }
}

pub fn fmt_thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push('\u{00a0}');
        }
        out.push(ch);
    }
    out
}

pub fn fmt_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 Б".to_string();
    }
    let units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx + 1 < units.len() {
        value /= 1024.0;
        idx += 1;
    }
    let digits = if idx == 0 {
        0
    } else if value >= 100.0 {
        0
    } else if value >= 10.0 {
        1
    } else {
        2
    };
    format!("{} {}", format_ru(value, digits), units[idx])
}

pub fn format_ru(value: f64, digits: usize) -> String {
    let s = format!("{:.*}", digits, value);
    if digits == 0 {
        return fmt_thousands(s.parse::<u64>().unwrap_or(0));
    }
    let mut parts = s.splitn(2, '.');
    let int_part: u64 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let frac = parts.next().unwrap_or("");
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        fmt_thousands(int_part)
    } else {
        format!("{},{}", fmt_thousands(int_part), frac)
    }
}

pub fn fmt_rate(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        "0 Б/с".to_string()
    } else {
        format!("{}/с", fmt_bytes(bytes_per_sec))
    }
}

pub fn fmt_latency(ms: Option<u64>) -> String {
    match ms {
        Some(v) => format!("{} мс", fmt_thousands(v)),
        None => "—".to_string(),
    }
}

pub fn fmt_duration(total_secs: u64) -> String {
    if total_secs == 0 {
        return "0 с".to_string();
    }
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h} ч {m} мин")
    } else if m > 0 {
        format!("{m} мин {s} с")
    } else {
        format!("{s} с")
    }
}

pub fn fmt_relative(now_ms: u64, ts_ms: u64) -> String {
    if ts_ms == 0 {
        return "—".to_string();
    }
    let diff = now_ms.saturating_sub(ts_ms) / 1000;
    if diff < 5 {
        "только что".to_string()
    } else if diff < 60 {
        format!("{diff} с назад")
    } else if diff < 3600 {
        format!("{} мин назад", diff / 60)
    } else if diff < 86_400 {
        format!("{} ч назад", diff / 3600)
    } else if diff < 172_800 {
        "вчера".to_string()
    } else {
        fmt_date(ts_ms)
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm (days since 1970-01-01 -> y, m, d)
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn date_parts(ts_ms: u64) -> (i64, u32, u32, u32, u32, u32) {
    // UTC + Moscow offset is wrong in general; use local time via chrono? Not available.
    // Use Windows local time through `GetLocalTime` if available; fallback to UTC+3 (Saratov/Moscow+1).
    #[cfg(windows)]
    {
        #[repr(C)]
        struct SystemTime {
            year: u16,
            month: u16,
            dow: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            ms: u16,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLocalTime(st: *mut SystemTime);
        }
        unsafe {
            let mut st = SystemTime { year: 0, month: 0, dow: 0, day: 0, hour: 0, minute: 0, second: 0, ms: 0 };
            GetLocalTime(&mut st);
            // For arbitrary timestamp compute via timezone offset from now.
            let seconds = ts_ms / 1000;
            let days = (seconds / 86_400) as i64;
            let rem = seconds % 86_400;
            // Get local offset by comparing now.
            let now_s = now_ms() / 1000;
            let now_days = (now_s / 86_400) as i64;
            let now_rem = now_s % 86_400;
            let offset = (now_rem as i64).saturating_sub((st.hour as i64 * 3600 + st.minute as i64 * 60 + st.second as i64));
            let _ = st;
            let local = rem as i64 + offset;
            let (days2, local) = if local < 0 {
                (days - 1, local + 86_400)
            } else if local >= 86_400 {
                (days + 1, local - 86_400)
            } else {
                (days, local)
            };
            let _ = now_days;
            let (y, m, d) = civil_from_days(days2);
            let hour = (local / 3600) as u32;
            let minute = ((local % 3600) / 60) as u32;
            let second = (local % 60) as u32;
            return (y, m, d, hour, minute, second);
        }
    }
    #[cfg(not(windows))]
    {
        let seconds = ts_ms / 1000;
        let days = (seconds / 86_400) as i64;
        let rem = seconds % 86_400;
        let (y, m, d) = civil_from_days(days);
        ((y), m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
    }
}

const MONTHS: [&str; 12] = ["янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"];
const MONTHS_FULL: [&str; 12] = [
    "января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря",
];

pub fn fmt_date(ts_ms: u64) -> String {
    let (_, m, d, _, _, _) = date_parts(ts_ms);
    format!("{} {}", d, MONTHS[(m as usize).clamp(1, 12) - 1])
}

pub fn fmt_datetime(ts_ms: u64) -> String {
    let (_, m, d, hh, mm, _) = date_parts(ts_ms);
    format!("{} {}, {:02}:{:02}", d, MONTHS_FULL[(m as usize).clamp(1, 12) - 1], hh, mm)
}

pub fn fmt_clock(ts_ms: u64) -> String {
    let (_, _, _, hh, mm, _) = date_parts(ts_ms);
    format!("{hh:02}:{mm:02}")
}

// ---------------------------------------------------------------------------
// Режимы и статусы
// ---------------------------------------------------------------------------

pub fn mode_name(mode: RouteMode) -> &'static str {
    match mode {
        RouteMode::Selected => "Только выбранное — в VPN",
        RouteMode::Full => "Весь трафик в VPN",
        RouteMode::Direct => "Всё напрямую",
    }
}

pub fn mode_short(mode: RouteMode) -> &'static str {
    match mode {
        RouteMode::Selected => "Только выбранное",
        RouteMode::Full => "Весь трафик",
        RouteMode::Direct => "Всё напрямую",
    }
}

    pub fn mode_short_desc(mode: RouteMode) -> &'static str {
        match mode {
            RouteMode::Selected => "В VPN идут только отмеченные списки, домены и приложения. Остальное — напрямую.",
            RouteMode::Full => "Весь трафик идёт через VPN. Списки, домены и приложения в этом режиме отключаются.",
            RouteMode::Direct => "VPN не используется: весь трафик идёт напрямую.",
        }
    }

pub fn mode_hint(mode: RouteMode) -> &'static str {
        match mode {
            RouteMode::Selected => "Удобно для работы: банки и локальные сайты продолжат открываться напрямую.",
            RouteMode::Full => "Максимальная приватность. Чтобы управлять списками, выберите «Только выбранное — в VPN».",
            RouteMode::Direct => "Пригодится, если нужно на время пустить весь трафик мимо VPN, не трогая профили и списки.",
        }
}

/// «STEAM WORKSHOP» → «Steam Workshop».
pub fn soft_rule_name(name: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().collect();
    words
        .iter()
        .enumerate()
        .map(|(i, word)| {
            let letters: String = word.chars().filter(|c| c.is_alphabetic()).collect();
            let upper = !letters.is_empty() && letters == letters.to_uppercase();
            if !upper {
                return word.to_string();
            }
            let lower = word.to_lowercase();
            if lower.chars().any(|c| ('а'..='я').contains(&c) || c == 'ё') {
                if i == 0 {
                    let mut chars = lower.chars();
                    match chars.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                        None => lower,
                    }
                } else {
                    lower
                }
            } else {
                lower
                    .split('-')
                    .map(|part| {
                        let mut chars = part.chars();
                        match chars.next() {
                            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                            None => String::new(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("-")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn status_pill(status: &CoreStatus) -> (&'static str, Tone) {
    match status.phase {
        CorePhase::Running => {
            if status.mode == RouteMode::Direct {
                ("Ядро запущено", Tone::Info)
            } else {
                ("Подключено", Tone::Success)
            }
        }
        CorePhase::Starting => ("Подключаемся…", Tone::Info),
        CorePhase::Stopping => ("Отключаемся…", Tone::Info),
        CorePhase::Error => ("Ошибка запуска", Tone::Danger),
        CorePhase::Stopped => ("Отключено", Tone::Neutral),
    }
}

fn status_parts(snap: &AppSnapshot) -> (Vec<&str>, Vec<String>, Vec<String>, bool, bool) {
    // (enabled rule-set ids, manual domain names, scanner names, apps active, apps exist)
    let sets: Vec<&str> = snap.rule_sets.iter().filter(|r| r.enabled).map(|r| r.name.as_str()).collect();
    let mut manual = Vec::new();
    let mut scanner = Vec::new();
    for r in &snap.domain_rules {
        match r.source {
            shelbythrone_lib::models::RuleSource::Manual => manual.push(r.value.clone()),
            shelbythrone_lib::models::RuleSource::Scanner => scanner.push(r.value.clone()),
        }
    }
    let apps_active = !snap.app_rules.is_empty() && snap.status.tun_active;
    (sets, manual, scanner, apps_active, !snap.app_rules.is_empty())
}

/// Строка статуса на Главной. Без TUN приложения не заявляются как идущие через VPN.
pub fn status_line(snap: &AppSnapshot) -> String {
    let st = &snap.status;
    match st.phase {
        CorePhase::Starting => return "Подключаемся… Обычно это занимает пару секунд.".to_string(),
        CorePhase::Stopping => return "Отключаемся… Возвращаем системный прокси в исходное состояние.".to_string(),
        CorePhase::Error => {
            let err = st.last_error.clone().unwrap_or_default();
            return if err.is_empty() {
                "Не удалось запустить ядро. Откройте технический лог — там подробности.".to_string()
            } else {
                format!("Не удалось запустить ядро: {err}")
            };
        }
        CorePhase::Stopped => {
            return if snap.active_profile_id.is_some() {
                "Не подключено · Нажмите большую кнопку, чтобы включить VPN".to_string()
            } else {
                "Не подключено · Сначала выберите профиль".to_string()
            };
        }
        CorePhase::Running => {}
    }
    let (sets, manual, scanner, apps_active, apps_exist) = status_parts(snap);
    let mode = snap.settings.mode;
    if mode == RouteMode::Direct {
        return "Ядро запущено · Весь трафик идёт напрямую, VPN не используется".to_string();
    }
    if mode == RouteMode::Full {
        return "Подключено · Весь трафик идёт через VPN. Списки, домены и приложения в этом режиме не действуют.".to_string();
    }
    // selected
    let mut others: Vec<String> = Vec::new();
    if !manual.is_empty() {
        others.push(format!(
            "{} {}",
            manual.len(),
            plural(manual.len() as u64, "домен", "домена", "доменов")
        ));
    }
    if !scanner.is_empty() {
        others.push(format!(
            "{} {} сканера",
            scanner.len(),
            plural(scanner.len() as u64, "правило", "правила", "правил")
        ));
    }
    let mut line = if !sets.is_empty() {
        let mut l = format!(
            "Подключено · Через VPN идут только выбранные правила и {}",
            join_ru(&sets.iter().map(|s| soft_rule_name(s)).collect::<Vec<_>>())
        );
        if !others.is_empty() {
            l.push_str(&format!(". Также через VPN: {}", join_ru(&others)));
        }
        l
    } else if !others.is_empty() {
        format!("Подключено · Через VPN идут только выбранные правила: {}", join_ru(&others))
    } else {
        "Подключено · Через VPN пока ничего не идёт — включите список или добавьте домен".to_string()
    };
    if apps_exist && !apps_active {
        line.push_str(". Правила для приложений не действуют: нужен TUN");
    }
    line
}
