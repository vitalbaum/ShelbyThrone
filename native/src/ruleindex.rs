//! Индекс готовых `.srs`-списков для сканера: находит, какому списку принадлежит проблемный
//! домен/IP, чтобы включить готовый список вместо добавления одиночного правила.
//!
//! Бинарные `.srs` декомпилируются через `sing-box rule-set decompile` во временные JSON
//! (кэш не хранится: списки могут обновляться). Используется только по кнопке «Добавить всё в VPN».

use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::{paths, store, util};

#[derive(Debug, Clone)]
pub struct ListRules {
    pub id: String,
    pub name: String,
    pub entry_count: u64,
    suffixes: Vec<String>,
    exact: Vec<String>,
    keywords: Vec<String>,
    cidrs: Vec<String>,
}

#[derive(Debug, Default)]
pub struct RuleSetMatcher {
    lists: Vec<ListRules>,
}

impl RuleSetMatcher {
    /// Декомпилирует все доступные списки (кроме отсутствующих/битых) и строит индекс.
    /// Ошибки отдельных списков игнорируются — для них просто не будет авто-включения.
    pub fn build(data_dir: &Path, resources_dir: &Path, enabled: &[String]) -> Self {
        let records = store::list_rule_sets(data_dir, resources_dir, enabled);
        let sing_box = paths::sing_box_path(resources_dir);
        let tmp_dir = data_dir.join("rulesets").join("tmp-index");
        let _ = std::fs::create_dir_all(&tmp_dir);
        let mut lists = Vec::new();
        for rec in records {
            let safe_id: String = rec
                .info
                .id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                .collect();
            let out = tmp_dir.join(format!("{safe_id}.json"));
            let _ = std::fs::remove_file(&out);
            let mut cmd = Command::new(&sing_box);
            cmd.arg("rule-set")
                .arg("decompile")
                .arg(&rec.path)
                .arg("-o")
                .arg(&out);
            util::apply_no_window(&mut cmd);
            let ok = cmd.output().map(|o| o.status.success()).unwrap_or(false);
            if ok {
                if let Ok(bytes) = std::fs::read(&out) {
                    if let Ok(json) = serde_json::from_slice::<Value>(&bytes) {
                        if let Some(l) = parse_rules_list(rec.info.id.clone(), rec.info.name.clone(), rec.info.entry_count, &json) {
                            lists.push(l);
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&out);
        }
        let _ = std::fs::remove_dir(&tmp_dir);
        Self { lists }
    }

    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// Списки, в которые входит цель, отсортированные от самого узкого (меньше записей) к широкому.
    pub fn matches<'a>(&'a self, target: &str, kind: &str) -> Vec<&'a ListRules> {
        let mut found: Vec<&ListRules> = self
            .lists
            .iter()
            .filter(|l| {
                if kind == "ip" {
                    l.matches_ip(target)
                } else {
                    l.matches_domain(target)
                }
            })
            .collect();
        found.sort_by_key(|l| l.entry_count);
        found
    }
}

fn parse_rules_list(
    id: String,
    name: String,
    entry_count: Option<u64>,
    json: &Value,
) -> Option<ListRules> {
    let rules = json.get("rules")?.as_array()?;
    let mut l = ListRules {
        id,
        name,
        entry_count: entry_count.unwrap_or(1_000_000),
        suffixes: Vec::new(),
        exact: Vec::new(),
        keywords: Vec::new(),
        cidrs: Vec::new(),
    };
    for rule in rules {
        collect_strings(rule, "domain_suffix", &mut l.suffixes);
        collect_strings(rule, "domain", &mut l.exact);
        collect_strings(rule, "domain_keyword", &mut l.keywords);
        collect_strings(rule, "ip_cidr", &mut l.cidrs);
    }
    l.suffixes.sort();
    l.suffixes.dedup();
    l.exact.sort();
    l.exact.dedup();
    l.keywords.sort();
    l.keywords.dedup();
    l.cidrs.sort();
    l.cidrs.dedup();
    Some(l)
}

fn collect_strings(rule: &Value, key: &str, out: &mut Vec<String>) {
    match rule.get(key) {
        Some(Value::String(s)) => out.push(s.trim().trim_end_matches('.').to_ascii_lowercase()),
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    out.push(s.trim().trim_end_matches('.').to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }
}

impl ListRules {
    pub fn matches_domain(&self, target: &str) -> bool {
        let t = target.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
        if t.is_empty() {
            return false;
        }
        if self.exact.iter().any(|d| d == &t) {
            return true;
        }
        if self
            .suffixes
            .iter()
            .any(|s| t == *s || t.ends_with(&format!(".{s}")))
        {
            return true;
        }
        self.keywords.iter().any(|k| !k.is_empty() && t.contains(k))
    }

    pub fn matches_ip(&self, target: &str) -> bool {
        let Ok(ip) = target.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        self.cidrs.iter().any(|c| ip_in_cidr(ip, c))
    }
}

fn ip_in_cidr(ip: std::net::IpAddr, cidr: &str) -> bool {
    let Some((net, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (ip, net.parse::<std::net::IpAddr>()) {
        (std::net::IpAddr::V4(a), Ok(std::net::IpAddr::V4(b))) => {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), Ok(std::net::IpAddr::V6(b))) => {
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}
