//! Ручная проверка сканера без GUI: `SHELBY_DATA_DIR=... cargo run --example scan_manual`.
//! Полезна для диагностики: печатает проверенные цели, находки и результат «Добавить всё в VPN».
use std::time::Instant;

fn main() {
    let data = std::env::var("SHELBY_DATA_DIR").unwrap_or_else(|_| {
        std::env::temp_dir().join("shelby-scan-manual").to_string_lossy().to_string()
    });
    std::env::set_var("SHELBY_DATA_DIR", &data);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    {
        let mut inner = state.lock_inner();
        inner.settings.scanner_enabled = false;
        inner.settings.system_proxy = false;
        let _ = state.save_settings_locked(&inner);
    }
    let t = Instant::now();
    let (checked, problems) = state.scanner_check_now_blocking().expect("check now");
    println!("check_now: checked={checked}, problems={problems}, elapsed={:?}", t.elapsed());
    for h in state.snapshot().scanner.hits.iter().take(20) {
        println!("  {} [{}, {}]", h.target, h.kind, h.reason);
    }
    let t = Instant::now();
    let msg = state.scanner_apply_findings_blocking().expect("apply");
    println!("apply_findings ({:?}): {msg}", t.elapsed());
    let snap = state.snapshot();
    println!("scanner_rules={}, enabled_lists={:?}", snap.domain_rules.len(), snap.rule_sets.iter().filter(|r| r.enabled).map(|r| r.id.clone()).collect::<Vec<_>>());
    state.shutdown();
}
