//! Проверка локальных списков и экспорта/импорта резервной копии.
fn main() {
    let data = std::env::args().nth(1).expect("data dir");
    std::env::set_var("SHELBY_DATA_DIR", &data);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    state.add_domain_rule_blocking("example.com", None).expect("domain");
    let msg = state
        .create_local_list_blocking("Мои банки", "example.org\n1.2.3.4\n10.0.0.0/8\n*.test-domain.ru # comment\n")
        .expect("local list");
    println!("{msg}");
    let snap = state.snapshot();
    let local: Vec<_> = snap.rule_sets.iter().filter(|r| r.category == "local").collect();
    println!("local lists: {}", local.len());
    for l in &local {
        println!("  {} | {} | enabled={} | entries={:?}", l.id, l.name, l.enabled, l.entry_count);
    }
    let backup = format!("{data}/backup.json");
    println!("{}", state.export_backup_blocking(&backup).expect("export"));
    // Испортим состояние и восстановим из копии.
    state.remove_domain_rule_blocking(&snap.domain_rules.iter().find(|r| r.value == "example.com").unwrap().id).expect("remove domain");
    let id = local[0].id.clone();
    state.remove_rule_set_blocking(&id).expect("remove local");
    println!("after remove: domain_rules={}, local={}", state.snapshot().domain_rules.len(), state.snapshot().rule_sets.iter().filter(|r| r.category == "local").count());
    println!("{}", state.import_backup_blocking(&backup).expect("import"));
    let snap2 = state.snapshot();
    println!("after import: profiles={}, domain_rules={}, local={}, active={:?}", snap2.profiles.len(), snap2.domain_rules.len(), snap2.rule_sets.iter().filter(|r| r.category == "local").count(), snap2.active_profile_id);
    state.shutdown();
}
