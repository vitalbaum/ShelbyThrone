//! Проверка in-app обновления списков forkop-lists (требует интернет).
use std::time::Instant;

fn main() {
    let data = std::env::args().nth(1).expect("data dir");
    let resources = std::env::args().nth(2).expect("resources dir");
    std::env::set_var("SHELBY_DATA_DIR", &data);
    std::env::set_var("SHELBY_RESOURCES_DIR", &resources);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    let t = Instant::now();
    match state.update_forkop_lists_blocking() {
        Ok(msg) => {
            println!("OK ({:?}): {msg}", t.elapsed());
            let snap = state.snapshot();
            let forkop: Vec<_> = snap.rule_sets.iter().filter(|r| r.category == "forkop").collect();
            println!("forkop lists: {}, first: {} ({} bytes)", forkop.len(), forkop[0].name, forkop[0].size_bytes);
        }
        Err(e) => {
            println!("FAIL ({:?}): {e}", t.elapsed());
            std::process::exit(1);
        }
    }
    state.shutdown();
}
