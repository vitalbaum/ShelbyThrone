//! Проверка обновления глобальных списков (forkop-lists + allow-domains) на копии ресурсов.
fn main() {
    let data = std::env::args().nth(1).expect("data dir");
    let resources = std::env::args().nth(2).expect("resources dir");
    std::env::set_var("SHELBY_DATA_DIR", &data);
    std::env::set_var("SHELBY_RESOURCES_DIR", &resources);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    match state.update_forkop_lists_blocking() {
        Ok(msg) => println!("OK: {msg}"),
        Err(e) => {
            eprintln!("ERR: {e}");
            std::process::exit(1);
        }
    }
    state.shutdown();
}
