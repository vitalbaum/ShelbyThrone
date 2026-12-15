//! Проверка фонового определения страны сервера.
fn main() {
    let data = std::env::args().nth(1).expect("data dir");
    std::env::set_var("SHELBY_DATA_DIR", &data);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    let missing = state.profiles_without_country();
    println!("missing: {missing:?}");
    for id in missing {
        let ok = state.lookup_profile_country_blocking(&id);
        println!("lookup {id}: {ok}");
    }
    for p in state.snapshot().profiles {
        println!(
            "{} | {} | {:?} | {:?} | {:?}",
            p.name, p.server, p.country, p.country_code, p.city
        );
    }
    state.shutdown();
}
