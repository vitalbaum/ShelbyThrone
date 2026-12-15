//! Проверка определения страны фактического выхода через VPN (без TUN и системного прокси).
fn main() {
    let data = std::env::args().nth(1).expect("data dir");
    std::env::set_var("SHELBY_DATA_DIR", &data);
    let state = shelbythrone_lib::state::AppState::bootstrap().expect("bootstrap");
    let mut s = state.current_settings();
    s.system_proxy = false;
    s.tun_enabled = false;
    s.mode = shelbythrone_lib::models::RouteMode::Full;
    s.mixed_port = 30808;
    s.clash_port = 30809;
    s.allow_lan = false;
    state.set_settings_raw(&s).expect("settings");
    let id = state
        .snapshot()
        .profiles
        .first()
        .map(|p| p.id.clone())
        .expect("profile");
    state.set_active_profile_blocking(Some(id)).expect("select");
    state.connect_blocking().expect("connect");
    println!("connected");
    let ok = state.lookup_exit_country_blocking();
    println!("exit lookup: {ok}");
    let snap = state.snapshot();
    let p = snap
        .profiles
        .iter()
        .find(|p| Some(&p.id) == snap.active_profile_id.as_ref())
        .expect("active");
    println!(
        "server_country={:?}/{:?} exit={:?}/{:?}/{:?}",
        p.country, p.country_code, p.exit_country, p.exit_country_code, p.exit_city
    );
    state.disconnect_blocking();
    state.shutdown();
}
