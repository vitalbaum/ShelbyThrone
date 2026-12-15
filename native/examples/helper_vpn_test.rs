//! QA: поднять основной VPN на тестовых портах и дать SOCKS-помощнику Discord
//! переключиться на него через urltest (порт 20811).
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
    s.auto_connect = false;
    state.set_settings_raw(&s).expect("settings");
    let id = state.snapshot().profiles.first().map(|p| p.id.clone()).expect("profile");
    state.set_active_profile_blocking(Some(id)).expect("select");
    state.connect_blocking().expect("connect");
    println!("connected");
    std::thread::sleep(std::time::Duration::from_secs(30));
    state.disconnect_blocking();
    state.shutdown();
}
