//! Локальная проверка полного цикла Discord без окна ShelbyThrone.
//!
//! Запускается на отдельном `SHELBY_DATA_DIR` и настоящих установленных
//! клиентах Discord. Перед запуском нужный Discord уже должен быть открыт.
//! Ничего не публикует и не меняет settings пользователя в основном каталоге.

use shelbythrone_lib::discord_droute;
use shelbythrone_lib::state::AppState;
use std::thread::sleep;
use std::time::Duration;

fn dump(label: &str, state: &AppState) {
    let settings = state.current_settings();
    println!(
        "[{label}] helper={} running={} detected={:?} pending={:?} integration={} remaining={:?}",
        settings.discord_helper,
        discord_droute::discord_running(),
        discord_droute::detected_clients(),
        discord_droute::pending_clients(),
        discord_droute::any_integration_installed(&state.data_dir),
        discord_droute::droute_artifacts_remaining(&state.data_dir),
    );
    println!("[{label}] running_clients={:?}", discord_droute::running_clients());
}

fn main() {
    let mode = std::env::var("SHELBY_CYCLE_MODE").unwrap_or_else(|_| "on-off".to_string());
    let state = AppState::bootstrap().expect("AppState::bootstrap");
    println!("mode={mode} data={}", state.data_dir.display());
    dump("start", &state);

    if mode == "on-off" {
        let mut enabled = state.current_settings();
        enabled.discord_helper = true;
        let result = state.update_settings(enabled);
        println!("enable_result={result:?}");
        sleep(Duration::from_secs(4));
        dump("after-enable", &state);

        if let Ok(secs) = std::env::var("SHELBY_HOLD_SECS") {
            let secs = secs.trim().parse::<u64>().unwrap_or(0);
            if secs > 0 {
                println!("holding_active_seconds={secs}");
                sleep(Duration::from_secs(secs));
            }
        }

        let mut disabled = state.current_settings();
        disabled.discord_helper = false;
        let result = state.update_settings(disabled);
        println!("disable_result={result:?}");
        sleep(Duration::from_secs(4));
        dump("after-disable", &state);
    } else if mode == "startup-exit" {
        // settings.discord_helper уже true; это имитация фонового bootstrap
        // после запуска ShelbyThrone при открытом, но ещё не интегрированном
        // Discord.
        let result = state.apply_discord_helper_blocking();
        println!("bootstrap_result={result:?}");
        sleep(Duration::from_secs(4));
        dump("after-bootstrap", &state);
    } else {
        eprintln!("unknown SHELBY_CYCLE_MODE={mode}");
        std::process::exit(2);
    }

    state.shutdown();
    sleep(Duration::from_secs(4));
    dump("after-exit", &state);
}
