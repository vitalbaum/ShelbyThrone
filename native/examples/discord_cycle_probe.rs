//! Локальная проверка полного цикла Discord-прокси без окна ShelbyThrone.
//!
//! Запускается на отдельном `SHELBY_DATA_DIR` и настоящих установленных
//! клиентах Discord. Перед запуском нужный Discord уже должен быть открыт.
//! Ничего не публикует и не меняет settings пользователя в основном каталоге.

use shelbythrone_lib::discord_proxy;
use shelbythrone_lib::state::AppState;
use std::thread::sleep;
use std::time::Duration;

fn dump(label: &str, state: &AppState) {
    let settings = state.current_settings();
    let status = discord_proxy::client_status();
    let injected: Vec<_> = discord_proxy::running_clients()
        .into_iter()
        .filter(|c| c.injected)
        .map(|c| format!("{} (PID {})", c.label, c.pid))
        .collect();
    println!(
        "[{label}] enabled={} installed={:?} active={:?} pending={:?} running={} config={} injected={:?}",
        settings.discord_helper,
        status.installed,
        status.active,
        status.pending,
        status.running,
        discord_proxy::runtime_installed(&state.resources_dir),
        injected,
    );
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
        let settle = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < settle {
            sleep(Duration::from_millis(200));
            let _ = state.maintain_discord_proxy_blocking();
        }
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
