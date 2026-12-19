//! ShelbyThrone — нативный VPN-клиент для Windows на Rust + Slint.
//! Интерфейс — декларативный ui/main.slint («Станция», тёмная тема), без WebView и JavaScript.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod slint_app;
mod flags;
mod tray;

use slint_app::LaunchOptions;

fn parse_args() -> LaunchOptions {
    let mut opts = LaunchOptions {
        minimized: false,
        connect_on_start: false,
        page: None,
        tab: None,
        dialog: None,
        skip_discord_bootstrap: false,
        skip_update_check: false,
        elevate_for_tun: false,
        wait_for_pid: None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--minimized" => opts.minimized = true,
            "--connect" => opts.connect_on_start = true,
            "--page" => {
                if let Some(v) = args.get(i + 1) {
                    opts.page = Some(v.to_lowercase());
                    i += 1;
                }
            }
            "--tab" => {
                if let Some(v) = args.get(i + 1) {
                    opts.tab = Some(v.to_lowercase());
                    i += 1;
                }
            }
            "--dialog" => {
                if let Some(v) = args.get(i + 1) {
                    opts.dialog = Some(v.to_lowercase());
                    i += 1;
                }
            }
            "--no-discord-bootstrap" => opts.skip_discord_bootstrap = true,
            "--no-update-check" => opts.skip_update_check = true,
            "--elevate-tun" => opts.elevate_for_tun = true,
            "--wait-pid" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    opts.wait_for_pid = Some(v);
                    i += 1;
                }
            }
            "--theme" => {
                // Совместимость со старыми QA-скриптами: «Станция» всегда тёмная.
                if args.get(i + 1).is_some() {
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn show_fatal(message: &str) {
    eprintln!("{message}");
    let _ = rfd::MessageDialog::new()
        .set_title("ShelbyThrone")
        .set_level(rfd::MessageLevel::Error)
        .set_description(message)
        .show();
}

fn main() {
    // Отложенное обновление: этот же exe, запущенный из data/updates, ждёт
    // выхода основного окна, заменяет exe и resources и запускает новую версию.
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().map(String::as_str) == Some("--apply-update") {
        if let Err(e) = shelbythrone_lib::updates::run_update_helper(&raw_args) {
            let data = shelbythrone_lib::paths::resolve_data_dir();
            let log = data.join("updates").join("update-error.log");
            let _ = std::fs::create_dir_all(log.parent().unwrap_or(&data));
            let _ = std::fs::write(&log, format!("{e}\n"));
        }
        return;
    }
    // Тихий режим автозапуска: поднять только фоновый SOCKS-помощник Discord.
    if std::env::args().any(|a| a == "--discord-helper") {
        let data = shelbythrone_lib::paths::resolve_data_dir();
        let resources = shelbythrone_lib::paths::resolve_resources_dir();
        let settings = shelbythrone_lib::store::load_settings(&data);
        let droute_installed =
            shelbythrone_lib::discord_droute::any_integration_installed(&data);
        if shelbythrone_lib::discord_helper::helper_required(
            settings.discord_helper,
            droute_installed,
        ) {
            let _ = shelbythrone_lib::discord_helper::ensure(&settings, &data, &resources);
        }
        return;
    }

    let opts = parse_args();
    // После UAC-перезапуска сначала дожидаемся выхода старого экземпляра:
    // он останавливает ядро и возвращает системный прокси.
    if let Some(pid) = opts.wait_for_pid {
        shelbythrone_lib::win::wait_for_process_exit(pid, std::time::Duration::from_secs(15));
    }
    let state = match shelbythrone_lib::state::AppState::bootstrap() {
        Ok(s) => s,
        Err(e) => {
            show_fatal(&format!("Не удалось запустить ядро ShelbyThrone:\n{e}"));
            return;
        }
    };

    let result = slint_app::run(state.clone(), &opts);
    // Страховочная остановка ядра и восстановление прокси после выхода.
    state.shutdown();
    if let Err(e) = result {
        show_fatal(&format!("Не удалось открыть окно ShelbyThrone:\n{e}"));
    }
}
