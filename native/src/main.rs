//! ShelbyThrone — нативный клиент на eframe/egui 0.38 (без WebView и JavaScript).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod tray;
mod ui;

use std::sync::Arc;

use eframe::egui;

/// Аргументы запуска. `--theme` и `--page` — только для QA/скриншотов, на обычную работу не влияют.
#[derive(Clone, Debug, Default)]
pub struct LaunchOptions {
    pub minimized: bool,
    pub qa_theme: Option<bool>,
    pub qa_page: Option<&'static str>,
    /// Служебный флаг: после перезапуска от администратора сразу подключиться.
    pub connect_on_start: bool,
}

fn parse_args() -> LaunchOptions {
    let mut opts = LaunchOptions::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--minimized" => opts.minimized = true,
            "--connect" => opts.connect_on_start = true,
            "--theme" => {
                if let Some(v) = args.get(i + 1) {
                    opts.qa_theme = match v.to_lowercase().as_str() {
                        "dark" => Some(true),
                        "light" => Some(false),
                        _ => None,
                    };
                    i += 1;
                }
            }
            "--page" => {
                if let Some(v) = args.get(i + 1) {
                    let l = v.to_lowercase();
                    opts.qa_page = match l.as_str() {
                        "home" => Some("home"),
                        "rules" => Some("rules"),
                        "apps" => Some("apps"),
                        "scanner" => Some("scanner"),
                        "doctor" => Some("doctor"),
                        "settings" => Some("settings"),
                        _ => None,
                    };
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/branding/icon-256.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (width, height) = (img.width(), img.height());
    Some(egui::IconData { rgba: img.into_raw(), width, height })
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
    // Тихий режим автозапуска: при входе в Windows поднять только фоновый SOCKS
    // помощник Discord. Не запускаем GUI, не трогаем системный прокси и VPN.
    if std::env::args().any(|a| a == "--discord-helper") {
        let data = shelbythrone_lib::paths::resolve_data_dir();
        let resources = shelbythrone_lib::paths::resolve_resources_dir();
        let settings = shelbythrone_lib::store::load_settings(&data);
        if settings.discord_helper {
            let _ = shelbythrone_lib::discord_helper::ensure(&settings, &data, &resources);
        }
        return;
    }
    let opts = parse_args();
    let state = match shelbythrone_lib::state::AppState::bootstrap() {
        Ok(s) => s,
        Err(e) => {
            show_fatal(&format!("Не удалось запустить ядро ShelbyThrone:\n{e}"));
            return;
        }
    };
    let start_hidden = opts.minimized || state.current_settings().start_minimized;

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ShelbyThrone")
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([980.0, 680.0])
        .with_app_id("ShelbyThrone")
        .with_visible(!start_hidden);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        centered: true,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    let state_for_app = state.clone();
    let result = eframe::run_native(
        "ShelbyThrone",
        native_options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, state_for_app, opts, start_hidden)))),
    );
    // Страховочная остановка ядра и восстановление прокси после выхода.
    state.shutdown();
    if let Err(e) = result {
        show_fatal(&format!("Не удалось открыть окно ShelbyThrone:\n{e}"));
    }
}
