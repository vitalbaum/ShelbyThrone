//! ShelbyThrone — ядро нативного приложения (без Tauri и WebView).
//! Модули ядра не зависят от GUI: ими пользуются Slint-интерфейс и тесты.

pub mod autostart;
pub mod config_singbox;
pub mod config_xray;
pub mod discord_helper;
pub mod discord_proxy;
pub mod doctor;
pub mod http;
pub mod latency;
pub mod models;
pub mod parse;
pub mod paths;
pub mod probe;
pub mod state;
pub mod store;
pub mod system_proxy;
pub mod updates;
pub mod util;
pub mod win;
