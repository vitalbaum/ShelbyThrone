//! ShelbyThrone — ядро нативного приложения (без Tauri и WebView).
//! Модули ядра не зависят от GUI: ими пользуются и egui-интерфейс, и тесты.

pub mod autostart;
pub mod config_singbox;
pub mod config_xray;
pub mod discord_helper;
pub mod doctor;
pub mod http;
pub mod models;
pub mod parse;
pub mod paths;
pub mod ruleindex;
pub mod scanner;
pub mod state;
pub mod store;
pub mod system_proxy;
pub mod util;
pub mod win;
