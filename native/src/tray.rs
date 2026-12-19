//! Иконка в системном трее и её меню (tray-icon 0.28 + muda 0.22).
//! Колбэки трея только отправляют команды в канал и просят перерисовку — состояние
//! приложения меняется исключительно в UI-потоке (App::logic / App::ui).

use std::sync::mpsc::Sender;
use std::sync::Arc;

use shelbythrone_lib::models::{AppSnapshot, CorePhase, RouteMode};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone)]
pub enum TrayCommand {
    ShowWindow,
    ToggleConnection,
    SetMode(RouteMode),
    SetProfile(String),
    Restart,
    Quit,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TrayModel {
    pub running: bool,
    /// Основной VPN уже поднят (а не только находится в процессе запуска).
    pub connected: bool,
    pub mode: RouteMode,
    pub profiles: Vec<(String, String)>,
    pub active_id: Option<String>,
}

impl TrayModel {
    pub fn from_snapshot(s: &AppSnapshot) -> Self {
        Self {
            running: matches!(s.status.phase, CorePhase::Running | CorePhase::Starting),
            connected: s.status.phase == CorePhase::Running,
            mode: s.settings.mode,
            profiles: s.profiles.iter().map(|p| (p.id.clone(), p.name.clone())).collect(),
            active_id: s.active_profile_id.clone(),
        }
    }
}

pub fn build_menu(model: &TrayModel) -> Menu {
    let menu = Menu::new();
    let _ = menu.append(&MenuItem::with_id("open", "Открыть ShelbyThrone", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let conn_label = if model.running { "Отключить" } else { "Подключить" };
    let _ = menu.append(&MenuItem::with_id("toggle-connection", conn_label, true, None));

    let mode_menu = Submenu::with_id("mode", "Режим", true);
    for (id, label, m) in [
        ("mode:selected", "Только выбранное — в VPN", RouteMode::Selected),
        ("mode:full", "Весь трафик в VPN", RouteMode::Full),
    ] {
        let _ = mode_menu.append(&CheckMenuItem::with_id(id.to_string(), label, true, model.mode == m, None));
    }
    let _ = menu.append(&mode_menu);

    let profile_menu = Submenu::with_id("profile", "Профиль", true);
    if model.profiles.is_empty() {
        let _ = profile_menu.append(&MenuItem::with_id("profile:none", "Нет профилей", false, None));
    } else {
        for (id, name) in &model.profiles {
            let checked = model.active_id.as_deref() == Some(id.as_str());
            let short = if name.chars().count() > 64 {
                let mut s: String = name.chars().take(63).collect();
                s.push('…');
                s
            } else {
                name.clone()
            };
            let _ = profile_menu.append(&CheckMenuItem::with_id(format!("profile:{id}"), short, true, checked, None));
        }
    }
    let _ = menu.append(&profile_menu);

    let _ = menu.append(&MenuItem::with_id("restart", "Перезапустить ShelbyThrone", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("quit", "Выход", true, None));
    menu
}

fn map_menu(id: &str) -> Option<TrayCommand> {
    match id {
        "open" => Some(TrayCommand::ShowWindow),
        "toggle-connection" => Some(TrayCommand::ToggleConnection),
        "quit" => Some(TrayCommand::Quit),
        "restart" => Some(TrayCommand::Restart),
        "mode:selected" => Some(TrayCommand::SetMode(RouteMode::Selected)),
        "mode:full" => Some(TrayCommand::SetMode(RouteMode::Full)),
        "profile:none" => None,
        other => other.strip_prefix("profile:").map(|id| TrayCommand::SetProfile(id.to_string())),
    }
}

/// Иконка трея: цветная лента с бирюзовой точкой — VPN поднят, серая
/// контурная — VPN выключен. Возвращает None при ошибке декодирования PNG.
pub fn tray_icon(connected: bool) -> Option<tray_icon::Icon> {
    let bytes = if connected {
        &include_bytes!("../assets/branding/tray-on.png")[..]
    } else {
        &include_bytes!("../assets/branding/tray-off.png")[..]
    };
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (w, h) = (img.width(), img.height());
    tray_icon::Icon::from_rgba(img.into_raw(), w, h).ok()
}

pub fn tooltip(connected: bool) -> &'static str {
    if connected {
        "ShelbyThrone — VPN подключён"
    } else {
        "ShelbyThrone — VPN выключен"
    }
}

/// Создать иконку трея и повесить обработчики. Вызывать в UI-потоке (в App::new).
pub fn create_tray(tx: Sender<TrayCommand>, model: &TrayModel) -> Option<(TrayIcon, TrayModel)> {
    // Левая кнопка всегда возвращает окно из трея и разворачивает его, даже
    // если оно было свёрнуто в панель задач.
    {
        let tx_tray = tx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                let _ = tx_tray.send(TrayCommand::ShowWindow);
            }
        }));
    }
    // Пункты меню.
    {
        let tx_menu = tx;
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Some(cmd) = map_menu(&event.id.0) {
                let _ = tx_menu.send(cmd);
            }
        })));
    }
    let icon = tray_icon(model.connected)?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon)
        .with_tooltip(tooltip(model.connected))
        .with_menu(Box::new(build_menu(model)))
        .with_menu_on_left_click(false)
        .with_menu_on_right_click(true)
        .build()
        .inspect_err(|e| {
            let _ = e;
            #[cfg(debug_assertions)]
            eprintln!("ShelbyThrone: не удалось создать иконку трея: {e}");
        })
        .ok()?;
    Some((tray, model.clone()))
}
