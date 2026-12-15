//! Нативное приложение ShelbyThrone: состояние, фоновые операции, каркас окна.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, pos2, vec2, Align, Align2, Color32, Context, CornerRadius, Frame, Id, Key, Label, Layout,
    Margin, Order, Rect, Response, RichText, ScrollArea, Sense, Shadow, Stroke, StrokeKind, TextEdit,
    TextureHandle, TextureOptions, Ui, UiBuilder, Vec2, ViewportCommand,
};
use shelbythrone_lib::doctor;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::{AppState, ImportAddResult};
use shelbythrone_lib::{scanner, win};

use crate::tray::{self, TrayCommand, TrayModel};
use crate::ui::icons::{self, Icon};
use crate::ui::pages::{apps, doctor as doctor_page, home, rules, scanner as scanner_page, settings};
use crate::ui::status::{
    fmt_bytes, fmt_latency, fmt_relative, fmt_thousands, mode_name, mode_short, status_line,
    status_pill,
};
use crate::ui::theme::{self, mix, with_alpha, Face, Palette};
use crate::ui::widgets::{
    self, button, icon_button, pill, text, text_area, text_input, text_trunc, BtnKind, BtnSize, Tone,
};
use crate::LaunchOptions;

// ---------------------------------------------------------------------------
// Страницы
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Home,
    Rules,
    Apps,
    Scanner,
    Doctor,
    Settings,
}

impl Page {
    pub const ALL: [Page; 4] = [Page::Home, Page::Rules, Page::Doctor, Page::Settings];
    pub fn title(self) -> &'static str {
        match self {
            Page::Home => "Главная",
            Page::Rules => "Правила",
            Page::Apps => "Приложения и домены",
            Page::Scanner => "Автосканер",
            Page::Doctor => "Починка прокси",
            Page::Settings => "Настройки",
        }
    }
    pub fn subtitle(self) -> &'static str {
        match self {
            Page::Home => "Подключение и всё самое важное",
            Page::Rules => "Списки, домены, приложения и свои правила",
            Page::Apps => "Что пускать через VPN, а что напрямую",
            Page::Scanner => "Домены, которые не открываются напрямую",
            Page::Doctor => "Проверка и починка системного прокси",
            Page::Settings => "Внешний вид, подключение и параметры",
        }
    }
    pub fn icon(self) -> Icon {
        match self {
            Page::Home => Icon::Home,
            Page::Rules => Icon::ListChecks,
            Page::Apps => Icon::AppWindow,
            Page::Scanner => Icon::Radar,
            Page::Doctor => Icon::Wrench,
            Page::Settings => Icon::Settings,
        }
    }
    pub fn from_str(s: &str) -> Option<Page> {
        match s.trim().to_lowercase().as_str() {
            "home" | "главная" => Some(Page::Home),
            "rules" | "правила" => Some(Page::Rules),
            "apps" | "domains" | "приложения" => Some(Page::Rules),
            "scanner" | "сканер" => Some(Page::Rules),
            "doctor" | "починка" => Some(Page::Doctor),
            "settings" | "настройки" => Some(Page::Settings),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Вспомогательные типы состояния
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BusyKey {
    Connect,
    ScannerToggle,
    ScannerCheck,
    ScannerApply,
    RefreshSub(String),
    TestProfile(String),
    Delete,
    ImportModal,
    RuleToggle(String),
    Doctor,
    Elevate,
    ImportFile,
    UpdateForkop,
    LocalList,
    Backup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Success,
    Info,
    Warning,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastAction {
    OpenLogs,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub title: String,
    pub message: String,
    pub action: Option<ToastAction>,
    pub created: Instant,
    pub duration: f32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportOrigin {
    ShareModal,
    SubscriptionModal,
    RefreshSub(String),
}

pub enum BgMsg {
    Done {
        result: Result<(), String>,
        busy: Option<BusyKey>,
        ok_title: Option<&'static str>,
        ok_msg: Option<String>,
        err_title: &'static str,
    },
    Imported {
        result: Result<ImportAddResult, String>,
        origin: ImportOrigin,
        err_title: &'static str,
    },
    Tested {
        result: ProfileTestResult,
        name: String,
    },
    Doctor {
        result: Result<DoctorReport, String>,
        fix: bool,
    },
    Settings {
        result: Result<(), String>,
    },
    Logs {
        result: Result<Vec<String>, String>,
    },
    AutoConnect {
        result: Result<(), String>,
    },
    Relaunch {
        result: Result<(), String>,
    },
    ScannerChecked {
        result: Result<(usize, usize), String>,
    },
    ScannerApplied {
        result: Result<String, String>,
    },
    ForkopUpdated {
        result: Result<String, String>,
    },
    LocalListSaved {
        result: Result<String, String>,
    },
    BackupDone {
        result: Result<String, String>,
        imported: bool,
    },
    Restart {
        result: Result<(), String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmAction {
    DeleteProfile { id: String, name: String },
    DeleteSubscription { id: String, name: String },
    RemoveRuleSet { id: String, name: String },
    RemoveDomainRule { id: String, value: String },
    RemoveAppRule { id: String, name: String },
    ClearScannerAuto,
    ElevateForTun,
    ExitApp,
}

pub enum Modal {
    None,
    ShareLink { text: String, error: Option<String>, busy: bool },
    Subscription { url: String, name: String, error: Option<String>, busy: bool },
    ProfilePicker,
    ProcessPicker,
    Restarting {
        message: String,
    },
    Confirm {
        title: String,
        message: String,
        confirm_label: String,
        danger: bool,
        busy: bool,
        action: ConfirmAction,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HomeTab {
    Profiles,
    Subscriptions,
}

pub struct HomeUi {
    pub tab: HomeTab,
}

pub struct RulesUi {
    pub search: String,
    pub creating: bool,
    pub name: String,
    pub entries: String,
    pub error: Option<String>,
}

impl Default for RulesUi {
    fn default() -> Self {
        Self {
            search: String::new(),
            creating: false,
            name: String::new(),
            entries: String::new(),
            error: None,
        }
    }
}

pub struct AppsUi {
    pub domain_kind: DomainKind,
    pub domain_text: String,
    pub domain_error: Option<String>,
    pub app_text: String,
    pub app_error: Option<String>,
    pub show_processes: bool,
    pub process_filter: String,
    pub processes: Vec<AppCandidate>,
}

pub struct ScannerUi {
    pub threshold_text: String,
    pub threshold_error: Option<String>,
    pub threshold_focused: bool,
}

pub struct DoctorUi {
    pub running: Option<(bool, Instant)>,
    pub log_open: bool,
}

pub struct SettingsUi {
    pub advanced_open: bool,
    pub mixed_text: String,
    pub clash_text: String,
    pub mtu_text: String,
    pub dns_text: String,
    pub errors: [Option<String>; 4],
    pub focused: [bool; 4],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SaveState {
    Idle,
    Saving,
    Saved(Instant),
    Error,
}

pub struct LogsState {
    pub open: bool,
    pub loading: bool,
    pub lines: Option<Vec<String>>,
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Приложение
// ---------------------------------------------------------------------------

pub struct App {
    pub state: Arc<AppState>,
    pub snapshot: AppSnapshot,
    pub page: Page,
    pub is_dark: bool,
    applied_dark: Option<bool>,
    pub qa_theme: Option<bool>,
    system_dark: bool,
    last_system_check: Instant,
    last_snapshot: Instant,
    pub tx: Sender<BgMsg>,
    pub rx: Receiver<BgMsg>,
    pub tray_rx: Receiver<TrayCommand>,
    pub tray_state: Option<(tray_icon::TrayIcon, TrayModel)>,
    pub busy: Vec<BusyKey>,
    pub toasts: Vec<Toast>,
    toast_seq: u64,
    pub modal: Modal,
    pub logs: LogsState,
    pub window_visible: bool,
    pub allow_close: bool,
    quit_started: bool,
    pub logo: Option<TextureHandle>,
    pub settings_draft: Option<Settings>,
    settings_busy: bool,
    pub save_state: SaveState,
    pub settings_error: Option<String>,
    pub home: HomeUi,
    pub rules_ui: RulesUi,
    pub apps: AppsUi,
    pub scanner: ScannerUi,
    pub doctor_ui: DoctorUi,
    pub settings_ui: SettingsUi,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        state: Arc<AppState>,
        opts: LaunchOptions,
        start_hidden: bool,
    ) -> Self {
        let ctx = cc.egui_ctx.clone();
        theme::setup_fonts(&ctx);
        let snapshot = state.snapshot();
        let (tx, rx) = channel();
        let (tray_tx, tray_rx) = channel();
        let logo = load_logo(&ctx);
        let page = opts.qa_page.and_then(Page::from_str).unwrap_or(Page::Home);
        let qa_theme = opts.qa_theme;
        let connect_on_start = opts.connect_on_start;
        let settings = snapshot.settings.clone();
        let system_dark = theme::read_system_dark();
        let mut app = Self {
            state: state.clone(),
            snapshot,
            page,
            is_dark: true,
            applied_dark: None,
            qa_theme,
            system_dark,
            last_system_check: Instant::now(),
            last_snapshot: Instant::now(),
            tx,
            rx,
            tray_rx,
            tray_state: None,
            busy: Vec::new(),
            toasts: Vec::new(),
            toast_seq: 0,
            modal: Modal::None,
            logs: LogsState { open: false, loading: false, lines: None, error: None },
            window_visible: !start_hidden,
            allow_close: false,
            quit_started: false,
            logo,
            settings_draft: None,
            settings_busy: false,
            save_state: SaveState::Idle,
            settings_error: None,
            home: HomeUi { tab: HomeTab::Profiles },
            rules_ui: RulesUi::default(),
            apps: AppsUi {
                domain_kind: DomainKind::Domain,
                domain_text: String::new(),
                domain_error: None,
                app_text: String::new(),
                app_error: None,
                show_processes: false,
                process_filter: String::new(),
                processes: Vec::new(),
            },
            scanner: ScannerUi {
                threshold_text: settings.scanner_error_threshold.to_string(),
                threshold_error: None,
                threshold_focused: false,
            },
            doctor_ui: DoctorUi { running: None, log_open: false },
            settings_ui: SettingsUi {
                advanced_open: false,
                mixed_text: settings.mixed_port.to_string(),
                clash_text: settings.clash_port.to_string(),
                mtu_text: settings.mtu.to_string(),
                dns_text: settings.dns_server.clone(),
                errors: [None, None, None, None],
                focused: [false; 4],
            },
        };
        app.update_theme(&ctx);

        // Трей
        let model = TrayModel::from_snapshot(&app.snapshot);
        app.tray_state = tray::create_tray(&ctx, tray_tx, &model);

        // Фоновый монитор статистики и живости ядер.
        {
            let st = state.clone();
            let ctx2 = ctx.clone();
            let _ = std::thread::Builder::new().name("shelby-monitor".into()).spawn(move || loop {
                std::thread::sleep(Duration::from_millis(1000));
                st.monitor_tick();
                ctx2.request_repaint();
            });
        }
        // Фоновое определение страны сервера (ipwho.is / country.is).
        {
            let st = state.clone();
            let ctx2 = ctx.clone();
            let _ = std::thread::Builder::new().name("shelby-geo".into()).spawn(move || {
                let mut next_attempt: std::collections::HashMap<String, Instant> = std::collections::HashMap::new();
                let mut last_exit_attempt: Option<Instant> = None;
                loop {
                    std::thread::sleep(Duration::from_secs(4));
                    let mut changed = false;
                    for id in st.profiles_without_country() {
                        let due = next_attempt
                            .get(&id)
                            .map(|t| t.elapsed() >= Duration::from_secs(60))
                            .unwrap_or(true);
                        if !due {
                            continue;
                        }
                        next_attempt.insert(id.clone(), Instant::now());
                        if st.lookup_profile_country_blocking(&id) {
                            next_attempt.remove(&id);
                            changed = true;
                        }
                    }
                    if st.exit_country_needed() {
                        let due = last_exit_attempt
                            .map(|t| t.elapsed() >= Duration::from_secs(15))
                            .unwrap_or(true);
                        if due {
                            last_exit_attempt = Some(Instant::now());
                            if st.lookup_exit_country_blocking() {
                                changed = true;
                            }
                        }
                    } else {
                        last_exit_attempt = None;
                    }
                    if changed {
                        ctx2.request_repaint();
                    }
                }
            });
        }
        // Встроенный помощник Discord (голос через локальный SOCKS без TUN).
        {
            let st = state.clone();
            let ctx2 = ctx.clone();
            let _ = std::thread::Builder::new().name("shelby-discord-helper".into()).spawn(move || {
                if let Err(e) = st.apply_discord_helper_blocking() {
                    st.log("warn", &format!("Помощник Discord: {e}"));
                }
                ctx2.request_repaint();
            });
        }
        // Автоподключение.
        if settings.auto_connect || connect_on_start {
            let has_profile = { state.lock_inner().active_profile().is_some() };
            if has_profile {
                app.set_busy(BusyKey::Connect);
                let st = state.clone();
                let tx = app.tx.clone();
                let ctx2 = ctx.clone();
                let _ = std::thread::Builder::new().name("shelby-autoconnect".into()).spawn(move || {
                    st.log("info", "Автоподключение при запуске приложения");
                    let result = st.connect_blocking();
                    if let Err(e) = &result {
                        let short: String = e.chars().take(300).collect();
                        st.log("warn", &format!("Автоподключение не удалось: {short}"));
                    }
                    let _ = tx.send(BgMsg::AutoConnect { result });
                    ctx2.request_repaint();
                });
            }
        }
        app
    }

    // ---- Тема и настройки -------------------------------------------------

    /// Настройки для сохранения (без QA-подмены темы).
    pub fn base_settings(&self) -> Settings {
        self.settings_draft.clone().unwrap_or_else(|| self.snapshot.settings.clone())
    }

    /// Отображаемые настройки (с оптимистичным черновиком и QA-темой).
    pub fn settings(&self) -> Settings {
        let mut s = self.base_settings();
        if let Some(dark) = self.qa_theme {
            s.theme = if dark { ThemeMode::Dark } else { ThemeMode::Light };
        }
        s
    }

    fn check_system_theme(&mut self) {
        if self.last_system_check.elapsed() >= Duration::from_secs(2) {
            self.last_system_check = Instant::now();
            let d = theme::read_system_dark();
            if d != self.system_dark {
                self.system_dark = d;
            }
        }
    }

    pub fn update_theme(&mut self, ctx: &Context) {
        let settings = self.settings();
        let dark = match self.qa_theme {
            Some(d) => d,
            None => match settings.theme {
                ThemeMode::Dark => true,
                ThemeMode::Light => false,
                ThemeMode::System => self.system_dark,
            },
        };
        self.is_dark = dark;
        if self.applied_dark != Some(dark) {
            theme::apply_style(ctx, dark);
            self.applied_dark = Some(dark);
        }
    }

    pub fn apply_settings(&mut self, ctx: &Context, new_settings: Settings) {
        if let Err(e) = new_settings.validate() {
            self.settings_error = Some(e.clone());
            self.save_state = SaveState::Error;
            self.toast(ToastKind::Warning, "Проверьте настройки", e, None);
            return;
        }
        // Включение TUN без прав администратора: не показываем сухую ошибку,
        // а сразу предлагаем перезапустить приложение от администратора.
        if new_settings.tun_enabled
            && !self.snapshot.settings.tun_enabled
            && !self.snapshot.is_admin
        {
            self.settings_draft = None;
            self.save_state = SaveState::Idle;
            self.prompt_elevate_for_tun();
            return;
        }
        self.settings_error = None;
        if new_settings.mode == RouteMode::Full && self.page == Page::Rules {
            self.page = Page::Home;
        }
        self.settings_draft = Some(new_settings);
        self.update_theme(ctx);
        if !self.settings_busy {
            self.start_settings_save(ctx);
        }
    }

    fn start_settings_save(&mut self, ctx: &Context) {
        let Some(target) = self.settings_draft.clone() else { return; };
        if target == self.snapshot.settings {
            self.settings_draft = None;
            self.save_state = SaveState::Saved(Instant::now());
            return;
        }
        self.settings_busy = true;
        self.save_state = SaveState::Saving;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-settings".into()).spawn(move || {
            let result = state.update_settings(target);
            let _ = tx.send(BgMsg::Settings { result });
            ctx2.request_repaint();
        });
    }

    pub fn set_theme_mode(&mut self, ctx: &Context, mode: ThemeMode) {
        self.qa_theme = None;
        let mut s = self.base_settings();
        s.theme = mode;
        self.update_theme(ctx);
        self.apply_settings(ctx, s);
    }

    pub fn toggle_theme(&mut self, ctx: &Context) {
        let next_dark = !self.is_dark;
        self.qa_theme = None;
        let mut s = self.base_settings();
        s.theme = if next_dark { ThemeMode::Dark } else { ThemeMode::Light };
        self.update_theme(ctx);
        self.apply_settings(ctx, s);
    }

    // ---- Снимок, трей, шина ------------------------------------------------

    pub fn refresh(&mut self, ctx: &Context) {
        self.snapshot = self.state.snapshot();
        self.last_snapshot = Instant::now();
        self.update_theme(ctx);
        self.refresh_tray();
    }

    fn refresh_tray(&mut self) {
        let model = TrayModel::from_snapshot(&self.snapshot);
        if let Some((tray, last)) = &mut self.tray_state {
            if *last != model {
                tray.set_menu(Some(Box::new(tray::build_menu(&model))));
                *last = model;
            }
        }
    }

    pub fn is_busy(&self, key: &BusyKey) -> bool {
        self.busy.iter().any(|k| k == key)
    }

    pub fn set_busy(&mut self, key: BusyKey) {
        if !self.busy.contains(&key) {
            self.busy.push(key);
        }
    }

    pub fn clear_busy(&mut self, key: &BusyKey) {
        self.busy.retain(|k| k != key);
    }

    pub fn toast(&mut self, kind: ToastKind, title: impl Into<String>, message: impl Into<String>, action: Option<ToastAction>) {
        let title = title.into();
        let message = message.into();
        self.toast_seq += 1;
        let duration = match kind {
            ToastKind::Success => 4.2,
            ToastKind::Info => 5.0,
            ToastKind::Warning => 6.5,
            ToastKind::Error => 9.0,
        };
        self.toasts.push(Toast {
            id: self.toast_seq,
            kind,
            title,
            message,
            action,
            created: Instant::now(),
            duration,
        });
        if self.toasts.len() > 4 {
            let extra = self.toasts.len() - 4;
            self.toasts.drain(0..extra);
        }
    }

    pub fn toast_error(&mut self, title: impl Into<String>, message: impl Into<String>) {
        self.toast(ToastKind::Error, title, message, Some(ToastAction::OpenLogs));
    }

    pub fn spawn_done<F>(
        &mut self,
        ctx: &Context,
        busy: Option<BusyKey>,
        err_title: &'static str,
        ok_title: Option<&'static str>,
        ok_msg: Option<String>,
        op: F,
    ) where
        F: FnOnce(&Arc<AppState>) -> Result<(), String> + Send + 'static,
    {
        if let Some(k) = &busy {
            if self.is_busy(k) {
                return;
            }
            self.set_busy(k.clone());
        }
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-op".into()).spawn(move || {
            let result = op(&state);
            let _ = tx.send(BgMsg::Done { result, busy, ok_title, ok_msg, err_title });
            ctx2.request_repaint();
        });
    }

    pub fn spawn_import<F>(&mut self, ctx: &Context, origin: ImportOrigin, err_title: &'static str, op: F)
    where
        F: FnOnce(&Arc<AppState>) -> Result<ImportAddResult, String> + Send + 'static,
    {
        let busy = match &origin {
            ImportOrigin::RefreshSub(id) => BusyKey::RefreshSub(id.clone()),
            _ => BusyKey::ImportModal,
        };
        if self.is_busy(&busy) {
            return;
        }
        self.set_busy(busy);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-import".into()).spawn(move || {
            let result = op(&state);
            let _ = tx.send(BgMsg::Imported { result, origin, err_title });
            ctx2.request_repaint();
        });
    }

    fn pump(&mut self, ctx: &Context) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle_bg(ctx, msg);
        }
        while let Ok(cmd) = self.tray_rx.try_recv() {
            self.handle_tray(ctx, cmd);
        }
        self.check_system_theme();
        let visual_busy = !self.busy.is_empty()
            || self.settings_busy
            || matches!(self.modal, Modal::Restarting { .. })
            || matches!(
                self.snapshot.status.phase,
                CorePhase::Starting | CorePhase::Stopping
            );
        let refresh_ms = if visual_busy { 150 } else { 450 };
        if self.last_snapshot.elapsed() >= Duration::from_millis(refresh_ms) {
            self.refresh(ctx);
        }
        self.update_theme(ctx);
        self.toasts.retain(|t| t.created.elapsed().as_secs_f32() < t.duration);
        if let SaveState::Saved(t) = self.save_state {
            if t.elapsed() > Duration::from_secs_f32(2.2) {
                self.save_state = SaveState::Idle;
            }
        }
        let fast = !self.toasts.is_empty() || self.doctor_ui.running.is_some() || visual_busy;
        ctx.request_repaint_after(Duration::from_millis(if fast { 16 } else { 450 }));
    }

    fn handle_bg(&mut self, ctx: &Context, msg: BgMsg) {
        match msg {
            BgMsg::Done { result, busy, ok_title, ok_msg, err_title } => {
                if let Some(k) = &busy {
                    self.clear_busy(k);
                }
                match result {
                    Ok(()) => {
                        if matches!(self.modal, Modal::Confirm { .. }) {
                            self.modal = Modal::None;
                        }
                        self.refresh(ctx);
                        if let Some(m) = ok_msg {
                            self.toast(ToastKind::Success, ok_title.unwrap_or("Готово"), m, None);
                        }
                    }
                    Err(e) => {
                        if let Modal::Confirm { busy, .. } = &mut self.modal {
                            *busy = false;
                        }
                        self.refresh(ctx);
                        self.toast_error(err_title, e);
                    }
                }
            }
            BgMsg::Imported { result, origin, err_title } => {
                match &origin {
                    ImportOrigin::RefreshSub(id) => self.clear_busy(&BusyKey::RefreshSub(id.clone())),
                    _ => {
                        self.clear_busy(&BusyKey::ImportModal);
                        if let Modal::ShareLink { busy, .. } | Modal::Subscription { busy, .. } = &mut self.modal {
                            *busy = false;
                        }
                    }
                }
                let modal_open = match &origin {
                    ImportOrigin::ShareModal => matches!(self.modal, Modal::ShareLink { .. }),
                    ImportOrigin::SubscriptionModal => matches!(self.modal, Modal::Subscription { .. }),
                    ImportOrigin::RefreshSub(_) => false,
                };
                match result {
                    Ok(res) => {
                        self.refresh(ctx);
                        if res.imported > 0 {
                            let (title, msg) = match &origin {
                                ImportOrigin::RefreshSub(_) => ("Подписка обновлена".to_string(), format!("Добавлено профилей: {}", res.imported)),
                                ImportOrigin::ShareModal => ("Профили добавлены".to_string(), format!("Добавлено профилей: {}", res.imported)),
                                ImportOrigin::SubscriptionModal => ("Подписка добавлена".to_string(), format!("Добавлено профилей: {}", res.imported)),
                            };
                            self.toast(ToastKind::Success, title, msg, None);
                            if modal_open {
                                self.modal = Modal::None;
                            }
                            if res.failed > 0 {
                                let first = res.errors.first().cloned().unwrap_or_default();
                                let more = if res.failed > 1 { format!(" И ещё {}.", res.failed - 1) } else { String::new() };
                                self.toast(ToastKind::Warning, "Не все строки распознаны", format!("{first}{more}"), None);
                            }
                        } else if res.failed == 0 {
                            if matches!(origin, ImportOrigin::RefreshSub(_)) {
                                self.toast(ToastKind::Success, "Подписка обновлена", "Список профилей актуален.", None);
                            }
                            if modal_open {
                                self.modal = Modal::None;
                            }
                        } else {
                            let msg = res.errors.first().cloned().unwrap_or_else(|| "Не удалось разобрать ни одной строки. Проверьте формат.".to_string());
                            if modal_open {
                                match &mut self.modal {
                                    Modal::ShareLink { error, .. } | Modal::Subscription { error, .. } => *error = Some(msg),
                                    _ => {}
                                }
                            } else if matches!(origin, ImportOrigin::RefreshSub(_)) {
                                self.toast(ToastKind::Warning, "Подписка не обновлена", msg, None);
                            }
                        }
                    }
                    Err(e) => {
                        if modal_open {
                            match &mut self.modal {
                                Modal::ShareLink { error, .. } | Modal::Subscription { error, .. } => *error = Some(e),
                                _ => {}
                            }
                        } else {
                            self.restore_import_busy(&origin);
                            self.toast_error(err_title, e);
                        }
                        self.refresh(ctx);
                    }
                }
            }
            BgMsg::Tested { result, name } => {
                if let Some(id) = self.snapshot.profiles.iter().find(|p| p.id == result.id).map(|p| p.id.clone()) {
                    let _ = id;
                }
                self.clear_busy(&BusyKey::TestProfile(result.id.clone()));
                self.refresh(ctx);
                if result.ok {
                    let lat = result.latency_ms.unwrap_or(0);
                    self.toast(ToastKind::Success, "Профиль доступен", format!("«{name}» отвечает за {} мс", fmt_thousands(lat)), None);
                } else {
                    self.toast(
                        ToastKind::Warning,
                        "Профиль не отвечает",
                        result.error.unwrap_or_else(|| "Сервер не ответил.".to_string()),
                        None,
                    );
                }
            }
            BgMsg::Doctor { result, fix } => {
                self.clear_busy(&BusyKey::Doctor);
                self.doctor_ui.running = None;
                self.refresh(ctx);
                match result {
                    Ok(report) => match report.verdict {
                        DoctorVerdict::Fixed => self.toast(ToastKind::Success, "Мастер починки", "Проблема исправлена, проверка через прокси прошла.", None),
                        DoctorVerdict::Ok => self.toast(ToastKind::Success, "Мастер починки", "Всё работает, исправлять нечего.", None),
                        DoctorVerdict::Partial => self.toast(ToastKind::Warning, "Проверка прошла не полностью", report.summary.clone(), None),
                        DoctorVerdict::Failed => self.toast(ToastKind::Error, "Починить не удалось", report.summary.clone(), Some(ToastAction::OpenLogs)),
                        DoctorVerdict::Diagnosed => self.toast(
                            ToastKind::Info,
                            if fix { "Диагностика завершена" } else { "Диагностика завершена" },
                            report.summary.clone(),
                            None,
                        ),
                    },
                    Err(e) => self.toast_error("Мастер починки не смог завершить проверку", e),
                }
            }
            BgMsg::Settings { result } => {
                self.settings_busy = false;
                match result {
                    Ok(()) => {
                        self.refresh(ctx);
                        if let Some(draft) = self.settings_draft.clone() {
                            if draft != self.snapshot.settings {
                                self.start_settings_save(ctx);
                            } else {
                                self.settings_draft = None;
                                self.save_state = SaveState::Saved(Instant::now());
                            }
                        } else {
                            self.save_state = SaveState::Saved(Instant::now());
                        }
                    }
                    Err(e) => {
                        self.settings_draft = None;
                        self.settings_error = Some(e.clone());
                        self.save_state = SaveState::Error;
                        self.refresh(ctx);
                        self.toast_error("Не удалось сохранить настройки", e);
                    }
                }
            }
            BgMsg::Logs { result } => {
                self.logs.loading = false;
                match result {
                    Ok(lines) => {
                        self.logs.lines = Some(lines);
                        self.logs.error = None;
                    }
                    Err(e) => {
                        self.logs.error = Some(e);
                    }
                }
            }
            BgMsg::AutoConnect { result } => {
                self.clear_busy(&BusyKey::Connect);
                self.refresh(ctx);
                if let Err(e) = result {
                    self.toast(ToastKind::Warning, "Автоподключение не удалось", e, None);
                }
            }
            BgMsg::Relaunch { result } => {
                self.clear_busy(&BusyKey::Elevate);
                match result {
                    Ok(()) => self.request_quit(ctx),
                    Err(e) => {
                        if matches!(self.modal, Modal::Restarting { .. }) {
                            self.modal = Modal::None;
                        }
                        self.toast_error("Не удалось перезапустить от администратора", e);
                    }
                }
            }
            BgMsg::Restart { result } => {
                match result {
                    Ok(()) => self.request_quit(ctx),
                    Err(e) => {
                        if matches!(self.modal, Modal::Restarting { .. }) {
                            self.modal = Modal::None;
                        }
                        self.toast_error("Не удалось перезапустить ShelbyThrone", e);
                    }
                }
            }
            BgMsg::ScannerChecked { result } => {
                self.clear_busy(&BusyKey::ScannerCheck);
                self.refresh(ctx);
                match result {
                    Ok((checked, problems)) => {
                        if problems == 0 {
                            self.toast(
                                ToastKind::Info,
                                "Проверка завершена",
                                format!(
                                    "Проверено целей: {checked}. Проблемных не найдено — все проверенные сайты и сервисы открываются напрямую."
                                ),
                                None,
                            );
                        } else {
                            self.toast(
                                ToastKind::Success,
                                "Проблемные цели найдены",
                                format!(
                                    "Проверено целей: {checked}, проблемных: {problems}. Нажмите «Добавить всё в VPN», чтобы применить их одним действием."
                                ),
                                None,
                            );
                        }
                    }
                    Err(e) => self.toast_error("Не удалось выполнить проверку", e),
                }
            }
            BgMsg::ScannerApplied { result } => {
                self.clear_busy(&BusyKey::ScannerApply);
                self.refresh(ctx);
                match result {
                    Ok(msg) => self.toast(ToastKind::Success, "Готово", msg, None),
                    Err(e) => self.toast_error("Не удалось добавить находки в VPN", e),
                }
            }
            BgMsg::ForkopUpdated { result } => {
                self.clear_busy(&BusyKey::UpdateForkop);
                self.refresh(ctx);
                match result {
                    Ok(msg) => self.toast(ToastKind::Success, "Списки обновлены", msg, None),
                    Err(e) => self.toast_error("Не удалось обновить глобальные списки", e),
                }
            }
            BgMsg::LocalListSaved { result } => {
                self.clear_busy(&BusyKey::LocalList);
                self.refresh(ctx);
                match result {
                    Ok(msg) => {
                        self.rules_ui.creating = false;
                        self.rules_ui.name.clear();
                        self.rules_ui.entries.clear();
                        self.rules_ui.error = None;
                        self.toast(ToastKind::Success, "Локальный список создан", msg, None);
                    }
                    Err(e) => {
                        self.rules_ui.error = Some(e.clone());
                        self.toast_error("Не удалось создать список", e);
                    }
                }
            }
            BgMsg::BackupDone { result, imported } => {
                self.clear_busy(&BusyKey::Backup);
                self.refresh(ctx);
                if imported && result.is_ok() {
                    self.settings_draft = None;
                    self.update_theme(ctx);
                }
                match result {
                    Ok(msg) => self.toast(
                        ToastKind::Success,
                        if imported { "Настройки импортированы" } else { "Резервная копия сохранена" },
                        msg,
                        None,
                    ),
                    Err(e) => self.toast_error(
                        if imported { "Не удалось импортировать настройки" } else { "Не удалось сохранить резервную копию" },
                        e,
                    ),
                }
            }
        }
    }

    fn restore_import_busy(&mut self, origin: &ImportOrigin) {
        match origin {
            ImportOrigin::RefreshSub(id) => self.clear_busy(&BusyKey::RefreshSub(id.clone())),
            _ => self.clear_busy(&BusyKey::ImportModal),
        }
    }

    // ---- Действия ----------------------------------------------------------

    pub fn toggle_connection(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::Connect) {
            return;
        }
        let phase = self.snapshot.status.phase;
        if matches!(phase, CorePhase::Starting | CorePhase::Stopping) {
            return;
        }
        let running = matches!(phase, CorePhase::Running);
        if !running && self.snapshot.active_profile_id.is_none() {
            if self.snapshot.profiles.is_empty() {
                self.modal = Modal::Subscription { url: String::new(), name: String::new(), error: None, busy: false };
            } else {
                self.toast(ToastKind::Info, "Нужен профиль", "Сначала выберите профиль, через который подключаться.", None);
                self.modal = Modal::ProfilePicker;
            }
            return;
        }
        if !running && self.snapshot.settings.tun_enabled && !self.snapshot.is_admin {
            self.prompt_elevate_for_tun();
            return;
        }
        self.set_busy(BusyKey::Connect);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let ok_msg = if running {
            "Отключено. Системный прокси возвращён в исходное состояние.".to_string()
        } else {
            let mode = self.snapshot.settings.mode;
            if mode == RouteMode::Direct {
                "Ядро запущено. В режиме «Всё напрямую» трафик идёт мимо VPN.".to_string()
            } else {
                let name = self
                    .snapshot
                    .profiles
                    .iter()
                    .find(|p| Some(&p.id) == self.snapshot.active_profile_id.as_ref())
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                if name.is_empty() { "Подключено".to_string() } else { format!("Подключено · {name}") }
            }
        };
        let err_title = if running { "Не удалось отключиться" } else { "Не удалось подключиться" };
        let _ = std::thread::Builder::new().name("shelby-connect".into()).spawn(move || {
            let result = if running { state.disconnect_blocking() } else { state.connect_blocking() };
            let _ = tx.send(BgMsg::Done {
                result,
                busy: Some(BusyKey::Connect),
                ok_title: Some("Готово"),
                ok_msg: Some(ok_msg),
                err_title,
            });
            ctx2.request_repaint();
        });
    }

    pub fn set_active_profile(&mut self, ctx: &Context, id: Option<String>) {
        if id.as_deref() == self.snapshot.active_profile_id.as_deref() {
            return;
        }
        let target = id.clone();
        self.spawn_done(ctx, None, "Не удалось выбрать профиль", None, None, move |st| st.set_active_profile_blocking(target.clone()));
    }

    pub fn test_profile(&mut self, ctx: &Context, id: String, name: String) {
        let key = BusyKey::TestProfile(id.clone());
        if self.is_busy(&key) {
            return;
        }
        self.set_busy(key);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-test".into()).spawn(move || {
            let result = state.test_profile_blocking(&id);
            let _ = tx.send(BgMsg::Tested { result, name });
            ctx2.request_repaint();
        });
    }

    pub fn refresh_subscription(&mut self, ctx: &Context, id: String) {
        self.spawn_import(ctx, ImportOrigin::RefreshSub(id.clone()), "Не удалось обновить подписку", move |st| st.refresh_subscription_blocking(&id));
    }

    pub fn set_rule_enabled(&mut self, ctx: &Context, id: String, enabled: bool) {
        let key = BusyKey::RuleToggle(id.clone());
        if self.is_busy(&key) {
            return;
        }
        self.spawn_done(ctx, Some(key), "Не удалось изменить список", None, None, move |st| st.set_rule_set_enabled_blocking(&id, enabled));
    }

    pub fn remove_rule_set_dialog(&mut self, ctx: &Context, id: String, name: String) {
        let pretty = crate::ui::status::soft_rule_name(&name);
        self.modal = Modal::Confirm {
            title: "Удалить список?".to_string(),
            message: format!("Импортированный список «{pretty}» будет удалён из ShelbyThrone. Если он включён, его трафик перестанет идти через VPN."),
            confirm_label: "Удалить".to_string(),
            danger: true,
            busy: false,
            action: ConfirmAction::RemoveRuleSet { id, name },
        };
        let _ = ctx;
    }

    pub fn import_rule_set_dialog(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::ImportFile) {
            return;
        }
        let picked = rfd::FileDialog::new()
            .set_title("Импортировать список правил")
            .add_filter("Списки правил (.srs, .json)", &["srs", "json"])
            .pick_file();
        let Some(path) = picked else { return; };
        let display = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string_lossy().to_string());
        let path_str = path.to_string_lossy().to_string();
        self.spawn_done(
            ctx,
            Some(BusyKey::ImportFile),
            "Не удалось импортировать список",
            Some("Готово"),
            Some(format!("Список «{display}» добавлен")),
            move |st| st.import_rule_set_blocking(&path_str),
        );
    }

    pub fn add_domain(&mut self, ctx: &Context, value: String, kind: Option<&'static str>) {
        let display = value.clone();
        self.spawn_done(
            ctx,
            None,
            "Не удалось добавить правило",
            Some("Готово"),
            Some(format!("Правило «{display}» добавлено")),
            move |st| st.add_domain_rule_blocking(&value, kind),
        );
    }

    pub fn remove_domain_rule_dialog(&mut self, ctx: &Context, id: String, value: String) {
        self.modal = Modal::Confirm {
            title: "Удалить правило?".to_string(),
            message: format!("Правило «{value}» будет удалено из списка и перестанет влиять на маршрутизацию."),
            confirm_label: "Удалить".to_string(),
            danger: true,
            busy: false,
            action: ConfirmAction::RemoveDomainRule { id, value },
        };
        let _ = ctx;
    }

    pub fn choose_apps_dialog(&mut self, ctx: &Context) {
        let picked = rfd::FileDialog::new()
            .set_title("Выберите приложения")
            .add_filter("Приложения (.exe)", &["exe"])
            .pick_files();
        let Some(files) = picked else { return; };
        if files.is_empty() {
            return;
        }
        let candidates: Vec<AppCandidate> = files
            .into_iter()
            .map(|p| AppCandidate {
                process_name: p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                path: Some(p.to_string_lossy().to_string()),
            })
            .collect();
        let count = candidates.len();
        self.spawn_done(
            ctx,
            None,
            "Не удалось добавить приложения",
            Some("Готово"),
            Some(format!("Выбрано приложений: {count}")),
            move |st| st.add_app_rules_blocking(candidates),
        );
    }

    pub fn add_app_by_name(&mut self, ctx: &Context, name: String) {
        let candidate = AppCandidate { process_name: name, path: None };
        self.spawn_done(
            ctx,
            None,
            "Не удалось добавить приложение",
            Some("Готово"),
            Some(format!("Приложение «{}» добавлено", candidate.process_name)),
            move |st| st.add_app_rules_blocking(vec![candidate]),
        );
    }

    /// «Диспетчер задач»: снимок запущенных процессов для выбора .exe без файлового диалога.
    pub fn refresh_processes(&mut self) {
        let mut processes: Vec<AppCandidate> = win::running_processes()
            .into_iter()
            .map(|(process_name, path)| AppCandidate { process_name, path })
            .collect();
        processes.sort_by(|a, b| {
            a.process_name
                .to_lowercase()
                .cmp(&b.process_name.to_lowercase())
        });
        self.apps.processes = processes;
        self.apps.show_processes = true;
        self.apps.process_filter.clear();
    }

    pub fn open_process_modal(&mut self) {
        self.refresh_processes();
        self.modal = Modal::ProcessPicker;
    }

    pub fn add_app_candidate(&mut self, ctx: &Context, candidate: AppCandidate) {
        let display = candidate.process_name.clone();
        self.spawn_done(
            ctx,
            None,
            "Не удалось добавить приложение",
            Some("Готово"),
            Some(format!("Приложение «{display}» добавлено")),
            move |st| st.add_app_rules_blocking(vec![candidate]),
        );
    }

    pub fn remove_app_rule_dialog(&mut self, ctx: &Context, id: String, name: String) {
        self.modal = Modal::Confirm {
            title: "Удалить приложение?".to_string(),
            message: format!("Правило для «{name}» будет удалено. Программа продолжит работать как обычно — просто перестанет учитываться при маршрутизации."),
            confirm_label: "Удалить".to_string(),
            danger: true,
            busy: false,
            action: ConfirmAction::RemoveAppRule { id, name },
        };
        let _ = ctx;
    }

    pub fn toggle_scanner(&mut self, ctx: &Context, enabled: bool) {
        let key = BusyKey::ScannerToggle;
        if self.is_busy(&key) {
            return;
        }
        let msg = if enabled { "Автосканер включён — следим за соединениями" } else { "Автосканер выключен — фоновый анализ остановлен" };
        self.spawn_done(
            ctx,
            Some(key),
            if enabled { "Не удалось включить автосканер" } else { "Не удалось выключить автосканер" },
            Some("Готово"),
            Some(msg.to_string()),
            move |st| st.set_scanner_enabled_blocking(enabled),
        );
    }

    pub fn scanner_check_now(&mut self, ctx: &Context) {
        let key = BusyKey::ScannerCheck;
        if self.is_busy(&key) {
            return;
        }
        self.set_busy(key);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-scan-check".into())
            .spawn(move || {
                let result = state.scanner_check_now_blocking();
                let _ = tx.send(BgMsg::ScannerChecked { result });
                ctx2.request_repaint();
            });
    }

    pub fn scanner_apply_findings(&mut self, ctx: &Context) {
        let key = BusyKey::ScannerApply;
        if self.is_busy(&key) {
            return;
        }
        self.set_busy(key);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-scan-apply".into())
            .spawn(move || {
                let result = state.scanner_apply_findings_blocking();
                let _ = tx.send(BgMsg::ScannerApplied { result });
                ctx2.request_repaint();
            });
    }

    pub fn update_forkop_lists(&mut self, ctx: &Context) {
        let key = BusyKey::UpdateForkop;
        if self.is_busy(&key) {
            return;
        }
        self.set_busy(key);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-forkop-update".into())
            .spawn(move || {
                let result = state.update_forkop_lists_blocking();
                let _ = tx.send(BgMsg::ForkopUpdated { result });
                ctx2.request_repaint();
            });
    }

    pub fn create_local_list(&mut self, ctx: &Context) {
        let key = BusyKey::LocalList;
        if self.is_busy(&key) {
            return;
        }
        let name = self.rules_ui.name.trim().to_string();
        let entries = self.rules_ui.entries.clone();
        if name.is_empty() {
            self.rules_ui.error = Some("Укажите название списка.".to_string());
            return;
        }
        if entries.trim().is_empty() {
            self.rules_ui.error = Some("Добавьте хотя бы один домен, IP-адрес или подсеть.".to_string());
            return;
        }
        self.rules_ui.error = None;
        self.set_busy(key);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-local-list".into())
            .spawn(move || {
                let result = state.create_local_list_blocking(&name, &entries);
                let _ = tx.send(BgMsg::LocalListSaved { result });
                ctx2.request_repaint();
            });
    }

    pub fn export_backup_dialog(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::Backup) {
            return;
        }
        let picked = rfd::FileDialog::new()
            .set_title("Сохранить резервную копию ShelbyThrone")
            .add_filter("Резервная копия ShelbyThrone", &["json"])
            .set_file_name("ShelbyThrone-backup.json")
            .save_file();
        let Some(path) = picked else { return };
        let path_str = path.to_string_lossy().to_string();
        self.set_busy(BusyKey::Backup);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-backup-export".into())
            .spawn(move || {
                let result = state.export_backup_blocking(&path_str);
                let _ = tx.send(BgMsg::BackupDone { result, imported: false });
                ctx2.request_repaint();
            });
    }

    pub fn import_backup_dialog(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::Backup) {
            return;
        }
        let picked = rfd::FileDialog::new()
            .set_title("Импортировать резервную копию ShelbyThrone")
            .add_filter("Резервная копия ShelbyThrone", &["json"])
            .pick_file();
        let Some(path) = picked else { return };
        let path_str = path.to_string_lossy().to_string();
        self.set_busy(BusyKey::Backup);
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-backup-import".into())
            .spawn(move || {
                let result = state.import_backup_blocking(&path_str);
                let _ = tx.send(BgMsg::BackupDone { result, imported: true });
                ctx2.request_repaint();
            });
    }

    pub fn clear_scanner_auto_dialog(&mut self, ctx: &Context) {
        let count = self.snapshot.domain_rules.iter().filter(|r| r.source == RuleSource::Scanner).count();
        let count_text = if count > 0 {
            format!(" ({count} {})", crate::ui::status::plural(count as u64, "правило", "правила", "правил"))
        } else {
            String::new()
        };
        self.modal = Modal::Confirm {
            title: "Очистить авто-список?".to_string(),
            message: format!(
                "Будут удалены правила, которые сканер добавил в прокси{count_text}, и сброшены отметки «добавлен в прокси» у находок. Ручные правила, домены, приложения и списки останутся на месте. Если VPN подключён, ядро перезапустится с обновлёнными правилами."
            ),
            confirm_label: "Очистить".to_string(),
            danger: true,
            busy: false,
            action: ConfirmAction::ClearScannerAuto,
        };
        let _ = ctx;
    }

    pub fn start_doctor(&mut self, ctx: &Context, fix: bool) {
        if self.doctor_ui.running.is_some() || self.is_busy(&BusyKey::Doctor) {
            return;
        }
        self.set_busy(BusyKey::Doctor);
        self.doctor_ui.running = Some((fix, Instant::now()));
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-doctor".into()).spawn(move || {
            state.log("info", &format!("Мастер починки: старт (apply_fix={fix})"));
            let report = doctor::run_doctor(&state, DoctorOptions { apply_fix: fix, allow_tun_fallback: fix });
            state.set_doctor_report(report.clone());
            let _ = tx.send(BgMsg::Doctor { result: Ok(report), fix });
            ctx2.request_repaint();
        });
    }

    /// Переключение способа подключения на главном экране: системный прокси или TUN.
    /// TUN требует прав администратора — при их отсутствии предлагаем перезапуск.
    pub fn choose_transport(&mut self, ctx: &Context, tun: bool) {
        if tun {
            if !self.snapshot.is_admin {
                self.prompt_elevate_for_tun();
                return;
            }
            if self.snapshot.settings.tun_enabled {
                return;
            }
            let mut s = self.base_settings();
            s.tun_enabled = true;
            s.system_proxy = true;
            self.apply_settings(ctx, s);
        } else {
            if !self.snapshot.settings.tun_enabled {
                return;
            }
            let mut s = self.base_settings();
            s.tun_enabled = false;
            s.system_proxy = true;
            self.apply_settings(ctx, s);
        }
    }

    pub fn prompt_elevate_for_tun(&mut self) {
        self.modal = Modal::Confirm {
            title: "Для TUN нужны права администратора".to_string(),
            message: "TUN создаёт виртуальный сетевой адаптер и требует запуска от имени администратора. Перезапустить ShelbyThrone сейчас? После перезапуска приложение сразу подключится в режиме TUN.".to_string(),
            confirm_label: "Перезапустить".to_string(),
            danger: false,
            busy: false,
            action: ConfirmAction::ElevateForTun,
        };
    }

    /// Сохранить выбранный TUN, перезапустить приложение от администратора и сразу подключиться.
    pub fn relaunch_elevated_for_tun(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::Elevate) {
            return;
        }
        self.set_busy(BusyKey::Elevate);
        self.modal = Modal::Restarting {
            message: "Нужны права администратора — перезапускаем ShelbyThrone…".to_string(),
        };
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-elevate".into()).spawn(move || {
            let mut s = state.current_settings();
            s.tun_enabled = true;
            s.system_proxy = true;
            let save = state.set_settings_raw(&s);
            state.shutdown();
            let result = match save {
                Err(e) => Err(e),
                Ok(()) => match std::env::current_exe() {
                    Ok(exe) => win::shell_execute_runas(&exe, "--connect"),
                    Err(e) => Err(format!("Не удалось определить путь к приложению: {e}")),
                },
            };
            if result.is_err() {
                // Пользователь отменил UAC или запуск не удался — возвращаем системный прокси,
                // чтобы приложение не осталось с неработающим TUN.
                let mut back = state.current_settings();
                back.tun_enabled = false;
                back.system_proxy = true;
                let _ = state.set_settings_raw(&back);
            }
            if result.is_ok() {
                std::thread::sleep(Duration::from_millis(800));
            }
            let _ = tx.send(BgMsg::Relaunch { result });
            ctx2.request_repaint();
        });
    }

    pub fn relaunch_elevated(&mut self, ctx: &Context) {
        if self.is_busy(&BusyKey::Elevate) {
            return;
        }
        self.set_busy(BusyKey::Elevate);
        self.modal = Modal::Restarting {
            message: "Перезапускаем ShelbyThrone от имени администратора…".to_string(),
        };
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-elevate".into()).spawn(move || {
            state.shutdown();
            let result = match std::env::current_exe() {
                Ok(exe) => win::shell_execute_runas(&exe, ""),
                Err(e) => Err(format!("Не удалось определить путь к приложению: {e}")),
            };
            if result.is_ok() {
                std::thread::sleep(Duration::from_millis(800));
            }
            let _ = tx.send(BgMsg::Relaunch { result });
            ctx2.request_repaint();
        });
    }

    /// Перезапуск из трея: сохраняет текущее состояние и, если VPN был включён,
    /// передаёт новому процессу `--connect`.
    pub fn restart_app(&mut self, ctx: &Context) {
        if matches!(self.modal, Modal::Restarting { .. }) {
            return;
        }
        let was_connected = matches!(
            self.snapshot.status.phase,
            CorePhase::Running | CorePhase::Starting
        );
        self.modal = Modal::Restarting {
            message: "Перезапускаем ShelbyThrone…".to_string(),
        };
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-restart".into()).spawn(move || {
            state.shutdown();
            let result = match std::env::current_exe() {
                Ok(exe) => {
                    let mut cmd = std::process::Command::new(exe);
                    if was_connected {
                        cmd.arg("--connect");
                    }
                    cmd.spawn()
                        .map(|_| ())
                        .map_err(|e| format!("Не удалось запустить новый процесс: {e}"))
                }
                Err(e) => Err(format!("Не удалось определить путь к приложению: {e}")),
            };
            if result.is_ok() {
                std::thread::sleep(Duration::from_millis(800));
            }
            let _ = tx.send(BgMsg::Restart { result });
            ctx2.request_repaint();
        });
    }

    pub fn open_data_folder(&mut self, ctx: &Context) {
        self.spawn_done(ctx, None, "Не удалось открыть папку данных", None, None, |st| {
            std::process::Command::new("explorer")
                .arg(&st.data_dir)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("Не удалось запустить Проводник: {e}"))
        });
    }

    pub fn open_share_modal(&mut self) {
        self.modal = Modal::ShareLink { text: String::new(), error: None, busy: false };
    }

    pub fn open_subscription_modal(&mut self) {
        self.modal = Modal::Subscription { url: String::new(), name: String::new(), error: None, busy: false };
    }

    pub fn open_profile_picker(&mut self) {
        self.modal = Modal::ProfilePicker;
    }

    pub fn open_logs(&mut self, ctx: &Context) {
        self.logs.open = true;
        self.reload_logs(ctx);
    }

    pub fn reload_logs(&mut self, ctx: &Context) {
        self.logs.loading = true;
        self.logs.error = None;
        if self.logs.lines.is_none() {
            // остаёмся в состоянии загрузки
        }
        let state = self.state.clone();
        let tx = self.tx.clone();
        let ctx2 = ctx.clone();
        let _ = std::thread::Builder::new().name("shelby-logs".into()).spawn(move || {
            let result = Ok(state.logs(300));
            let _ = tx.send(BgMsg::Logs { result });
            ctx2.request_repaint();
        });
    }

    pub fn close_logs(&mut self) {
        self.logs.open = false;
    }

    pub fn request_quit(&mut self, ctx: &Context) {
        if self.quit_started {
            return;
        }
        self.quit_started = true;
        self.allow_close = true;
        self.state.shutdown();
        self.tray_state = None;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    pub fn request_exit_dialog(&mut self) {
        self.modal = Modal::Confirm {
            title: "Выйти из ShelbyThrone?".to_string(),
            message: "Ядро будет остановлено, системный прокси восстановлен, значок в трее исчезнет. Чтобы свернуть приложение в трей, просто закройте окно крестиком.".to_string(),
            confirm_label: "Выйти".to_string(),
            danger: true,
            busy: false,
            action: ConfirmAction::ExitApp,
        };
    }

    // ---- Команды трея ------------------------------------------------------

    fn show_window(&mut self, ctx: &Context) {
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.window_visible = true;
    }

    fn hide_window(&mut self, ctx: &Context) {
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        self.window_visible = false;
    }

    fn handle_tray(&mut self, ctx: &Context, cmd: TrayCommand) {
        match cmd {
            TrayCommand::ToggleWindow => {
                let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
                if self.window_visible && focused {
                    self.hide_window(ctx);
                } else {
                    self.show_window(ctx);
                }
            }
            TrayCommand::ShowWindow => self.show_window(ctx),
            TrayCommand::ToggleConnection => self.toggle_connection(ctx),
            TrayCommand::SetMode(mode) => {
                let mut s = self.base_settings();
                if s.mode != mode {
                    s.mode = mode;
                    self.apply_settings(ctx, s);
                }
            }
            TrayCommand::SetProfile(id) => self.set_active_profile(ctx, Some(id)),
            TrayCommand::ToggleScanner => {
                let enabled = !self.snapshot.settings.scanner_enabled;
                self.toggle_scanner(ctx, enabled);
            }
            TrayCommand::Restart => self.restart_app(ctx),
            TrayCommand::Quit => self.request_quit(ctx),
        }
    }

    fn run_confirm(&mut self, ctx: &Context) {
        let action = match &self.modal {
            Modal::Confirm { action, busy: false, .. } => action.clone(),
            _ => return,
        };
        if let Modal::Confirm { busy, .. } = &mut self.modal {
            *busy = true;
        }
        match action {
            ConfirmAction::DeleteProfile { id, .. } => {
                self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось удалить профиль", Some("Готово"), Some("Профиль удалён".to_string()), move |st| st.delete_profile_blocking(&id));
            }
            ConfirmAction::DeleteSubscription { id, .. } => {
                self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось удалить подписку", Some("Готово"), Some("Подписка удалена".to_string()), move |st| st.delete_subscription_blocking(&id));
            }
            ConfirmAction::RemoveRuleSet { id, .. } => {
                self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось удалить список", Some("Готово"), Some("Список удалён".to_string()), move |st| st.remove_rule_set_blocking(&id));
            }
            ConfirmAction::RemoveDomainRule { id, .. } => {
                self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось удалить правило", Some("Готово"), Some("Правило удалено".to_string()), move |st| st.remove_domain_rule_blocking(&id));
            }
            ConfirmAction::RemoveAppRule { id, .. } => {
                self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось удалить приложение", Some("Готово"), Some("Правило удалено".to_string()), move |st| st.remove_app_rule_blocking(&id));
            }
        ConfirmAction::ClearScannerAuto => {
            self.spawn_done(ctx, Some(BusyKey::Delete), "Не удалось очистить авто-список", Some("Готово"), Some("Авто-список очищен".to_string()), move |st| st.clear_scanner_auto_blocking());
        }
        ConfirmAction::ElevateForTun => {
            self.modal = Modal::None;
            self.relaunch_elevated_for_tun(ctx);
        }
        ConfirmAction::ExitApp => {
                self.modal = Modal::None;
                self.request_quit(ctx);
            }
        }
    }

    // ---- Отрисовка ---------------------------------------------------------

    fn show_sidebar(&mut self, ui: &mut Ui, pal: &Palette, collapsed: bool) {
        let full = ui.max_rect();
        let width = full.width();
        let height = full.height();
        widgets::gradient_rrect(ui.painter(), full, 0.0, pal.sidebar_top, pal.sidebar_bottom);
        ui.painter().vline(full.right() - 0.5, full.y_range(), Stroke::new(1.0, pal.border));

        // Бренд
        let logo_x = if collapsed { full.left() + (width - 40.0) / 2.0 } else { full.left() + 20.0 };
        let logo_rect = Rect::from_min_size(pos2(logo_x, full.top() + 20.0), Vec2::splat(40.0));
        if let Some(tex) = &self.logo {
            let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
            ui.painter().image(tex.id(), logo_rect, uv, Color32::WHITE);
        } else {
            ui.painter().rect_filled(logo_rect, CornerRadius::same(11), pal.accent_soft);
        }
        if !collapsed {
            ui.painter().text(logo_rect.right_top() + vec2(12.0, 1.0), Align2::LEFT_TOP, "ShelbyThrone", theme::font(Face::SemiBold, 17.0), pal.text);
            ui.painter().text(logo_rect.right_top() + vec2(12.0, 26.0), Align2::LEFT_TOP, "кто прочитал - тот сдохнет", theme::font(Face::SemiBold, 9.5), pal.muted);
        }

        // Навигация
        let nav_top = if collapsed { full.top() + 86.0 } else { full.top() + 114.0 };
        if !collapsed {
            ui.painter().text(pos2(full.left() + 26.0, full.top() + 92.0), Align2::LEFT_CENTER, "РАЗДЕЛЫ", theme::font(Face::SemiBold, 9.5), pal.faint);
        }
        let item_h = 42.0;
        let gap = 4.0;
        let rules_enabled = self.snapshot.rule_sets.iter().filter(|r| r.enabled).count();
        let scanner_on = self.snapshot.scanner.enabled;
        for (i, page) in Page::ALL.iter().enumerate() {
            let y = nav_top + i as f32 * (item_h + gap);
            let rect = if collapsed {
                Rect::from_min_size(pos2(full.left() + (width - 46.0) / 2.0, y), Vec2::new(46.0, 44.0))
            } else {
                Rect::from_min_size(pos2(full.left() + 14.0, y), Vec2::new(width - 28.0, item_h))
            };
            let id = Id::new(("nav", page.title()));
            let resp = ui.interact(rect, id, Sense::click());
            let rules_blocked = *page == Page::Rules && self.snapshot.settings.mode == RouteMode::Full;
            let active = self.page == *page && !rules_blocked;
            let hover = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered() && !active, 0.12);
            if active {
                let r = CornerRadius::same(12);
                ui.painter().rect_filled(rect, r, pal.accent_soft);
                ui.painter().rect_stroke(rect, r, Stroke::new(1.0, pal.border), StrokeKind::Inside);
                let bar = Rect::from_min_size(pos2(full.left() - 1.0, rect.top() + 11.0), Vec2::new(3.0, rect.height() - 22.0));
                widgets::gradient_rrect(ui.painter(), bar, 2.0, pal.accent_a, pal.accent_b);
            } else if hover > 0.0 {
                ui.painter().rect_filled(rect, CornerRadius::same(12), with_alpha(pal.surface_hover, (hover * 255.0) as u8));
            }
            let mut icon_color = if active { pal.accent_ink } else { mix(pal.text2, pal.text, hover) };
            let mut text_color = if active { pal.text } else { mix(pal.text2, pal.text, hover) };
            if rules_blocked {
                icon_color = with_alpha(icon_color, 70);
                text_color = with_alpha(text_color, 70);
            }
            if collapsed {
                icons::paint_centered(ui.painter(), rect.center(), 19.0, page.icon(), icon_color, if active { 2.1 } else { 1.9 });
            } else {
                icons::paint_centered(ui.painter(), pos2(rect.left() + 20.0, rect.center().y), 18.0, page.icon(), icon_color, if active { 2.1 } else { 1.9 });
                ui.painter().text(pos2(rect.left() + 40.0, rect.center().y), Align2::LEFT_CENTER, page.title(), theme::font(if active { Face::SemiBold } else { Face::Medium }, 13.5), text_color);
                // значки-счётчики
                let badge = if !rules_blocked && *page == Page::Rules && rules_enabled > 0 {
                    Some((rules_enabled.to_string(), pal.neutral_bg, pal.text2))
                } else if *page == Page::Scanner && scanner_on {
                    Some(("вкл".to_string(), pal.accent_soft, pal.accent_ink))
                } else {
                    None
                };
                if let Some((label, bg, fg)) = badge {
                    let tw = widgets::measure(ui, &label, Face::SemiBold, 10.5);
                    let bw = tw + 14.0;
                    let brect = Rect::from_min_size(pos2(rect.right() - bw - 10.0, rect.center().y - 10.0), Vec2::new(bw, 20.0));
                    ui.painter().rect_filled(brect, CornerRadius::same(10), bg);
                    ui.painter().text(brect.center(), Align2::CENTER_CENTER, label, theme::font(Face::SemiBold, 10.5), fg);
                }
            }
            let resp = if rules_blocked {
                resp.on_hover_text("В режиме «Весь трафик в VPN» списки не действуют. Переключите режим на главной.")
            } else if resp.hovered() {
                let r = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                if collapsed { r.on_hover_text(page.title()) } else { r }
            } else {
                resp
            };
            if resp.clicked() && !rules_blocked {
                self.page = *page;
            }
        }

        // Нижний блок
        let exit_size = 26.0;
        let exit_rect = Rect::from_min_size(pos2(full.right() - 14.0 - exit_size, full.bottom() - 16.0 - exit_size), Vec2::splat(exit_size));
        let exit_id = Id::new("sidebar-exit");
        let exit_resp = ui.interact(exit_rect, exit_id, Sense::click());
        let exit_hover = ui.ctx().animate_bool_with_time(exit_id.with("hov"), exit_resp.hovered(), 0.12);
        if exit_hover > 0.0 {
            ui.painter().rect_filled(exit_rect, CornerRadius::same(8), with_alpha(pal.surface_hover, (exit_hover * 255.0) as u8));
        }
        icons::paint_centered(ui.painter(), exit_rect.center(), 16.0, Icon::Exit, mix(pal.muted, pal.text, exit_hover), 1.9);
        if exit_resp.hovered() {
            let resp = exit_resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Выход из ShelbyThrone");
            if resp.clicked() {
                self.request_exit_dialog();
            }
        }
        let version = format!("Версия {}", self.snapshot.version);
        if collapsed {
            let (label, tone) = status_pill(&self.snapshot.status);
            let (fg, _, _) = widgets::tone_colors(pal, tone);
            let y = full.bottom() - 70.0;
            ui.painter().circle_filled(pos2(full.center().x, y), 5.0, fg);
            let _ = label;
        } else {
            ui.painter().text(pos2(full.left() + 22.0, full.bottom() - 16.0 - exit_size / 2.0), Align2::LEFT_CENTER, version, theme::font(Face::Regular, 11.0), pal.faint);
            let card_h = 88.0;
            let card = Rect::from_min_size(pos2(full.left() + 14.0, full.bottom() - 52.0 - card_h), Vec2::new(width - 28.0, card_h));
            ui.painter().rect(card, CornerRadius::same(14), pal.surface, Stroke::new(1.0, pal.border), StrokeKind::Inside);
            let (label, tone) = status_pill(&self.snapshot.status);
            let (fg, _, _) = widgets::tone_colors(pal, tone);
            ui.painter().circle_filled(pos2(card.left() + 17.0, card.top() + 24.0), 4.0, fg);
            ui.painter().text(pos2(card.left() + 29.0, card.top() + 24.0), Align2::LEFT_CENTER, label, theme::font(Face::SemiBold, 12.5), pal.text);
            let active_name = self
                .snapshot
                .profiles
                .iter()
                .find(|p| Some(&p.id) == self.snapshot.active_profile_id.as_ref())
                .map(|p| p.name.clone())
                .unwrap_or_else(|| "Профиль не выбран".to_string());
            let line = widgets::ellipsize(&active_name, 26);
            ui.painter().text(pos2(card.left() + 15.0, card.top() + 46.0), Align2::LEFT_CENTER, line, theme::font(Face::Regular, 11.5), pal.muted);
            ui.painter().hline(card.x_range().shrink(15.0), card.top() + 60.0, Stroke::new(1.0, pal.border_subtle));
            let left_text = if self.snapshot.status.phase == CorePhase::Running {
                crate::ui::status::fmt_duration(self.snapshot.status.uptime_secs)
            } else {
                mode_short(self.snapshot.settings.mode).to_string()
            };
            ui.painter().text(pos2(card.left() + 15.0, card.top() + 74.0), Align2::LEFT_CENTER, left_text, theme::font(Face::Regular, 11.0), pal.muted);
            ui.painter().text(pos2(card.right() - 15.0, card.top() + 74.0), Align2::RIGHT_CENTER, format!("порт {}", self.snapshot.settings.mixed_port), theme::font(Face::Regular, 11.0), pal.muted);
        }
    }

    fn show_topbar(&mut self, ui: &mut Ui, pal: &Palette) {
        let rect = ui.max_rect();
        ui.painter().rect_filled(rect, 0, mix(pal.bg, pal.surface, 0.35));
        ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, pal.border));
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            ui.vertical(|ui| {
                text(ui, self.page.title(), Face::SemiBold, 19.0, pal.text);
                ui.add_space(1.0);
                text(ui, self.page.subtitle(), Face::Regular, 12.0, pal.muted);
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let theme_tip = if self.is_dark { "Включить светлую тему" } else { "Включить тёмную тему" };
        if icon_button(ui, pal, if self.is_dark { Icon::Sun } else { Icon::Moon }, 38.0, true, false, theme_tip).clicked() {
            self.toggle_theme(ui.ctx());
        }
        ui.add_space(2.0);
        let backup_busy = self.is_busy(&BusyKey::Backup);
        if icon_button(ui, pal, Icon::Download, 38.0, !backup_busy, false, "Экспортировать настройки и профили").clicked() {
            self.export_backup_dialog(ui.ctx());
        }
        if icon_button(ui, pal, Icon::Upload, 38.0, !backup_busy, false, "Импортировать настройки и профили").clicked() {
            self.import_backup_dialog(ui.ctx());
        }
        ui.add_space(2.0);
        let log_label = "Лог";
                if button(ui, pal, log_label, BtnKind::Secondary, Some(Icon::Terminal), BtnSize::Sm, true).on_hover_text("Показать технический лог").clicked() {
                    if self.logs.open {
                        self.close_logs();
                    } else {
                        self.open_logs(ui.ctx());
                    }
                }
                ui.add_space(2.0);
                let (label, tone) = status_pill(&self.snapshot.status);
                status_chip(ui, pal, label, tone);
            });
        });
    }

    fn show_logs(&mut self, ctx: &Context, pal: &Palette) {
        let screen = ctx.content_rect();
        let mut close_clicked = false;
        let mut refresh_clicked = false;
        egui::Area::new(Id::new("logs-veil")).order(Order::Foreground).fixed_pos(screen.min).show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0, pal.overlay);
            if resp.clicked() {
                close_clicked = true;
            }
        });
        let width = 600.0_f32.min(screen.width() - 30.0);
        let drawer_rect = Rect::from_min_size(pos2(screen.right() - width, screen.top()), vec2(width, screen.height()));
        egui::Area::new(Id::new("logs-drawer")).order(Order::Tooltip).fixed_pos(drawer_rect.min).show(ctx, |ui| {
            let frame = Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.border_strong))
                .corner_radius(CornerRadius::ZERO)
                .inner_margin(Margin::ZERO)
                .shadow(Shadow { offset: [-8, 0], blur: 40, spread: 0, color: pal.shadow });
            frame.show(ui, |ui| {
                ui.set_width(width);
                ui.set_min_height(screen.height());
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                // header
                let (hrect, _) = ui.allocate_exact_size(vec2(width, 70.0), Sense::hover());
                ui.painter().rect_filled(hrect, 0, pal.surface);
                ui.painter().hline(hrect.x_range(), hrect.bottom() - 0.5, Stroke::new(1.0, pal.border_subtle));
                icons::paint_centered(ui.painter(), pos2(hrect.left() + 30.0, hrect.center().y - 6.0), 18.0, Icon::Terminal, pal.text, 1.9);
                ui.painter().text(pos2(hrect.left() + 48.0, hrect.top() + 26.0), Align2::LEFT_CENTER, "Технический лог", theme::font(Face::SemiBold, 17.0), pal.text);
                ui.painter().text(pos2(hrect.left() + 20.0, hrect.top() + 49.0), Align2::LEFT_CENTER, "Последние 300 строк из логов приложения и ядра", theme::font(Face::Regular, 12.0), pal.muted);
                let close_rect = Rect::from_center_size(pos2(hrect.right() - 32.0, hrect.center().y), Vec2::splat(32.0));
                let close_id = Id::new("logs-close");
                let cr = ui.interact(close_rect, close_id, Sense::click());
                let hov = ui.ctx().animate_bool_with_time(close_id.with("h"), cr.hovered(), 0.12);
                if hov > 0.0 {
                    ui.painter().rect_filled(close_rect, CornerRadius::same(9), with_alpha(pal.surface_hover, (hov * 255.0) as u8));
                }
                icons::paint_centered(ui.painter(), close_rect.center(), 17.0, Icon::X, mix(pal.text2, pal.text, hov), 1.9);
                if cr.hovered() {
                    let r = cr.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if r.clicked() {
                        close_clicked = true;
                    }
                }
                let refresh_rect = Rect::from_center_size(pos2(hrect.right() - 72.0, hrect.center().y), Vec2::splat(32.0));
                let refresh_id = Id::new("logs-refresh");
                let rr = ui.interact(refresh_rect, refresh_id, Sense::click());
                let hov2 = ui.ctx().animate_bool_with_time(refresh_id.with("h"), rr.hovered(), 0.12);
                if hov2 > 0.0 {
                    ui.painter().rect_filled(refresh_rect, CornerRadius::same(9), with_alpha(pal.surface_hover, (hov2 * 255.0) as u8));
                }
                icons::paint_centered(ui.painter(), refresh_rect.center(), 17.0, Icon::Refresh, mix(pal.text2, pal.text, hov2), 1.9);
                if rr.hovered() {
                    let r = rr.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if r.clicked() {
                        refresh_clicked = true;
                    }
                }
                // body
                ScrollArea::vertical().id_salt("logs-scroll").max_height((screen.height() - 70.0 - 40.0).max(100.0)).auto_shrink([false, false]).show(ui, |ui| {
                    ui.set_width(width);
                    if self.logs.loading && self.logs.lines.is_none() {
                        ui.add_space(30.0);
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            widgets::spinner(ui, pal, 18.0, pal.accent_ink);
                            ui.add_space(4.0);
                            text(ui, "Загружаем лог…", Face::Regular, 13.0, pal.muted);
                        });
                    } else if let Some(err) = &self.logs.error {
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            widgets::callout(ui, pal, Tone::Danger, Some(Icon::AlertTriangle), |ui| {
                                text(ui, "Не удалось загрузить лог.", Face::SemiBold, 13.0, pal.text);
                                text(ui, err, Face::Regular, 12.5, pal.text2);
                                ui.add_space(4.0);
                                if button(ui, pal, "Попробовать снова", BtnKind::Secondary, Some(Icon::Refresh), BtnSize::Sm, true).clicked() {
                                    refresh_clicked = true;
                                }
                            });
                        });
                    } else if let Some(lines) = &self.logs.lines {
                        if lines.is_empty() {
                            ui.add_space(30.0);
                            ui.horizontal(|ui| {
                                ui.add_space(20.0);
                                text(ui, "Лог пока пуст — приложение ещё ничего не записало.", Face::Regular, 13.0, pal.muted);
                            });
                        } else {
                            ui.add_space(8.0);
                            for line in lines {
                                let upper = line.to_uppercase();
                                let color = if upper.contains("ERROR") {
                                    pal.danger
                                } else if upper.contains("WARN") {
                                    pal.warning
                                } else if upper.contains("DEBUG") {
                                    pal.muted
                                } else {
                                    pal.text2
                                };
                                ui.horizontal(|ui| {
                                    ui.add_space(20.0);
                                    ui.add(Label::new(RichText::new(line).font(theme::font(Face::Regular, 11.5)).color(color)).wrap());
                                });
                                ui.add_space(2.0);
                            }
                            ui.add_space(10.0);
                        }
                    }
                });
                // footer
                let (frect, _) = ui.allocate_exact_size(vec2(width, 40.0), Sense::hover());
                ui.painter().hline(frect.x_range(), frect.top() + 0.5, Stroke::new(1.0, pal.border_subtle));
                icons::paint_centered(ui.painter(), pos2(frect.left() + 22.0, frect.center().y), 14.0, Icon::Info, pal.muted, 1.9);
                ui.painter().text(pos2(frect.left() + 36.0, frect.center().y), Align2::LEFT_CENTER, "Пароли и токены в технический лог не записываются.", theme::font(Face::Regular, 11.5), pal.muted);
            });
        });
        if close_clicked {
            self.close_logs();
        }
        if refresh_clicked {
            self.reload_logs(ctx);
        }
    }

    fn show_process_modal(&mut self, ctx: &Context, pal: &Palette) {
        let existing: Vec<String> = self
            .snapshot
            .app_rules
            .iter()
            .map(|r| r.process_name.to_lowercase())
            .collect();
        let processes = self.apps.processes.clone();
        let mut filter = self.apps.process_filter.clone();
        let mut to_add: Option<AppCandidate> = None;
        let mut refresh = false;
        let mut close = false;
        egui::Modal::new(Id::new("modal-processes"))
            .frame(widgets::shadow_frame(pal))
            .backdrop_color(pal.overlay)
            .show(ctx, |ui| {
                ui.set_width(780.0);
                modal_head(
                    ui,
                    pal,
                    Icon::AppWindow,
                    "Диспетчер задач",
                    Some("Выберите запущенный процесс — его .exe добавится в правила для приложений. Поиск работает по имени и полному пути."),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let input_w = (ui.available_width() - 140.0).max(220.0);
                    widgets::text_input(
                        ui,
                        pal,
                        "process-filter",
                        &mut filter,
                        "Поиск процесса: telegram, browser, games…",
                        input_w,
                        true,
                        false,
                        false,
                    );
                    if button(ui, pal, "Обновить", BtnKind::Secondary, Some(Icon::Refresh), BtnSize::Md, true).clicked() {
                        refresh = true;
                    }
                });
                let q = filter.trim().to_lowercase();
                let filtered: Vec<&AppCandidate> = processes
                    .iter()
                    .filter(|p| {
                        q.is_empty()
                            || p.process_name.to_lowercase().contains(&q)
                            || p.path
                                .as_deref()
                                .map(|s| s.to_lowercase().contains(&q))
                                .unwrap_or(false)
                    })
                    .collect();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    text(
                        ui,
                        format!("Найдено: {} из {}", filtered.len(), processes.len()),
                        Face::Medium,
                        12.0,
                        pal.muted,
                    );
                });
                ui.add_space(6.0);
                if processes.is_empty() {
                    widgets::quiet_frame(pal).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.add_space(18.0);
                            text(ui, "Процессы не найдены", Face::SemiBold, 14.0, pal.text);
                            widgets::wrapped(
                                ui,
                                "Нажмите «Обновить» или запустите нужную программу и попробуйте снова.",
                                Face::Regular, 12.0, pal.muted, 420.0, Align::Center,
                            );
                            ui.add_space(18.0);
                        });
                    });
                } else if filtered.is_empty() {
                    widgets::quiet_frame(pal).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.add_space(18.0);
                            text(ui, "Ничего не найдено", Face::SemiBold, 14.0, pal.text);
                            widgets::wrapped(
                                ui,
                                "Попробуйте изменить поисковый запрос или нажмите «Обновить».",
                                Face::Regular, 12.0, pal.muted, 420.0, Align::Center,
                            );
                            ui.add_space(18.0);
                        });
                    });
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("process-picker-modal")
                        .max_height(390.0)
                        .show(ui, |ui| {
                            for p in filtered {
                                let added = existing.contains(&p.process_name.to_lowercase());
                                let (_, _) = widgets::row_frame(
                                    ui,
                                    pal,
                                    ("proc-pick", &p.process_name),
                                    62.0,
                                    false,
                                    |ui| {
                                        widgets::icon_tile(ui, 34.0, pal.surface2, pal.border_subtle, Icon::AppWindow, pal.text2, 16.0);
                                        ui.add_space(2.0);
                                        let text_w = (ui.available_width() - 170.0).max(160.0);
                                        ui.vertical(|ui| {
                                            ui.set_width(text_w);
                                            ui.spacing_mut().item_spacing.y = 2.0;
                                            text_trunc(ui, p.process_name.clone(), Face::MonoSemiBold, 12.5, pal.text);
                                            if let Some(path) = &p.path {
                                                text_trunc(ui, path.clone(), Face::Mono, 10.0, pal.muted);
                                            }
                                        });
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if added {
                                                pill(ui, pal, "уже в списке", Tone::Neutral, true);
                                            } else if button(ui, pal, "Добавить", BtnKind::Secondary, Some(Icon::Plus), BtnSize::Sm, true).clicked() {
                                                to_add = Some(p.clone());
                                            }
                                        });
                                    },
                                );
                            }
                        });
                }
                ui.add_space(12.0);
                widgets::right_row(ui, 40.0, |ui| {
                    if button(ui, pal, "Закрыть", BtnKind::Secondary, None, BtnSize::Md, true).clicked() {
                        close = true;
                    }
                });
            });
        let saved_filter = filter.clone();
        self.apps.process_filter = filter;
        if refresh {
            self.refresh_processes();
            self.apps.process_filter = saved_filter;
        }
        if close {
            self.modal = Modal::None;
        }
        if let Some(candidate) = to_add {
            self.add_app_candidate(ctx, candidate);
        }
    }

    fn show_modal(&mut self, ctx: &Context, pal: &Palette) {
        if matches!(self.modal, Modal::ProcessPicker) {
            self.show_process_modal(ctx, pal);
            return;
        }
        let frame = widgets::shadow_frame(pal);
        match &self.modal {
            Modal::None => {}
            Modal::ProcessPicker => {}
            Modal::Restarting { message } => {
                let message = message.clone();
                egui::Modal::new(Id::new("modal-restarting"))
                    .frame(widgets::shadow_frame(pal))
                    .backdrop_color(pal.overlay)
                    .show(ctx, |ui| {
                        ui.set_width(360.0);
                        ui.vertical_centered(|ui| {
                            ui.add_space(18.0);
                            widgets::spinner(ui, pal, 42.0, pal.accent_ink);
                            ui.add_space(14.0);
                            text(ui, "Перезапуск", Face::SemiBold, 18.0, pal.text);
                            ui.add_space(4.0);
                            widgets::wrapped(
                                ui,
                                &message,
                                Face::Regular,
                                12.5,
                                pal.text2,
                                310.0,
                                Align::Center,
                            );
                            ui.add_space(18.0);
                        });
                    });
            }
            Modal::ShareLink { .. } => {
                let mut close = false;
                let mut submit = false;
                let resp = egui::Modal::new(Id::new("modal-share")).frame(frame).backdrop_color(pal.overlay).show(ctx, |ui| {
                    ui.set_width(520.0);
                    modal_head(ui, pal, Icon::Link, "Вставить ссылки", Some("Одну или несколько ссылок через пробел или с новой строки. Подойдут vless://, vmess://, trojan://, ss://, hy2://, tuic://, wireguard:// и другие."));
                    let (text_value, error, busy) = match &mut self.modal {
                        Modal::ShareLink { text, error, busy } => (text, error, busy),
                        _ => unreachable!(),
                    };
                    let busy_now = *busy;
                    ui.add_space(12.0);
                    text(ui, "Ссылки", Face::Medium, 12.5, pal.text2);
                    ui.add_space(4.0);
                    let editor = text_area(ui, pal, "share-text", text_value, "vless://…\ntrojan://…\nили целый список в base64", 472.0, 6, error.is_some());
                    let _ = editor;
                    ui.add_space(6.0);
                    if let Some(err) = error.as_deref() {
                        widgets::field_error(ui, pal, err);
                    } else {
                        widgets::hint(ui, pal, "Одна плохая строка не помешает остальным — мы покажем, сколько ссылок не удалось разобрать. Секреты остаются на этом компьютере и не попадают в логи.");
                    }
                    ui.add_space(14.0);
                    widgets::right_row(ui, 40.0, |ui| {
                        if button(ui, pal, "Разобрать ссылки", BtnKind::Primary, None, BtnSize::Md, !busy_now && !text_value.trim().is_empty()).clicked() {
                            submit = true;
                        }
                        ui.add_space(4.0);
                        if button(ui, pal, "Отмена", BtnKind::Ghost, None, BtnSize::Md, !busy_now).clicked() {
                            close = true;
                        }
                        if busy_now {
                            ui.add_space(4.0);
                            widgets::spinner(ui, pal, 18.0, pal.accent_ink);
                        }
                    });
                });
                if resp.should_close() && !matches!(self.modal, Modal::ShareLink { busy: true, .. }) {
                    close = true;
                }
                if submit {
                    let text_value = match &mut self.modal {
                        Modal::ShareLink { text, error, busy } => {
                            if !*busy && !text.trim().is_empty() {
                                *busy = true;
                                *error = None;
                                Some(text.clone())
                            } else {
                                if !*busy {
                                    *error = Some("Вставьте хотя бы одну ссылку.".to_string());
                                }
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(text_value) = text_value {
                        self.spawn_import(ctx, ImportOrigin::ShareModal, "Не удалось импортировать ссылки", move |st| st.import_share_text_blocking(&text_value));
                    }
                }
                if close {
                    self.modal = Modal::None;
                }
            }
            Modal::Subscription { .. } => {
                let mut close = false;
                let mut submit = false;
                let resp = egui::Modal::new(Id::new("modal-sub")).frame(frame).backdrop_color(pal.overlay).show(ctx, |ui| {
                    ui.set_width(500.0);
                    modal_head(ui, pal, Icon::Rss, "Добавить подписку", Some("Вставьте ссылку на подписку — ShelbyThrone загрузит профили и добавит их в список. Название можно не указывать."));
                    let (url, name, error, busy) = match &mut self.modal {
                        Modal::Subscription { url, name, error, busy } => (url, name, error, busy),
                        _ => unreachable!(),
                    };
                    let busy_now = *busy;
                    ui.add_space(12.0);
                    text(ui, "Ссылка на подписку", Face::Medium, 12.5, pal.text2);
                    ui.add_space(4.0);
                    let resp_url = text_input(ui, pal, "sub-url", url, "https://example.com/subscribe?token=…", 452.0, !busy_now, error.is_some(), true);
                    if resp_url.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submit = true;
                    }
                    ui.add_space(6.0);
                    if let Some(err) = error.as_deref() {
                        widgets::field_error(ui, pal, err);
                    }
                    ui.add_space(8.0);
                    text(ui, "Название (необязательно)", Face::Medium, 12.5, pal.text2);
                    ui.add_space(4.0);
                    let _ = text_input(ui, pal, "sub-name", name, "Например, «Мой провайдер»", 452.0, !busy_now, false, false);
                    ui.add_space(10.0);
                    widgets::callout(ui, pal, Tone::Plain, Some(Icon::Info), |ui| {
                        text(ui, "Поддерживаются списки ссылок, base64, sing-box JSON, v2rayN JSON и простой Clash YAML. Неподдерживаемые строки попадут в ошибки и не сломают остальные.", Face::Regular, 12.0, pal.text2);
                    });
                    ui.add_space(14.0);
                    widgets::right_row(ui, 40.0, |ui| {
                        if button(ui, pal, "Добавить подписку", BtnKind::Primary, None, BtnSize::Md, !busy_now && !url.trim().is_empty()).clicked() {
                            submit = true;
                        }
                        ui.add_space(4.0);
                        if button(ui, pal, "Отмена", BtnKind::Ghost, None, BtnSize::Md, !busy_now).clicked() {
                            close = true;
                        }
                        if busy_now {
                            ui.add_space(4.0);
                            widgets::spinner(ui, pal, 18.0, pal.accent_ink);
                        }
                    });
                });
                if resp.should_close() && !matches!(self.modal, Modal::Subscription { busy: true, .. }) {
                    close = true;
                }
                if submit {
                    let payload = match &mut self.modal {
                        Modal::Subscription { url, name, error, busy } => {
                            if *busy {
                                None
                            } else {
                                let u = url.trim().to_string();
                                let valid = matches!(url::Url::parse(&u), Ok(parsed) if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some());
                                if !valid {
                                    *error = Some("Ссылка должна начинаться с http:// или https:// и содержать адрес сервера.".to_string());
                                    None
                                } else if !u.contains('.') && !u.contains("localhost") {
                                    *error = Some("Это не похоже на ссылку. Пример: https://example.com/subscription".to_string());
                                    None
                                } else {
                                    *busy = true;
                                    *error = None;
                                    Some((u, if name.trim().is_empty() { None } else { Some(name.trim().to_string()) }))
                                }
                            }
                        }
                        _ => None,
                    };
                    if let Some((u, n)) = payload {
                        self.spawn_import(ctx, ImportOrigin::SubscriptionModal, "Не удалось добавить подписку", move |st| st.import_subscription_blocking(&u, n.clone()));
                    }
                }
                if close {
                    self.modal = Modal::None;
                }
            }
            Modal::ProfilePicker => {
                let mut close = false;
                let mut chosen: Option<String> = None;
                let resp = egui::Modal::new(Id::new("modal-picker")).frame(frame).backdrop_color(pal.overlay).show(ctx, |ui| {
                    ui.set_width(540.0);
                    modal_head(ui, pal, Icon::Globe, "Выберите профиль", Some("Через выбранный сервер пойдёт трафик, который разрешён правилами."));
                    ui.add_space(12.0);
                    if self.snapshot.profiles.is_empty() {
                        text(ui, "Профилей пока нет. Закройте окно и добавьте подписку или вставьте ссылку.", Face::Regular, 13.0, pal.text2);
                    } else {
                        let profiles = self.snapshot.profiles.clone();
                        let active = self.snapshot.active_profile_id.clone();
                        ScrollArea::vertical().id_salt("picker-scroll").max_height(380.0).auto_shrink([false, true]).show(ui, |ui| {
                            ui.set_width(492.0);
                            for p in &profiles {
                                let is_active = active.as_deref() == Some(p.id.as_str());
                                let latency = if p.latency_ms.is_some() { format!("{} мс", p.latency_ms.unwrap()) } else { "—".to_string() };
                                let meta = format!("{} · {}:{}", p.protocol, p.server, p.port);
                                let (resp, _) = widgets::row_frame(ui, pal, ("picker", &p.id), 50.0, is_active, |ui| {
                                    radio_mark(ui, pal, is_active);
                                    ui.add_space(4.0);
                                    ui.vertical(|ui| {
                                        text(ui, p.name.clone(), Face::SemiBold, 13.0, pal.text);
                                        text(ui, meta.clone(), Face::Regular, 11.5, pal.muted);
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        text(ui, latency.clone(), Face::SemiBold, 12.0, latency_color(pal, p.latency_ms));
                                    });
                                });
                                if resp.hovered() {
                                    let r = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                    if r.clicked() {
                                        chosen = Some(p.id.clone());
                                    }
                                } else if resp.clicked() {
                                    chosen = Some(p.id.clone());
                                }
                                ui.add_space(2.0);
                            }
                        });
                    }
                    ui.add_space(10.0);
                    widgets::right_row(ui, 40.0, |ui| {
                        if button(ui, pal, "Закрыть", BtnKind::Ghost, None, BtnSize::Md, true).clicked() {
                            close = true;
                        }
                    });
                });
                if resp.should_close() {
                    close = true;
                }
                if let Some(id) = chosen {
                    self.modal = Modal::None;
                    self.set_active_profile(ctx, Some(id));
                }
                if close {
                    self.modal = Modal::None;
                }
            }
            Modal::Confirm { title, message, confirm_label, danger, busy, .. } => {
                let title = title.clone();
                let message = message.clone();
                let confirm_label = confirm_label.clone();
                let danger = *danger;
                let busy = *busy;
                let resp = egui::Modal::new(Id::new("modal-confirm")).frame(frame).backdrop_color(pal.overlay).show(ctx, |ui| {
                    ui.set_width(430.0);
                    ui.horizontal(|ui| {
                        widgets::icon_tile(ui, 44.0, if danger { pal.danger_soft } else { pal.accent_soft }, if danger { pal.danger_border } else { pal.accent_border }, Icon::AlertTriangle, if danger { pal.danger } else { pal.accent_ink }, 21.0);
                        ui.add_space(4.0);
                        text(ui, title.clone(), Face::SemiBold, 17.0, pal.text);
                    });
                    ui.add_space(10.0);
                    widgets::wrapped(ui, &message, Face::Regular, 13.0, pal.text2, 430.0, Align::LEFT);
                    ui.add_space(16.0);
                    widgets::right_row(ui, 40.0, |ui| {
                        let kind = if danger { BtnKind::DangerSolid } else { BtnKind::Primary };
                        if button(ui, pal, &confirm_label, kind, None, BtnSize::Md, !busy).clicked() {
                            self.run_confirm(ctx);
                        }
                        ui.add_space(4.0);
                        if button(ui, pal, "Отмена", BtnKind::Secondary, None, BtnSize::Md, !busy).clicked() {
                            self.modal = Modal::None;
                        }
                        if busy {
                            ui.add_space(4.0);
                            widgets::spinner(ui, pal, 18.0, pal.accent_ink);
                        }
                    });
                });
                if resp.should_close() && !busy {
                    self.modal = Modal::None;
                }
            }
        }
    }

    fn show_toasts(&mut self, ctx: &Context, pal: &Palette) {
        if self.toasts.is_empty() {
            return;
        }
        let mut close_ids: Vec<u64> = Vec::new();
        let mut open_logs_id: Option<u64> = None;
        egui::Area::new(Id::new("toasts")).order(Order::Tooltip).anchor(Align2::RIGHT_BOTTOM, Vec2::new(-20.0, -20.0)).interactable(true).show(ctx, |ui| {
            ui.set_width(390.0);
            ui.vertical(|ui| {
                for toast in self.toasts.iter() {
                    let idx = toast.id;
                    let frame = Frame::new()
                        .fill(pal.toast_bg)
                        .stroke(Stroke::new(1.0, pal.border_strong))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::symmetric(12, 11))
                        .shadow(Shadow { offset: [0, 8], blur: 26, spread: 0, color: pal.shadow });
                    let click_open = frame.show(ui, |ui| {
                        ui.set_width(364.0);
                        ui.horizontal(|ui| {
                            widgets::icon_tile_color(ui, 28.0, match toast.kind {
                                ToastKind::Success => pal.success,
                                ToastKind::Info => pal.info,
                                ToastKind::Warning => pal.warning,
                                ToastKind::Error => pal.danger,
                            }, toast_icon(toast.kind), 255);
                            ui.add_space(2.0);
                            ui.vertical(|ui| {
                                ui.set_width(270.0);
                                text(ui, toast.title.clone(), Face::SemiBold, 13.0, pal.text);
                                ui.add_space(1.0);
                                widgets::wrapped(ui, &toast.message, Face::Regular, 12.0, pal.text2, 270.0, Align::LEFT);
                                if toast.action.is_some() {
                                    ui.add_space(6.0);
                                    if button(ui, pal, "Показать технический лог", BtnKind::Secondary, Some(Icon::Terminal), BtnSize::Sm, true).clicked() {
                                        open_logs_id = Some(idx);
                                    }
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                if icon_button(ui, pal, Icon::X, 26.0, true, false, "").clicked() {
                                    close_ids.push(idx);
                                }
                            });
                        });
                    }).response;
                    let _ = click_open;
                    ui.add_space(8.0);
                }
            });
        });
        if let Some(id) = open_logs_id {
            self.toasts.retain(|t| t.id != id);
            self.open_logs(ctx);
        }
        if !close_ids.is_empty() {
            self.toasts.retain(|t| !close_ids.contains(&t.id));
        }
    }
}

fn toast_icon(kind: ToastKind) -> Icon {
    match kind {
        ToastKind::Success => Icon::CircleCheck,
        ToastKind::Info => Icon::Info,
        ToastKind::Warning => Icon::AlertTriangle,
        ToastKind::Error => Icon::CircleX,
    }
}

fn modal_head(ui: &mut Ui, pal: &Palette, icon: Icon, title: &str, description: Option<&str>) {
    ui.horizontal(|ui| {
        widgets::icon_tile(ui, 42.0, pal.accent_soft, pal.accent_border, icon, pal.accent_ink, 20.0);
        ui.add_space(4.0);
        text(ui, title, Face::SemiBold, 17.0, pal.text);
    });
    if let Some(desc) = description {
        ui.add_space(6.0);
        widgets::wrapped(ui, desc, Face::Regular, 12.5, pal.muted, 500.0, Align::LEFT);
    }
}

fn radio_mark(ui: &mut Ui, pal: &Palette, active: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
    if active {
        ui.painter().circle_filled(rect.center(), 11.0, pal.accent_a);
        icons::paint_centered(ui.painter(), rect.center(), 12.0, Icon::Check, pal.on_accent, 2.8);
    } else {
        ui.painter().circle_stroke(rect.center(), 10.0, Stroke::new(1.5, pal.border_strong));
    }
}

pub fn latency_color(pal: &Palette, latency: Option<u64>) -> Color32 {
    match latency {
        Some(v) if v <= 80 => pal.success,
        Some(v) if v <= 150 => pal.text2,
        Some(_) => pal.warning,
        None => pal.faint,
    }
}

fn load_logo(ctx: &Context) -> Option<TextureHandle> {
    let bytes = include_bytes!("../assets/branding/icon-128.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("shelby-logo", color, TextureOptions::LINEAR))
}

pub fn window_status_chip(ui: &mut Ui, pal: &Palette, label: &str, tone: Tone) -> Response {
    let fg = widgets::tone_colors(pal, tone).0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(widgets::measure(ui, label, Face::SemiBold, 12.5) + 34.0, 32.0), Sense::hover());
    let (bg, border) = match tone {
        Tone::Success => (pal.success_soft, pal.success_border),
        Tone::Neutral => (pal.surface, pal.border),
        _ => (pal.info_soft, pal.info_border),
    };
    ui.painter().rect(rect, CornerRadius::same(16), bg, Stroke::new(1.0, border), StrokeKind::Inside);
    ui.painter().circle_filled(pos2(rect.left() + 15.0, rect.center().y), 4.0, fg);
    ui.painter().text(pos2(rect.left() + 25.0, rect.center().y), Align2::LEFT_CENTER, label, theme::font(Face::SemiBold, 12.5), fg);
    resp
}

fn main_status_chip(ui: &mut Ui, pal: &Palette, label: &str, tone: Tone) {
    // используется только из topbar (см. status_chip ниже)
    window_status_chip(ui, pal, label, tone);
}

fn status_chip(ui: &mut Ui, pal: &Palette, label: &str, tone: Tone) {
    main_status_chip(ui, pal, label, tone);
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.pump(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Крестик прячет окно в трей.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            self.window_visible = false;
        }
        if self.logs.open && matches!(self.modal, Modal::None) && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.logs.open = false;
        }
        self.pump(&ctx);
        let pal = theme::palette(self.is_dark);

        let screen = ui.max_rect();
        let collapsed = screen.width() < 1050.0;
        let sidebar_w = if collapsed { 78.0 } else { 252.0 };

        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(sidebar_w)
            .frame(Frame::new().fill(pal.bg).inner_margin(Margin::ZERO))
            .show(ui, |ui| {
                self.show_sidebar(ui, &pal, collapsed);
            });

        egui::Panel::top("topbar")
            .resizable(false)
            .exact_size(72.0)
            .frame(Frame::new().fill(pal.bg).inner_margin(Margin::symmetric(28, 0)))
            .show(ui, |ui| {
                self.show_topbar(ui, &pal);
            });

        egui::CentralPanel::default()
            .frame(Frame::new().fill(pal.bg).inner_margin(Margin::symmetric(24, 18)))
            .show(ui, |ui| match self.page {
                Page::Home => home::show(self, ui, &pal),
                Page::Rules => rules::show(self, ui, &pal),
                Page::Apps | Page::Scanner => rules::show(self, ui, &pal),
                Page::Doctor => doctor_page::show(self, ui, &pal),
                Page::Settings => settings::show(self, ui, &pal),
            });

        if self.logs.open {
            self.show_logs(&ctx, &pal);
        }
        self.show_modal(&ctx, &pal);
        self.show_toasts(&ctx, &pal);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.state.shutdown();
        self.tray_state = None;
    }
}
