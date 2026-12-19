//! Slint-контроллер ShelbyThrone.
//!
//! Весь интерфейс — декларативный Slint (ui/main.slint). Этот модуль только
//! переводит снимок `AppState` в свойства/модели Slint и выполняет действия
//! пользователя. Никакого WebView здесь нет.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel};

use crate::flags;
use crate::tray;

use shelbythrone_lib::doctor;
use shelbythrone_lib::models::*;
use shelbythrone_lib::state::{AppState, ImportAddResult};
use shelbythrone_lib::updates::{self, ComponentId, StagedAppUpdate, UpdateInfo};
use shelbythrone_lib::win::{self, RunningProcess};

slint::include_modules!();

/// Один фоновый наблюдатель: если Discord был открыт в момент включения
/// или выключения интеграции, дождётся его закрытия и сам применит
/// (или снимет) droute без перезапуска ShelbyThrone.
static DISCORD_WATCH_ACTIVE: AtomicBool = AtomicBool::new(false);

fn ensure_discord_apply_when_closed(state: Arc<AppState>) {
    if DISCORD_WATCH_ACTIVE.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("shelby-discord-retry".into())
        .spawn(move || {
            loop {
                let settings = state.current_settings();
                if state.shutdown_started.load(Ordering::SeqCst) {
                    break;
                }
                if state.discord_switching.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                if shelbythrone_lib::discord_droute::discord_running() {
                    if !settings.discord_helper {
                        if shelbythrone_lib::discord_droute::any_integration_installed(
                            &state.data_dir,
                        ) {
                            std::thread::sleep(Duration::from_secs(3));
                            continue;
                        }
                        break;
                    }
                    let selected_available =
                        shelbythrone_lib::discord_droute::branch_available(settings.discord_branch);
                    let pending = shelbythrone_lib::discord_droute::pending_clients(
                        settings.discord_branch,
                    );
                    let other = shelbythrone_lib::discord_droute::other_branch_installed(
                        settings.discord_branch,
                        &state.data_dir,
                    );
                    let stale = !selected_available
                        && shelbythrone_lib::discord_droute::any_integration_installed(
                            &state.data_dir,
                        );
                    if pending.is_empty() && !other && !stale {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(3));
                    continue;
                }
                if !settings.discord_helper
                    && !shelbythrone_lib::discord_droute::any_integration_installed(
                        &state.data_dir,
                    )
                {
                    break;
                }
                match state.apply_discord_helper_blocking() {
                    Ok(msg) => state.log("info", &format!("Discord / droute: {msg}")),
                    Err(e) => state.log("warn", &format!("Discord / droute: {e}")),
                }
                break;
            }
            DISCORD_WATCH_ACTIVE.store(false, Ordering::SeqCst);
        });
}

#[derive(Default)]
struct UpdateState {
    checking: bool,
    installing: bool,
    info: Option<UpdateInfo>,
    error: Option<String>,
}

struct ToastItem {
    id: String,
    title: String,
    message: String,
    tone: &'static str,
    expires: Instant,
}

enum BgMsg {
    Connection {
        result: Result<(), String>,
        connecting: bool,
    },
    ProfileActivated(Result<(), String>),
    ProfileDeleted(Result<(), String>),
    ProfileTested(ProfileTestResult),
    ShareImported(Result<ImportAddResult, String>),
    SubscriptionImported(Result<ImportAddResult, String>),
    SubscriptionRefreshed {
        id: String,
        result: Result<ImportAddResult, String>,
    },
    SubscriptionDeleted(Result<(), String>),
    LocalList(Result<String, String>),
    RuleSetToggled(Result<(), String>),
    DomainAdded(Result<(), String>),
    DomainRemoved(Result<(), String>),
    RuleSetRemoved(Result<(), String>),
    AppsAdded {
        result: Result<(), String>,
        count: usize,
    },
    Processes(Result<Vec<RunningProcess>, String>),
    AppRemoved(Result<(), String>),
    Forkop(Result<String, String>),
    Doctor {
        result: Result<DoctorReport, String>,
        fix: bool,
    },
    UpdateChecked {
        id: ComponentId,
        result: Result<UpdateInfo, String>,
    },
    ComponentUpdated {
        id: ComponentId,
        result: Result<String, String>,
    },
    AppStaged(Result<StagedAppUpdate, String>),
    SettingsSaved(Result<(), String>),
    DiscordSwitched(Result<String, String>),
    Logs(Result<Vec<String>, String>),
    Backup {
        result: Result<String, String>,
        imported: bool,
    },
    RestartReady(Result<(), String>),
    ElevationReady(Result<(), String>),
}

pub struct LaunchOptions {
    pub minimized: bool,
    pub connect_on_start: bool,
    pub page: Option<String>,
    pub tab: Option<String>,
    pub dialog: Option<String>,
    /// Не запускать автоматическую проверку обновлений (для скриншотов и тестов).
    pub skip_update_check: bool,
    /// Служебный режим для скриншотов/диагностики: не трогать droute и
    /// SOCKS-помощник Discord при старте.
    pub skip_discord_bootstrap: bool,
    /// Запуск после UAC-перезапуска: включить TUN перед первым кадром.
    pub elevate_for_tun: bool,
    /// PID старого экземпляра, который завершает работу после подтверждения UAC.
    pub wait_for_pid: Option<u32>,
}

struct Controller {
    ui: MainWindow,
    state: Arc<AppState>,
    tx: Sender<BgMsg>,
    rx: Receiver<BgMsg>,
    tray_rx: Receiver<tray::TrayCommand>,
    tray_state: Option<(tray_icon::TrayIcon, tray::TrayModel)>,
    timer: Option<Timer>,

    snapshot: AppSnapshot,
    page: String,
    settings_tab: String,
    rules_tab: String,
    dialog: String,

    settings_draft: Option<Settings>,
    settings_busy: bool,
    discord_switching: bool,
    settings_error: Option<String>,
    saved_until: Option<Instant>,
    connect_busy: bool,
    import_busy: bool,

    domain_kind: DomainKind,
    domain_error: String,
    app_error: String,
    processes: Vec<RunningProcess>,
    process_selected: HashSet<String>,
    processes_busy: bool,
    processes_adding: bool,
    process_error: Option<String>,
    testing_profiles: HashSet<String>,
    busy_subscriptions: HashSet<String>,
    toasts: Vec<ToastItem>,
    toast_seq: u64,
    saved_seq: u64,

    doctor_running: bool,
    doctor_log_open: bool,
    logs_text: String,
    logs_busy: bool,
    lists_busy: bool,

    update_states: HashMap<ComponentId, UpdateState>,
    update_check_started: bool,
    auto_check_started: bool,
    app_staging: bool,
    app_stage: Option<StagedAppUpdate>,
    app_stage_error: Option<String>,

    last_snapshot: Instant,
    started: Instant,
    quit_started: bool,
    elevating: bool,

    last_view: Option<View>,
    last_profiles: Option<Vec<ProfileRow>>,
    last_subscriptions: Option<Vec<SubscriptionRow>>,
    last_rule_sets: Option<Vec<RuleSetRow>>,
    last_domains: Option<Vec<DomainRow>>,
    last_apps: Option<Vec<AppRow>>,
    last_processes: Option<Vec<ProcessRow>>,
    last_components: Option<Vec<ComponentRow>>,
    last_doctor_steps: Option<Vec<DoctorStepRow>>,
    last_toasts: Option<Vec<ToastRow>>,
}

impl Controller {
    fn new(ui: MainWindow, state: Arc<AppState>, opts: &LaunchOptions) -> Rc<RefCell<Self>> {
        let ui_handle = ui.clone_strong();
        let snapshot = state.snapshot();
        let (tx, rx) = mpsc::channel();
        let (tray_tx, tray_rx) = mpsc::channel();

        state.log(
            "info",
            &format!("Slint UI: page={:?}, tab={:?}", opts.page, opts.tab),
        );
        let page = opts.page.as_deref().unwrap_or("home");
        let mut start_page = "home".to_string();
        let mut settings_tab = opts
            .tab
            .clone()
            .filter(|t| matches!(t.as_str(), "updates" | "connection" | "discord" | "appearance" | "advanced"))
            .unwrap_or_else(|| "updates".to_string());
        let mut rules_tab = "lists".to_string();
        match page {
            "rules" => start_page = "rules".into(),
            "apps" => {
                start_page = "rules".into();
                rules_tab = "apps".into();
            }
            "doctor" | "diagnostics" => start_page = "diagnostics".into(),
            "settings" => start_page = "settings".into(),
            "updates" => {
                start_page = "settings".into();
                settings_tab = "updates".into();
            }
            "home" => {}
            _ => {}
        }
        if let Some(t) = &opts.tab {
            if matches!(start_page.as_str(), "rules") && matches!(t.as_str(), "lists" | "domains" | "apps") {
                rules_tab = t.clone();
            }
        }

        let tray_model = tray::TrayModel::from_snapshot(&snapshot);
        let tray_state = tray::create_tray(tray_tx, &tray_model);
        let domain_kind = DomainKind::Domain;

        let controller = Self {
            ui,
            state: state.clone(),
            tx,
            rx,
            tray_rx,
            tray_state,
            timer: None,
            snapshot,
            page: start_page,
            settings_tab,
            rules_tab,
            dialog: opts.dialog.clone().unwrap_or_default(),
            settings_draft: None,
            settings_busy: false,
            discord_switching: false,
            settings_error: None,
            saved_until: None,
            connect_busy: false,
            import_busy: false,
            domain_kind,
            domain_error: String::new(),
            app_error: String::new(),
            processes: Vec::new(),
            process_selected: HashSet::new(),
            processes_busy: false,
            processes_adding: false,
            process_error: None,
            testing_profiles: HashSet::new(),
            busy_subscriptions: HashSet::new(),
            toasts: Vec::new(),
            toast_seq: 0,
            saved_seq: 0,
            doctor_running: false,
            doctor_log_open: false,
            logs_text: String::new(),
            logs_busy: false,
            lists_busy: false,
            update_states: HashMap::new(),
            update_check_started: false,
            auto_check_started: opts.skip_update_check,
            app_staging: false,
            app_stage: None,
            app_stage_error: None,
            last_snapshot: Instant::now() - Duration::from_secs(10),
            started: Instant::now(),
            quit_started: false,
            elevating: false,
            last_view: None,
            last_profiles: None,
            last_subscriptions: None,
            last_rule_sets: None,
            last_domains: None,
            last_apps: None,
            last_processes: None,
            last_components: None,
            last_doctor_steps: None,
            last_toasts: None,
        };
        let rc = Rc::new(RefCell::new(controller));

        install_callbacks(&rc, &ui_handle);

        // Таймер опрашивает канал фоновых операций и обновляет снимок.
        let timer = Timer::default();
        {
            let weak = Rc::downgrade(&rc);
            timer.start(TimerMode::Repeated, Duration::from_millis(120), move || {
                if let Some(c) = weak.upgrade() {
                    c.borrow_mut().tick();
                }
            });
        }
        rc.borrow_mut().timer = Some(timer);

        spawn_background_tasks(state.clone(), opts.skip_discord_bootstrap);

        // Автоподключение / --connect.
        let settings = state.current_settings();
        if settings.auto_connect || opts.connect_on_start {
            let has_profile = state.snapshot().active_profile_id.is_some();
            if has_profile {
                rc.borrow_mut().spawn_connection(true, true);
            }
        }

        // Первый кадр без ожидания таймера.
        rc.borrow_mut().refresh_ui();
        rc
    }

    fn toast(&mut self, tone: &'static str, title: impl Into<String>, message: impl Into<String>) {
        self.toast_seq += 1;
        let title = title.into();
        let message = message.into();
        let seconds = match tone {
            "error" => 8.0,
            "warn" => 6.0,
            _ => 4.8,
        };
        self.toasts.push(ToastItem {
            id: self.toast_seq.to_string(),
            title,
            message,
            tone,
            expires: Instant::now() + Duration::from_secs_f32(seconds),
        });
        if self.toasts.len() > 4 {
            let extra = self.toasts.len() - 4;
            self.toasts.drain(0..extra);
        }
    }

    fn tick(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle_bg(msg);
        }
        while let Ok(cmd) = self.tray_rx.try_recv() {
            self.handle_tray(cmd);
        }

        if self.last_snapshot.elapsed() >= Duration::from_millis(260) {
            self.refresh_snapshot();
        }
        self.maybe_send_settings();

        if !self.auto_check_started && self.started.elapsed() >= Duration::from_millis(900) {
            self.auto_check_started = true;
            self.check_all_updates(false);
        }

        let now = Instant::now();
        self.toasts.retain(|t| t.expires > now);
        if let Some(until) = self.saved_until {
            if until <= now {
                self.saved_until = None;
            }
        }

        self.refresh_ui();
    }

    fn refresh_snapshot(&mut self) {
        self.snapshot = self.state.snapshot();
        self.last_snapshot = Instant::now();
    }

    fn current_settings(&self) -> Settings {
        self.settings_draft
            .clone()
            .unwrap_or_else(|| self.snapshot.settings.clone())
    }

    fn apply_settings_edit(&mut self, next: Settings) {
        if let Err(e) = next.validate() {
            self.settings_error = Some(e.clone());
            self.toast("warn", "Проверьте настройки", e);
            return;
        }
        if next.tun_enabled && !self.snapshot.settings.tun_enabled && !self.snapshot.is_admin {
            let connect_after = matches!(
                self.snapshot.status.phase,
                CorePhase::Running | CorePhase::Starting
            );
            self.settings_error = None;
            self.request_elevated_restart(connect_after);
            return;
        }
        self.settings_error = None;
        self.saved_until = None;
        self.settings_draft = Some(next);
    }

    fn maybe_send_settings(&mut self) {
        if self.settings_busy {
            return;
        }
        let Some(target) = self.settings_draft.clone() else {
            return;
        };
        let current = self.state.current_settings();
        if target == current {
            self.settings_draft = None;
            self.saved_until = Some(Instant::now() + Duration::from_millis(2200));
            return;
        }
        self.settings_busy = true;
        self.settings_error = None;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-settings".into())
            .spawn(move || {
                let result = state.update_settings(target);
                let _ = tx.send(BgMsg::SettingsSaved(result));
            });
    }

    fn switch_discord_branch(&mut self, arg: &str) {
        if self.settings_busy {
            return;
        }
        let branch = match arg {
            "electron" => DiscordBranch::Electron,
            "phoenix" => DiscordBranch::Phoenix,
            _ => return,
        };
        let mut next = self.current_settings();
        next.discord_branch = branch;
        if let Err(e) = next.validate() {
            self.settings_error = Some(e.clone());
            self.toast("warn", "Проверьте настройки", e);
            return;
        }
        self.settings_draft = None;
        self.settings_error = None;
        self.saved_until = None;
        self.settings_busy = true;
        self.discord_switching = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("shelby-discord-branch".into())
            .spawn(move || {
                let result = state.switch_discord_branch_blocking(next);
                let _ = tx.send(BgMsg::DiscordSwitched(result));
            })
        {
            self.settings_busy = false;
            self.discord_switching = false;
            self.toast("error", "Не удалось переключить Discord", e.to_string());
        }
    }

    fn handle_bg(&mut self, msg: BgMsg) {
        match msg {
            BgMsg::Connection { result, connecting } => {
                self.connect_busy = false;
                self.refresh_snapshot();
                match result {
                    Ok(()) => {
                        if connecting {
                            self.toast("ok", "VPN подключён", "Трафик направлен через выбранный профиль.");
                        } else {
                            self.toast("ok", "VPN отключён", "Системный прокси возвращён в исходное состояние.");
                        }
                    }
                    Err(e) => {
                        self.toast(
                            "error",
                            if connecting { "Не удалось подключиться" } else { "Не удалось отключиться" },
                            short(&e, 240),
                        );
                    }
                }
            }
            BgMsg::ProfileActivated(result) => {
                self.refresh_snapshot();
                match result {
                    Ok(()) => {
                        self.dialog.clear();
                        self.toast("ok", "Профиль выбран", "Следующее подключение пойдёт через него.");
                    }
                    Err(e) => self.toast("error", "Не удалось выбрать профиль", short(&e, 240)),
                }
            }
            BgMsg::ProfileDeleted(result) => {
                self.refresh_snapshot();
                match result {
                    Ok(()) => self.toast("ok", "Профиль удалён", "Сохранённые данные профиля удалены."),
                    Err(e) => self.toast("error", "Не удалось удалить профиль", short(&e, 240)),
                }
            }
            BgMsg::ProfileTested(result) => {
                self.testing_profiles.remove(&result.id);
                self.refresh_snapshot();
                if result.ok {
                    let latency = result.latency_ms.unwrap_or(0);
                    self.toast("ok", "Профиль доступен", format!("Ответ через VPN: {latency} мс."));
                } else {
                    self.toast(
                        "warn",
                        "Профиль не отвечает",
                        short(result.error.as_deref().unwrap_or("Сервер не ответил."), 240),
                    );
                }
            }
            BgMsg::ShareImported(result) => {
                self.import_busy = false;
                self.refresh_snapshot();
                match result {
                    Ok(res) => self.finish_import("Профили добавлены", res),
                    Err(e) => self.toast("error", "Не удалось добавить по ссылке", short(&e, 260)),
                }
            }
            BgMsg::SubscriptionImported(result) => {
                self.import_busy = false;
                self.refresh_snapshot();
                match result {
                    Ok(res) => self.finish_import("Подписка добавлена", res),
                    Err(e) => self.toast("error", "Не удалось добавить подписку", short(&e, 260)),
                }
            }
            BgMsg::SubscriptionRefreshed { id, result } => {
                self.busy_subscriptions.remove(&id);
                self.refresh_snapshot();
                match result {
                    Ok(res) => {
                        self.toast(
                            "ok",
                            "Подписка обновлена",
                            format!("Профилей: {}. Ошибок: {}.", res.imported, res.failed),
                        );
                        if let Some(first) = res.errors.first() {
                            self.toast("warn", "Не все строки распознаны", short(first, 220));
                        }
                    }
                    Err(e) => self.toast("error", "Не удалось обновить подписку", short(&e, 260)),
                }
            }
            BgMsg::SubscriptionDeleted(result) => {
                self.refresh_snapshot();
                match result {
                    Ok(()) => self.toast("ok", "Подписка удалена", "Её профили удалены из списка."),
                    Err(e) => self.toast("error", "Не удалось удалить подписку", short(&e, 240)),
                }
            }
            BgMsg::LocalList(result) => {
                self.lists_busy = false;
                match result {
                    Ok(msg) => {
                        self.dialog.clear();
                        self.domain_error.clear();
                        self.refresh_snapshot();
                        self.toast("ok", "Свой список создан", short(&msg, 240));
                    }
                    Err(e) => {
                        self.domain_error = e.clone();
                        self.toast("error", "Не удалось создать список", short(&e, 260));
                    }
                }
            }
            BgMsg::RuleSetToggled(result) => {
                self.refresh_snapshot();
                if let Err(e) = result {
                    self.toast("error", "Не удалось переключить список", short(&e, 240));
                }
            }
            BgMsg::DomainAdded(result) => {
                self.refresh_snapshot();
                match result {
                    Ok(()) => {
                        self.domain_error.clear();
                    }
                    Err(e) => {
                        self.domain_error = e.clone();
                        self.toast("error", "Не удалось добавить правило", short(&e, 240));
                    }
                }
            }
            BgMsg::DomainRemoved(result) => {
                self.refresh_snapshot();
                if let Err(e) = result {
                    self.toast("error", "Не удалось удалить правило", short(&e, 240));
                }
            }
            BgMsg::RuleSetRemoved(result) => {
                self.refresh_snapshot();
                match result {
                    Ok(()) => self.toast("ok", "Список удалён", "Правила списка больше не используются."),
                    Err(e) => self.toast("error", "Не удалось удалить список", short(&e, 240)),
                }
            }
            BgMsg::AppsAdded { result, count } => {
                self.processes_adding = false;
                self.refresh_snapshot();
                match result {
                    Ok(()) => {
                        self.app_error.clear();
                        if self.dialog == "task-manager" {
                            self.process_selected.clear();
                            self.dialog.clear();
                        }
                        if count == 1 {
                            self.toast("ok", "Приложение добавлено", "Соединения этого процесса пойдут через VPN в режиме «Только выбранное».");
                        } else {
                            self.toast(
                                "ok",
                                "Приложения добавлены",
                                format!("Добавлено правил для приложений: {count}."),
                            );
                        }
                    }
                    Err(e) => {
                        self.app_error = e.clone();
                        self.toast("error", "Не удалось добавить приложение", short(&e, 240));
                    }
                }
            }
            BgMsg::Processes(result) => {
                self.processes_busy = false;
                match result {
                    Ok(processes) => {
                        let available: HashSet<String> = processes
                            .iter()
                            .map(|p| p.name.to_ascii_lowercase())
                            .collect();
                        self.process_selected.retain(|name| {
                            available.contains(name)
                                && !self.snapshot.app_rules.iter().any(|a| {
                                    a.process_name.eq_ignore_ascii_case(name)
                                })
                        });
                        self.processes = processes;
                        self.process_error = None;
                    }
                    Err(e) => {
                        self.process_error = Some(e.clone());
                        self.processes.clear();
                        self.process_selected.clear();
                        self.toast(
                            "error",
                            "Не удалось получить список программ",
                            short(&e, 240),
                        );
                    }
                }
            }
            BgMsg::AppRemoved(result) => {
                self.refresh_snapshot();
                if let Err(e) = result {
                    self.toast("error", "Не удалось удалить приложение", short(&e, 240));
                }
            }
            BgMsg::Forkop(result) => {
                self.lists_busy = false;
                self.refresh_snapshot();
                match result {
                    Ok(msg) => self.toast("ok", "Списки обновлены", short(&msg, 240)),
                    Err(e) => self.toast("error", "Не удалось обновить публичные списки", short(&e, 260)),
                }
            }
            BgMsg::Doctor { result, fix } => {
                self.doctor_running = false;
                self.refresh_snapshot();
                match result {
                    Ok(report) => {
                        let title = match report.verdict {
                            DoctorVerdict::Fixed => "Проверка и исправление завершены",
                            DoctorVerdict::Ok => "Всё в порядке",
                            DoctorVerdict::Failed => "Проблемы остались",
                            DoctorVerdict::Partial => "Проверка завершена частично",
                            DoctorVerdict::Diagnosed => "Диагностика завершена",
                        };
                        let tone = match report.verdict {
                            DoctorVerdict::Ok | DoctorVerdict::Fixed => "ok",
                            DoctorVerdict::Failed => "error",
                            _ => "warn",
                        };
                        let _ = fix;
                        self.toast(tone, title, short(&report.summary, 260));
                    }
                    Err(e) => self.toast("error", "Диагностика не завершилась", short(&e, 260)),
                }
            }
            BgMsg::UpdateChecked { id, result } => {
                let row = self.update_states.entry(id).or_default();
                row.checking = false;
                match result {
                    Ok(info) => {
                        row.info = Some(info);
                        row.error = None;
                    }
                    Err(e) => {
                        row.error = Some(e);
                    }
                }
            }
            BgMsg::ComponentUpdated { id, result } => {
                if let Some(row) = self.update_states.get_mut(&id) {
                    row.installing = false;
                    row.info = None;
                    row.error = None;
                }
                self.refresh_snapshot();
                match result {
                    Ok(msg) => {
                        self.toast("ok", "Компонент обновлён", short(&msg, 240));
                        self.check_update(id);
                    }
                    Err(e) => {
                        if let Some(row) = self.update_states.get_mut(&id) {
                            row.error = Some(e.clone());
                        }
                        self.toast("error", "Не удалось обновить компонент", short(&e, 260));
                    }
                }
            }
            BgMsg::AppStaged(result) => {
                self.app_staging = false;
                match result {
                    Ok(stage) => {
                        self.app_stage_error = None;
                        let version = stage.version.clone();
                        self.app_stage = Some(stage);
                        self.toast(
                            "ok",
                            "Обновление загружено и проверено",
                            format!("Версия {version} готова. Нажмите «Перезапустить и установить»."),
                        );
                    }
                    Err(e) => {
                        self.app_stage_error = Some(e.clone());
                        self.toast("error", "Не удалось подготовить обновление", short(&e, 240));
                    }
                }
            }
            BgMsg::SettingsSaved(result) => {
                self.settings_busy = false;
                match result {
                    Ok(()) => {
                        self.refresh_snapshot();
                        let current = self.state.current_settings();
                        match &self.settings_draft {
                            Some(draft) if draft == &current => {
                                self.settings_draft = None;
                                self.saved_until = Some(Instant::now() + Duration::from_millis(2200));
                                self.saved_seq += 1;
                            }
                            Some(_) => {}
                            None => {
                                self.saved_until = Some(Instant::now() + Duration::from_millis(2200));
                                self.saved_seq += 1;
                            }
                        }
                        if shelbythrone_lib::discord_droute::discord_running()
                            && (current.discord_helper
                                || shelbythrone_lib::discord_droute::any_integration_installed(
                                    &self.state.data_dir,
                                ))
                        {
                            ensure_discord_apply_when_closed(self.state.clone());
                        }
                    }
                    Err(e) => {
                        self.settings_draft = None;
                        self.settings_busy = false;
                        self.settings_error = Some(e.clone());
                        self.saved_until = None;
                        self.refresh_snapshot();
                        self.toast("error", "Не удалось сохранить настройки", short(&e, 260));
                    }
                }
            }
            BgMsg::DiscordSwitched(result) => {
                self.settings_busy = false;
                self.discord_switching = false;
                self.refresh_snapshot();
                match result {
                    Ok(msg) => {
                        self.settings_draft = None;
                        self.settings_error = None;
                        self.saved_until = Some(Instant::now() + Duration::from_millis(2200));
                        self.saved_seq += 1;
                        self.toast("ok", "Discord: выбор сохранён", short(&msg, 260));
                    }
                    Err(e) => {
                        self.settings_draft = None;
                        self.settings_error = Some(e.clone());
                        self.saved_until = None;
                        self.refresh_snapshot();
                        self.toast("error", "Не удалось переключить Discord", short(&e, 300));
                    }
                }
            }
            BgMsg::Logs(result) => {
                self.logs_busy = false;
                match result {
                    Ok(lines) => {
                        self.logs_text = lines.join("\n");
                    }
                    Err(e) => {
                        self.logs_text = format!("Не удалось прочитать журнал: {e}");
                    }
                }
            }
            BgMsg::Backup { result, imported } => {
                self.refresh_snapshot();
                self.settings_draft = None;
                match result {
                    Ok(msg) => self.toast(
                        "ok",
                        if imported { "Настройки импортированы" } else { "Резервная копия сохранена" },
                        short(&msg, 240),
                    ),
                    Err(e) => self.toast(
                        "error",
                        if imported { "Не удалось импортировать настройки" } else { "Не удалось сохранить резервную копию" },
                        short(&e, 260),
                    ),
                }
            }
            BgMsg::RestartReady(result) => match result {
                Ok(()) => {
                    self.quit_started = true;
                    self.tray_state = None;
                    let _ = self.ui.hide();
                    let _ = slint::quit_event_loop();
                }
                Err(e) => {
                    self.toast("error", "Не удалось перезапустить ShelbyThrone", short(&e, 240));
                }
            },
            BgMsg::ElevationReady(result) => match result {
                Ok(()) => {
                    // Старый экземпляр уже остановил ядро и вернул прокси.
                    // Elevated-копия ждёт наш PID и продолжит запуск сама.
                    self.quit_started = true;
                    self.tray_state = None;
                    let _ = self.ui.hide();
                    let _ = slint::quit_event_loop();
                }
                Err(e) => {
                    self.elevating = false;
                    self.toast(
                        "error",
                        "Не удалось перезапустить ShelbyThrone",
                        short(&e, 300),
                    );
                }
            },
        }
    }

    fn finish_import(&mut self, title: &str, res: ImportAddResult) {
        if res.imported > 0 {
            self.dialog.clear();
            self.toast("ok", title.to_string(), format!("Добавлено профилей: {}.", res.imported));
        }
        if res.failed > 0 {
            let first = res.errors.first().cloned().unwrap_or_else(|| "Не удалось распознать часть строк.".into());
            self.toast("warn", "Не все строки распознаны", short(&first, 240));
        } else if res.imported == 0 {
            self.toast("error", title.to_string(), "Не найдено ни одного профиля.");
        }
    }

    fn refresh_ui(&mut self) {
        self.refresh_tray();
        let appearance = self.snapshot.settings.appearance.clone();
        let theme = self.ui.global::<Theme>();
        if theme.get_name().as_str() != appearance {
            theme.set_name(appearance.into());
        }
        let view = self.make_view();
        if self.last_view.as_ref() != Some(&view) {
            self.last_view = Some(view.clone());
            self.ui.global::<Data>().set_view(view);
        }

        let profiles = self.make_profiles();
        if self.last_profiles.as_ref() != Some(&profiles) {
            self.last_profiles = Some(profiles.clone());
            self.ui
                .global::<Data>()
                .set_profiles(ModelRc::new(VecModel::from(profiles)));
        }

        let subscriptions = self.make_subscriptions();
        if self.last_subscriptions.as_ref() != Some(&subscriptions) {
            self.last_subscriptions = Some(subscriptions.clone());
            self.ui
                .global::<Data>()
                .set_subscriptions(ModelRc::new(VecModel::from(subscriptions)));
        }

        let rule_sets = self.make_rule_sets();
        if self.last_rule_sets.as_ref() != Some(&rule_sets) {
            self.last_rule_sets = Some(rule_sets.clone());
            let group = |name: &str| -> Vec<RuleSetRow> {
                rule_sets
                    .iter()
                    .filter(|r| r.group.as_str() == name)
                    .cloned()
                    .collect()
            };
            let data = self.ui.global::<Data>();
            data.set_shelby_rule_sets(ModelRc::new(VecModel::from(group("shelby"))));
            data.set_public_rule_sets(ModelRc::new(VecModel::from(group("public"))));
            data.set_own_rule_sets(ModelRc::new(VecModel::from(group("own"))));
        }

        let domains = self.make_domains();
        if self.last_domains.as_ref() != Some(&domains) {
            self.last_domains = Some(domains.clone());
            self.ui
                .global::<Data>()
                .set_domain_rules(ModelRc::new(VecModel::from(domains)));
        }

        let apps = self.make_apps();
        if self.last_apps.as_ref() != Some(&apps) {
            self.last_apps = Some(apps.clone());
            self.ui
                .global::<Data>()
                .set_app_rules(ModelRc::new(VecModel::from(apps)));
        }

        let processes = self.make_processes();
        if self.last_processes.as_ref() != Some(&processes) {
            self.last_processes = Some(processes.clone());
            self.ui
                .global::<Data>()
                .set_processes(ModelRc::new(VecModel::from(processes)));
        }

        let components = self.make_components();
        if self.last_components.as_ref() != Some(&components) {
            self.last_components = Some(components.clone());
            self.ui
                .global::<Data>()
                .set_components(ModelRc::new(VecModel::from(components)));
        }

        let steps = self.make_doctor_steps();
        if self.last_doctor_steps.as_ref() != Some(&steps) {
            self.last_doctor_steps = Some(steps.clone());
            self.ui
                .global::<Data>()
                .set_doctor_steps(ModelRc::new(VecModel::from(steps)));
        }

        let toasts: Vec<ToastRow> = self
            .toasts
            .iter()
            .map(|t| ToastRow {
                id: t.id.clone().into(),
                title: t.title.clone().into(),
                message: t.message.clone().into(),
                tone: t.tone.into(),
            })
            .collect();
        if self.last_toasts.as_ref() != Some(&toasts) {
            self.last_toasts = Some(toasts.clone());
            self.ui
                .global::<Data>()
                .set_toasts(ModelRc::new(VecModel::from(toasts)));
        }
    }

    fn refresh_tray(&mut self) {
        let model = tray::TrayModel::from_snapshot(&self.snapshot);
        if let Some((tray, last)) = &mut self.tray_state {
            if *last != model {
                let icon_changed = last.connected != model.connected;
                tray.set_menu(Some(Box::new(tray::build_menu(&model))));
                if icon_changed {
                    let _ = tray.set_icon(tray::tray_icon(model.connected));
                    let _ = tray.set_tooltip(Some(tray::tooltip(model.connected)));
                }
                *last = model;
            }
        }
    }

    fn make_view(&self) -> View {
        let snap = &self.snapshot;
        let settings = self.current_settings();
        let phase = snap.status.phase;
        let running = phase == CorePhase::Running;
        let active = snap
            .profiles
            .iter()
            .find(|p| Some(&p.id) == snap.active_profile_id.as_ref());
        let has_profile = active.is_some();

        let (hero_title, hero_sub, secure_label, state_kind) = match phase {
            CorePhase::Running => (
                "VPN включён",
                format!("{} · нажмите, чтобы остановить", fmt_duration(snap.status.uptime_secs)),
                "ЗАЩИЩЕНО",
                "ok",
            ),
            CorePhase::Starting => (
                "Подключаемся…",
                "Обычно это занимает несколько секунд".to_string(),
                "ПОДКЛЮЧЕНИЕ",
                "warn",
            ),
            CorePhase::Stopping => (
                "Отключаемся…",
                "Возвращаем системный прокси в исходное состояние".to_string(),
                "ОТКЛЮЧЕНИЕ",
                "warn",
            ),
            CorePhase::Error => (
                "Проверьте подключение",
                short(snap.status.last_error.as_deref().unwrap_or("Откройте диагностику, чтобы найти причину."), 130),
                "ОШИБКА",
                "error",
            ),
            CorePhase::Stopped => {
                if !has_profile {
                    (
                        "Добавьте профиль",
                        "Вставьте ссылку или подписку — ShelbyThrone разберёт её сам".to_string(),
                        "НЕ ПОДКЛЮЧЕНО",
                        "neutral",
                    )
                } else {
                    (
                        "VPN выключен",
                        "Нажмите большую кнопку, чтобы подключиться".to_string(),
                        "НЕ ПОДКЛЮЧЕНО",
                        "neutral",
                    )
                }
            }
        };

        let stack = tun_stack_label(settings.tun_stack);
        let tech_label = if settings.tun_enabled {
            format!("TUN · {stack}")
        } else {
            "Системный прокси".to_string()
        };
        let tun_label = if settings.tun_enabled {
            format!("TUN · {stack}")
        } else {
            "Системный прокси".to_string()
        };

        let server_name = active
            .map(|p| p.name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if has_profile {
                    "Профиль".to_string()
                } else {
                    "Профиль не выбран".to_string()
                }
            });
        let server_meta = active
            .map(|p| {
                let country = country_name(p);
                match p.latency_ms {
                    Some(v) => format!("{country} · {v} мс"),
                    None => country,
                }
            })
            .unwrap_or_else(|| {
                if has_profile {
                    "Откройте список и выберите сервер".to_string()
                } else {
                    "Добавьте ссылку или подписку".to_string()
                }
            });
        let server_note = active
            .map(|p| {
                let country = profile_country_code(p);
                match p.latency_ms {
                    Some(v) => format!("{country} · {v} мс"),
                    None => country,
                }
            })
            .unwrap_or_else(|| "добавьте профиль".to_string());
        let route_title = match settings.mode {
            RouteMode::Selected => "Только выбранное — через VPN",
            RouteMode::Full => "Весь трафик — через VPN",
            RouteMode::Direct => "Напрямую, без VPN",
        }
        .to_string();
        let route_desc = match settings.mode {
            RouteMode::Selected => if settings.tun_enabled {
                "TUN: списки, домены и приложения — в VPN. Остальное идёт напрямую."
            } else {
                "Системный прокси: выбранные сайты и приложения — в VPN. Остальное — напрямую."
            },
            RouteMode::Full => if settings.tun_enabled {
                "TUN перехватывает соединения всех приложений. Правила и исключения не нужны."
            } else {
                "Весь трафик приложений, которые читают системный прокси Windows, идёт через VPN."
            },
            RouteMode::Direct => "VPN-ядро не используется: трафик идёт мимо VPN.",
        }
        .to_string();
        let route_flow = match settings.mode {
            RouteMode::Selected => "выбранное",
            RouteMode::Full => "весь трафик",
            RouteMode::Direct => "напрямую",
        }
        .to_string();
        let route_note = match settings.mode {
            RouteMode::Selected => format!(
                "Свои правила: доменов — {} · приложений — {}",
                snap.domain_rules.len(),
                snap.app_rules.len()
            ),
            RouteMode::Full => if settings.tun_enabled {
                "Правила и приложения в этом режиме не используются".to_string()
            } else {
                "Системный прокси: ядро применяет маршрутизацию и DNS".to_string()
            },
            RouteMode::Direct => "VPN-ядро не используется для маршрутизации".to_string(),
        };
        // Честная подпись последнего узла: в выборочном режиме через VPN идёт
        // только выбранное, а не весь интернет.
        let internet_note = if !running {
            "напрямую"
        } else if settings.mode == RouteMode::Full {
            "через VPN"
        } else {
            "по правилам"
        };
        let active_lists = match settings.mode {
            RouteMode::Selected => {
                let mut names: Vec<&str> = snap
                    .rule_sets
                    .iter()
                    .filter(|r| r.enabled)
                    .map(|r| r.name.as_str())
                    .collect();
                if names.is_empty() {
                    "Ни один список не выбран".to_string()
                } else if names.len() > 4 {
                    let shown = names.len() - 4;
                    names.truncate(4);
                    format!("{} · ещё {}", names.join(" · "), shown)
                } else {
                    names.join(" · ")
                }
            }
            RouteMode::Full => "В полном режиме списки не используются".to_string(),
            RouteMode::Direct => "VPN выключен — списки не применяются".to_string(),
        };

        let electron_version = snap
            .cores
            .droute_electron
            .version
            .clone()
            .unwrap_or_else(|| "не установлен".to_string());
        let phoenix_version = snap
            .cores
            .droute_phoenix
            .version
            .clone()
            .unwrap_or_else(|| "не установлен".to_string());
        let clients = shelbythrone_lib::discord_droute::detected_clients();
        let client_names = clients
            .iter()
            .map(|c| c.label)
            .collect::<Vec<_>>()
            .join(" · ");
        let electron_detected = clients
            .iter()
            .any(|c| c.kind == shelbythrone_lib::discord_droute::ClientKind::Electron);
        let phoenix_detected = clients
            .iter()
            .any(|c| c.kind == shelbythrone_lib::discord_droute::ClientKind::Phoenix);
        let selected_branch = settings.discord_branch;
        let selected_detected = match selected_branch {
            DiscordBranch::Electron => electron_detected,
            DiscordBranch::Phoenix => phoenix_detected,
        };
        let missing_resources = match selected_branch {
            DiscordBranch::Electron => !snap.cores.droute_electron.available,
            DiscordBranch::Phoenix => !snap.cores.droute_phoenix.available,
        };
        let pending = shelbythrone_lib::discord_droute::pending_clients(selected_branch);
        let any_installed =
            shelbythrone_lib::discord_droute::any_integration_installed(std::path::Path::new(
                &snap.data_dir,
            ));
        let other_installed = shelbythrone_lib::discord_droute::other_branch_installed(
            selected_branch,
            std::path::Path::new(&snap.data_dir),
        );
        let branch_name = match selected_branch {
            DiscordBranch::Electron => "Discord Electron (обычный)",
            DiscordBranch::Phoenix => "Discord Phoenix / Sunbird",
        };
        let branch_title = selected_branch.title();
        let cleanup_pending = other_installed || (!selected_detected && any_installed);
        let discord_version = if electron_detected {
            electron_version.clone()
        } else {
            phoenix_version.clone()
        };
        let (discord_status_title, discord_status_detail) = if self.discord_switching && settings.discord_helper {
            (
                "Применяю ветку Discord…".to_string(),
                "Закрываю открытый клиент (если нужно), применяю droute выбранной ветки и запускаю нужный Discord.".to_string(),
            )
        } else if !settings.discord_helper {
            (
                "Discord через VPN выключен".to_string(),
                "Discord подчиняется общим правилам маршрутизации и выбранным спискам.".to_string(),
            )
        } else if clients.is_empty() {
            (
                "Discord не найден".to_string(),
                "Установите обычный Discord (Electron) или Phoenix / Sunbird и перезапустите ShelbyThrone.".to_string(),
            )
        } else if !selected_detected && cleanup_pending {
            (
                format!("{branch_title} не найден"),
                format!(
                    "Выбран {branch_title}, но прежний droute ещё подключён. Закройте Discord или перезапустите ShelbyThrone — приложение снова применит выбранную ветку. Установлены: {client_names}."
                ),
            )
        } else if !selected_detected {
            (
                format!("{branch_title} не найден"),
                format!(
                    "Выбран {branch_title}. Установите этот Discord, затем переключите тумблер ветки или перезапустите ShelbyThrone. Сейчас установлены: {client_names}."
                ),
            )
        } else if missing_resources {
            (
                "droute не найден".to_string(),
                "Откройте вкладку «Обновления» и обновите droute.".to_string(),
            )
        } else if pending.is_empty() && !cleanup_pending {
            (
                "droute активен".to_string(),
                format!("{branch_name} подключён: голос, видео и демонстрация экрана идут через VPN."),
            )
        } else if pending.is_empty() {
            (
                "Выбор ветки ещё не применён".to_string(),
                format!(
                    "Выбран {branch_title}, но прежний droute ещё подключён. Закройте Discord или перезапустите ShelbyThrone — приложение применит выбранную ветку."
                ),
            )
        } else {
            let pending_detail = if shelbythrone_lib::discord_droute::discord_running() {
                format!(
                    "Выбран {branch_title}. Закройте Discord — ShelbyThrone сам применит droute выбранной ветки."
                )
            } else {
                format!(
                    "Выбран {branch_title}. Перезапустите ShelbyThrone — приложение повторит установку droute."
                )
            };
            (
                "droute готов к запуску".to_string(),
                pending_detail,
            )
        };
        // В строке состояния показываем только выбранную ветку. Даже если
        // установлены оба Discord, список найденных клиентов здесь не нужен:
        // пользователь должен видеть, какая ветка активна сейчас.
        let discord_active = settings.discord_helper
            && !self.discord_switching
            && selected_detected
            && !missing_resources
            && pending.is_empty()
            && !cleanup_pending;
        let discord_clients = discord_branch_summary(
            discord_active,
            self.discord_switching,
            !clients.is_empty(),
            selected_branch,
        );

        let app_state = self.update_states.get(&ComponentId::App);
        let app_info = app_state.and_then(|s| s.info.as_ref());
        let app_checked = app_info.is_some();
        let app_checking = app_state.map(|s| s.checking).unwrap_or(false);
        let app_available = app_info.map(|i| i.available).unwrap_or(false);
        let app_latest = app_info
            .map(|i| i.latest_version.clone())
            .unwrap_or_else(|| snap.version.clone());
        let installed = app_info
            .and_then(|i| i.installed_version.clone())
            .unwrap_or_else(|| snap.version.clone());
        let app_status = if app_available {
            format!("Установлена {installed}")
        } else if app_info.is_some() {
            format!("Установлена {installed} · актуальная версия")
        } else if app_state.and_then(|s| s.error.as_ref()).is_some() {
            "Не удалось проверить обновления".to_string()
        } else {
            "Проверим официальный релиз".to_string()
        };
        let app_notes = app_info.map(|i| notes_preview(&i.notes)).unwrap_or_default();
        let app_size = app_info
            .map(|i| format!("{:.1} МБ", i.size_bytes as f64 / 1_048_576.0).replace('.', ","))
            .unwrap_or_default();

        let update_count = self
            .update_states
            .values()
            .filter(|r| r.info.as_ref().map(|i| i.available).unwrap_or(false))
            .count() as i32;
        let any_checking = self.update_states.values().any(|r| r.checking);
        let any_installing = self.update_states.values().any(|r| r.installing);
        let updating_id = self
            .update_states
            .iter()
            .find(|(_, r)| r.installing)
            .map(|(id, _)| id.key())
            .unwrap_or("")
            .to_string();
        let updates_error = self
            .update_states
            .values()
            .find_map(|r| r.error.clone())
            .map(|e| short(&e, 320))
            .unwrap_or_default();
        let has_update = update_count > 0;
        let update_badge = if let Some(info) = self
            .update_states
            .get(&ComponentId::App)
            .and_then(|s| s.info.as_ref())
            .filter(|i| i.available)
        {
            format!("Обновление {}", info.latest_version)
        } else if update_count > 0 {
            format!("Обновлений: {update_count}")
        } else if any_checking {
            "Проверяем…".to_string()
        } else {
            "Обновления".to_string()
        };

        let (doctor_has_report, doctor_title, doctor_summary, doctor_verdict, doctor_when, doctor_log) =
            match &snap.doctor {
                Some(report) => {
                    let verdict = match report.verdict {
                        DoctorVerdict::Ok | DoctorVerdict::Fixed => "ok",
                        DoctorVerdict::Failed => "error",
                        _ => "warn",
                    };
                    (
                        true,
                        report.title.clone(),
                        report.summary.clone(),
                        verdict.to_string(),
                        format!("Проверка завершена · шагов: {}", report.steps.len()),
                        report.technical_log.join("\n"),
                    )
                }
                None => (false, String::new(), String::new(), "warn".to_string(), String::new(), String::new()),
            };

        let save_state = if self.settings_busy || self.settings_draft.is_some() {
            "saving"
        } else if self.settings_error.is_some() {
            "error"
        } else if self.saved_until.is_some() {
            "saved"
        } else {
            ""
        };
        let shelby_list_count = snap
            .rule_sets
            .iter()
            .filter(|r| rule_set_group(r) == "shelby")
            .count() as i32;
        let public_list_count = snap
            .rule_sets
            .iter()
            .filter(|r| rule_set_group(r) == "public")
            .count() as i32;
        let own_list_count = snap
            .rule_sets
            .iter()
            .filter(|r| rule_set_group(r) == "own")
            .count() as i32;
        let server_country_code = active
            .map(|p| profile_country_code(p))
            .unwrap_or_default();
        let has_server_flag = has_profile && flags::supports(&server_country_code);
        let server_flag = if has_server_flag {
            flags::image_for(&server_country_code)
        } else {
            slint::Image::default()
        };
        let primary_count = snap.profiles.iter().filter(|p| p.primary).count();
        let reserve_count = snap.profiles.len().saturating_sub(primary_count);
        let role_summary = if snap.profiles.is_empty() {
            String::new()
        } else {
            format!("Основных: {primary_count} · резервных: {reserve_count}")
        };
        let role_hint = if snap.profiles.is_empty() {
            "Роли появятся после добавления профилей.".to_string()
        } else if snap.profiles.len() < 2 {
            "Для автопереключения нужен второй профиль: основной — рабочий сервер, резервный — запасной на случай его обрыва.".to_string()
        } else if primary_count == 0 {
            "Основного сервера нет. Нажмите «Резервный» в строке нужного профиля, чтобы сделать его основным.".to_string()
        } else if reserve_count == 0 {
            "Резерва нет: при обрыве ShelbyThrone сможет перейти только на другой основной, если он есть. Нажмите «Основной» в строке запасного профиля, чтобы сделать его резервным.".to_string()
        } else {
            "Основной — приоритетный сервер: с него начинается подключение. Если он перестанет отвечать, ShelbyThrone сам перейдёт на резервный. Когда основной снова оживёт — вернётся на него. Нажмите на метку роли в строке, чтобы её изменить.".to_string()
        };

        View {
            page: self.page.clone().into(),
            settings_tab: self.settings_tab.clone().into(),
            rules_tab: self.rules_tab.clone().into(),
            dialog: self.dialog.clone().into(),
            appearance: settings.appearance.clone().into(),
            is_connected: running,
            is_busy: self.connect_busy || matches!(phase, CorePhase::Starting | CorePhase::Stopping),
            phase: format!("{phase:?}").to_lowercase().into(),
            is_admin: snap.is_admin,
            version: snap.version.clone().into(),
            portable: snap.portable,
            data_dir: snap.data_dir.clone().into(),
            has_profile,
            has_profiles: !snap.profiles.is_empty(),
            profile_count: snap.profiles.len() as i32,
            active_profile_id: snap.active_profile_id.clone().unwrap_or_default().into(),
            role_summary: role_summary.into(),
            role_hint: role_hint.into(),
            hero_title: hero_title.into(),
            hero_sub: hero_sub.into(),
            secure_label: secure_label.into(),
            state_kind: state_kind.into(),
            tech_label: tech_label.into(),
            server_name: server_name.into(),
            server_meta: server_meta.into(),
            server_protocol: active.map(|p| p.protocol.clone()).unwrap_or_default().into(),
            server_country: server_country_code.into(),
            server_flag,
            has_server_flag,
            latency: active
                .and_then(|p| p.latency_ms)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".to_string())
                .into(),
            rx_text: fmt_bytes(snap.status.download_bytes).into(),
            tx_text: fmt_bytes(snap.status.upload_bytes).into(),
            rate_text: fmt_mbit(snap.status.download_rate + snap.status.upload_rate).into(),
            rate_unit: "Мбит/с".into(),
            mode: settings.mode.as_str().into(),
            transport: if settings.tun_enabled { "tun" } else { "system" }.into(),
            tun_stack: tun_stack_key(settings.tun_stack).into(),
            route_title: route_title.into(),
            route_desc: route_desc.into(),
            route_flow: route_flow.into(),
            route_note: route_note.into(),
            active_lists: active_lists.into(),
            tun_label: tun_label.into(),
            server_label: active.map(|p| p.name.clone()).unwrap_or_else(|| "Сервер не выбран".into()).into(),
            server_note: server_note.into(),
            internet_note: internet_note.into(),
            discord_enabled: settings.discord_helper,
            discord_branch: settings.discord_branch.as_str().into(),
            discord_electron_detected: electron_detected,
            discord_phoenix_detected: phoenix_detected,
            discord_status_title: discord_status_title.into(),
            discord_status_detail: discord_status_detail.into(),
            discord_version: discord_version.into(),
            discord_electron_version: electron_version.into(),
            discord_phoenix_version: phoenix_version.into(),
            discord_clients: discord_clients.into(),
            save_state: save_state.into(),
            settings_error: self.settings_error.clone().unwrap_or_default().into(),
            settings_busy: self.settings_busy,
            mixed_port: settings.mixed_port.to_string().into(),
            clash_port: settings.clash_port.to_string().into(),
            mtu: settings.mtu.to_string().into(),
            dns_mode: match settings.dns_mode {
                DnsMode::System => "system",
                DnsMode::Https => "https",
                DnsMode::Udp => "udp",
                DnsMode::Tcp => "tcp",
            }
            .into(),
            dns_server: settings.dns_server.clone().into(),
            log_level: settings.log_level.as_str().into(),
            allow_lan: settings.allow_lan,
            auto_connect: settings.auto_connect,
            auto_switch: settings.auto_switch,
            launch_at_login: settings.launch_at_login,
            start_minimized: settings.start_minimized,
            tun_fallback: settings.tun_fallback,
            domain_kind: domain_kind_label(self.domain_kind).into(),
            update_badge: update_badge.into(),
            update_count,
            has_update,
            update_checking: any_checking,
            updates_checked: self.update_check_started,
            updates_error: updates_error.into(),
            updating_id: updating_id.into(),
            any_installing,
            app_version: snap.version.clone().into(),
            app_latest: app_latest.into(),
            app_available,
            app_checking,
            app_checked,
            app_staging: self.app_staging,
            app_staged: self.app_stage.is_some(),
            app_stage_error: self.app_stage_error.clone().unwrap_or_default().into(),
            app_status: app_status.into(),
            app_notes: app_notes.into(),
            app_size: app_size.into(),
            app_release_date: "".into(),
            doctor_running: self.doctor_running,
            doctor_has_report,
            doctor_verdict: doctor_verdict.into(),
            doctor_title: doctor_title.into(),
            doctor_summary: doctor_summary.into(),
            doctor_when: doctor_when.into(),
            doctor_fix_applied: snap.doctor.as_ref().map(|d| d.fix_applied).unwrap_or(false),
            doctor_log_open: self.doctor_log_open,
            doctor_log: doctor_log.into(),
            logs_text: self.logs_text.clone().into(),
            logs_busy: self.logs_busy,
            lists_busy: self.lists_busy,
            domain_count: snap.domain_rules.len() as i32,
            app_count: snap.app_rules.len() as i32,
            rules_count: snap.rule_sets.len() as i32,
            shelby_list_count,
            public_list_count,
            own_list_count,
            processes_busy: self.processes_busy,
            processes_adding: self.processes_adding,
            process_count: self.processes.len() as i32,
            process_selected: self.process_selected.len() as i32,
            process_error: self.process_error.clone().unwrap_or_default().into(),
            status_hint: "".into(),
            top_note: "".into(),
            domain_error: self.domain_error.clone().into(),
            app_error: self.app_error.clone().into(),
            qa_mode: false,
        }
    }

    fn make_profiles(&self) -> Vec<ProfileRow> {
        let active = self.snapshot.active_profile_id.clone();
        self.snapshot
            .profiles
            .iter()
            .map(|p| {
                let country = profile_country_code(p);
                let has_flag = flags::supports(&country);
                let latency = match (p.latency_ms, p.tested_at) {
                    (Some(ms), _) => format!("{ms} мс"),
                    (None, Some(_)) => "нет ответа".to_string(),
                    (None, None) => "—".to_string(),
                };
                ProfileRow {
                    id: p.id.clone().into(),
                    name: p.name.clone().into(),
                    meta: format!("{} · {}:{}", p.protocol, p.server, p.port).into(),
                    protocol: p.protocol.clone().into(),
                    server: p.server.clone().into(),
                    country: country.into(),
                    latency: latency.into(),
                    active: active.as_deref() == Some(p.id.as_str()),
                    testing: self.testing_profiles.contains(&p.id),
                    flag: if has_flag {
                        flags::image_for(&profile_country_code(p))
                    } else {
                        slint::Image::default()
                    },
                    has_flag,
                    primary: p.primary,
                }
            })
            .collect()
    }

    fn make_subscriptions(&self) -> Vec<SubscriptionRow> {
        let now = now_ms();
        self.snapshot
            .subscriptions
            .iter()
            .map(|s| SubscriptionRow {
                id: s.id.clone().into(),
                name: s.name.clone().into(),
                url: s.url.clone().into(),
                count: format!(
                    "{} {}",
                    s.profile_count,
                    plural_ru(s.profile_count as u64, "профиль", "профиля", "профилей")
                )
                .into(),
                updated: if s.updated_at == 0 {
                    "ещё не обновлялась".to_string()
                } else {
                    format!("обновлена {}", fmt_relative(now, s.updated_at))
                }
                .into(),
                error: s.last_error.clone().unwrap_or_default().into(),
                busy: self.busy_subscriptions.contains(&s.id),
            })
            .collect()
    }
    fn make_rule_sets(&self) -> Vec<RuleSetRow> {
        self.snapshot
            .rule_sets
            .iter()
            .map(|r| RuleSetRow {
                id: r.id.clone().into(),
                name: r.name.clone().into(),
                desc: r.description.clone().into(),
                category: rule_category_label(&r.category, &r.source).into(),
                group: rule_set_group(r).into(),
                entries: r
                    .entry_count
                    .map(|n| format!("{n} записей"))
                    .unwrap_or_else(|| fmt_bytes(r.size_bytes))
                    .into(),
                enabled: r.enabled,
                removable: matches!(r.source.as_str(), "local" | "import") || matches!(r.category.as_str(), "local" | "imported"),
            })
            .collect()
    }

    fn make_processes(&self) -> Vec<ProcessRow> {
        let mut rows: Vec<ProcessRow> = self
            .processes
            .iter()
            .map(|p| {
                let key = p.name.to_ascii_lowercase();
                let already_added = self
                    .snapshot
                    .app_rules
                    .iter()
                    .any(|a| a.process_name.eq_ignore_ascii_case(&p.name));
                ProcessRow {
                    name: p.name.clone().into(),
                    path: p.path.clone().into(),
                    initial: process_initial(&p.name).into(),
                    instances: if p.instances > 1 {
                        format!(
                            "{} {}",
                            p.instances,
                            plural_ru(p.instances as u64, "копия", "копии", "копий")
                        )
                        .into()
                    } else {
                        "".into()
                    },
                    selected: !already_added && self.process_selected.contains(&key),
                    already_added,
                }
            })
            .collect();
        // Уже добавленные программы не исчезают из списка, но уходят вниз,
        // чтобы вверху оставались только доступные для выбора.
        rows.sort_by_key(|r| r.already_added);
        rows
    }

    fn make_domains(&self) -> Vec<DomainRow> {
        self.snapshot
            .domain_rules
            .iter()
            .map(|d| DomainRow {
                id: d.id.clone().into(),
                value: d.value.clone().into(),
                kind_label: domain_kind_label(d.kind).into(),
            })
            .collect()
    }

    fn make_apps(&self) -> Vec<AppRow> {
        self.snapshot
            .app_rules
            .iter()
            .map(|a| AppRow {
                id: a.id.clone().into(),
                process_name: a.process_name.clone().into(),
                path: a.path.clone().unwrap_or_default().into(),
            })
            .collect()
    }

    fn make_components(&self) -> Vec<ComponentRow> {
        ComponentId::COMPONENTS
            .iter()
            .map(|id| {
                let core = core_info(&self.snapshot, *id);
                let state = self.update_states.get(id);
                let installed = core.map(|c| c.available).unwrap_or(false);
                let version = core
                    .and_then(|c| c.version.clone())
                    .or_else(|| state.and_then(|s| s.info.as_ref()).and_then(|i| i.installed_version.clone()))
                    .unwrap_or_else(|| "—".to_string());
                let latest = state
                    .and_then(|s| s.info.as_ref())
                    .map(|i| i.latest_version.clone())
                    .unwrap_or_else(|| version.clone());
                let checking = state.map(|s| s.checking).unwrap_or(false);
                let installing = state.map(|s| s.installing).unwrap_or(false);
                let can_update = state
                    .and_then(|s| s.info.as_ref())
                    .map(|i| i.available)
                    .unwrap_or(false);
                let error = state.and_then(|s| s.error.clone());
                let checked = state.and_then(|s| s.info.as_ref()).is_some();
                let (status, tone): (String, &'static str) = if installing {
                    ("обновляем…".into(), "warn")
                } else if checking {
                    ("проверяем…".into(), "neutral")
                } else if let Some(e) = &error {
                    (format!("ошибка: {}", short(e, 58)), "error")
                } else if !installed {
                    ("не найден".into(), "error")
                } else if can_update {
                    ("есть обновление".into(), "warn")
                } else if state.and_then(|s| s.info.as_ref()).is_some() {
                    ("актуально".into(), "ok")
                } else {
                    ("не проверялось".into(), "neutral")
                };
                let progress = if installing {
                    "Загрузка и проверка".to_string()
                } else if let Some(e) = &error {
                    short(e, 90)
                } else {
                    String::new()
                };
                ComponentRow {
                    id: id.key().into(),
                    kind: id.key().into(),
                    name: id.title().into(),
                    subtitle: id.description().into(),
                    version: version.into(),
                    latest: latest.into(),
                    status: status.into(),
                    tone: tone.into(),
                    can_update,
                    busy: installing,
                    progress: progress.into(),
                    channel: match id {
                        ComponentId::SingBox | ComponentId::Xray => "стабильный",
                        ComponentId::DrouteElectron => "Electron",
                        ComponentId::DroutePhoenix => "Phoenix · RC",
                        ComponentId::App => "",
                    }
                    .into(),
                    installed,
                    repo: id.repo().unwrap_or("").into(),
                    checked,
                }
            })
            .collect()
    }

    fn make_doctor_steps(&self) -> Vec<DoctorStepRow> {
        let Some(report) = &self.snapshot.doctor else {
            return Vec::new();
        };
        report
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let (label, tone) = match s.status {
                    DoctorStepStatus::Ok => ("OK", "ok"),
                    DoctorStepStatus::Fixed => ("исправлено", "ok"),
                    DoctorStepStatus::Issue => ("замечание", "warn"),
                    DoctorStepStatus::Failed => ("ошибка", "error"),
                    DoctorStepStatus::Skipped => ("пропущено", "neutral"),
                };
                DoctorStepRow {
                    number: (i + 1).to_string().into(),
                    title: s.title.clone().into(),
                    detail: s.detail.clone().into(),
                    before: s.before.clone().into(),
                    after: s.after.clone().into(),
                    status: label.into(),
                    tone: tone.into(),
                }
            })
            .collect()
    }

    fn spawn_connection(&mut self, connecting: bool, auto: bool) {
        if self.connect_busy {
            return;
        }
        self.connect_busy = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-connect".into())
            .spawn(move || {
                if auto {
                    state.log("info", "Автоподключение при запуске приложения");
                }
                let result = if connecting {
                    state.connect_blocking()
                } else {
                    state.disconnect_blocking()
                };
                let _ = tx.send(BgMsg::Connection { result, connecting });
            });
    }

    fn handle_action(&mut self, command: &str, arg: &str) {
        match command {
            "toggle" => self.act_toggle(),
            "navigate" => {
                self.dialog.clear();
                match arg {
                    "home" => self.page = "home".into(),
                    "rules" | "ruleset" | "apps" => {
                        self.page = "rules".into();
                        self.rules_tab = match arg {
                            "apps" => "apps",
                            _ => "lists",
                        }
                        .into();
                    }
                    "doctor" | "diagnostics" => self.page = "diagnostics".into(),
                    "settings" => self.page = "settings".into(),
                    "updates" => {
                        self.page = "settings".into();
                        self.settings_tab = "updates".into();
                    }
                    _ => {}
                }
            }
            "settings-tab" => {
                self.page = "settings".into();
                self.settings_tab = arg.to_string();
            }
            "rules-tab" => {
                self.page = "rules".into();
                self.rules_tab = arg.to_string();
            }
            "go-updates" => {
                self.page = "settings".into();
                self.settings_tab = "updates".into();
                self.dialog.clear();
            }
            "go-settings" => {
                self.page = "settings".into();
                self.settings_tab = if arg.is_empty() { "updates".into() } else { arg.to_string() };
                self.dialog.clear();
            }
            "dialog" => self.open_dialog(arg),
            "mode" => {
                let mode = match arg {
                    "full" => RouteMode::Full,
                    "selected" => RouteMode::Selected,
                    "direct" => RouteMode::Direct,
                    _ => return,
                };
                let mut s = self.current_settings();
                if s.mode != mode {
                    s.mode = mode;
                    self.apply_settings_edit(s);
                }
            }
            "transport" => {
                let mut s = self.current_settings();
                match arg {
                    "tun" => {
                        if !self.snapshot.is_admin {
                            let connect_after = matches!(
                                self.snapshot.status.phase,
                                CorePhase::Running | CorePhase::Starting
                            );
                            self.request_elevated_restart(connect_after);
                            return;
                        }
                        s.tun_enabled = true;
                        s.system_proxy = true;
                    }
                    "system" => {
                        s.tun_enabled = false;
                        s.system_proxy = true;
                    }
                    _ => return,
                }
                self.apply_settings_edit(s);
            }
            "setting" => self.setting_action(arg),
            "discord" => {
                let mut s = self.current_settings();
                s.discord_helper = arg == "true";
                self.apply_settings_edit(s);
            }
            "discord-branch" => self.switch_discord_branch(arg),
            "domain-kind" => {
                self.domain_kind = next_domain_kind(self.domain_kind);
            }
            "add-domain" => self.add_domain(arg),
            "remove-domain" => self.remove_domain(arg),
            "rule-set" => {
                let Some((id, value)) = arg.split_once('|') else { return; };
                let enabled = value == "1";
                let id = id.to_string();
                let state = self.state.clone();
                let tx = self.tx.clone();
                if let Err(e) = std::thread::Builder::new()
                    .name("shelby-ruleset".into())
                    .spawn(move || {
                        let result = state.set_rule_set_enabled_blocking(&id, enabled);
                        let _ = tx.send(BgMsg::RuleSetToggled(result));
                    })
                {
                    self.toast("error", "Не удалось переключить список", e.to_string());
                }
            }
            "remove-ruleset" => self.remove_rule_set(arg),
            "refresh-lists" => self.refresh_lists(),
            "add-app" => self.add_app(arg),
            "choose-app" => self.choose_app(),
            "open-task-manager" => self.open_dialog("task-manager"),
            "processes-refresh" => self.refresh_processes(),
            "process-toggle" => self.toggle_process(arg),
            "processes-add" => self.add_selected_processes(),
            "remove-app" => self.remove_app(arg),
            "doctor-run" => self.run_doctor(false),
            "doctor-fix" => self.run_doctor(true),
            "doctor-log" => {
                self.doctor_log_open = !self.doctor_log_open;
            }
            "updates-check" => self.check_all_updates(true),
            "update" => {
                if let Some(id) = component_id_from_key(arg) {
                    self.install_update(id);
                }
            }
            "app-update" => self.app_update_action(),
            "pick-profile" => self.pick_profile(arg),
            "profile-role" => self.toggle_profile_role(arg),
            "test-profile" => self.test_profile(arg),
            "delete-profile" => self.delete_profile(arg),
            "refresh-sub" => self.refresh_subscription(arg),
            "delete-sub" => self.delete_subscription(arg),
            "reload-logs" => self.reload_logs(),
            "open-data" => self.open_data_folder(),
            "backup-export" => self.backup_export(),
            "backup-import" => self.backup_import(),
            "restart" => self.restart_app(),
            "hide" => {
                self.dialog.clear();
                let _ = self.ui.hide();
            }
            "quit" => self.request_quit(),
            "dismiss-toast" => {
                self.toasts.retain(|t| t.id != arg);
            }
            _ => {}
        }
    }

    fn open_dialog(&mut self, name: &str) {
        let name = name.trim();
        if name.is_empty() || name == "menu" {
            self.dialog = name.to_string();
            return;
        }
        if name == "logs" {
            self.logs_busy = true;
            self.dialog = "logs".into();
            self.reload_logs();
            return;
        }
        if name == "task-manager" {
            self.dialog = "task-manager".into();
            self.process_selected.clear();
            self.process_error = None;
            self.refresh_processes();
            return;
        }
        if name == "share" || name == "subscription" {
            self.domain_error.clear();
        }
        self.dialog = name.to_string();
    }

    fn act_toggle(&mut self) {
        if self.connect_busy {
            return;
        }
        let snap = self.state.snapshot();
        let phase = snap.status.phase;
        if matches!(phase, CorePhase::Starting | CorePhase::Stopping) {
            return;
        }
        let running = phase == CorePhase::Running;
        if !running {
            if snap.active_profile_id.is_none() {
                // При первом включении показываем оба способа добавить
                // подключение: ссылку и подписку, а не только последнюю.
                self.dialog = "profiles".into();
                return;
            }
            if snap.settings.tun_enabled && !snap.is_admin {
                self.request_elevated_restart(true);
                return;
            }
        }
        self.spawn_connection(!running, false);
    }

    fn setting_action(&mut self, arg: &str) {
        let Some((key, value)) = arg.split_once('=') else { return; };
        let mut s = self.current_settings();
        let bool_value = value == "true";
        match key {
            "tun-fallback" => s.tun_fallback = bool_value,
            "allow-lan" => s.allow_lan = bool_value,
            "auto-connect" => s.auto_connect = bool_value,
            "auto-switch" => s.auto_switch = bool_value,
            "launch-at-login" => s.launch_at_login = bool_value,
            "start-minimized" => s.start_minimized = bool_value,
            "appearance" => {
                s.appearance = match value {
                    "black" | "ember" | "forest" | "violet" | "paper" => value.to_string(),
                    _ => "polar".to_string(),
                };
                self.ui.global::<Theme>().set_name(s.appearance.clone().into());
            }
            "tun-stack" => {
                s.tun_stack = match value {
                    "mixed" => TunStack::Mixed,
                    "system" => TunStack::System,
                    _ => TunStack::Gvisor,
                }
            }
            "dns-mode" => {
                s.dns_mode = match value {
                    "https" => DnsMode::Https,
                    "udp" => DnsMode::Udp,
                    "tcp" => DnsMode::Tcp,
                    _ => DnsMode::System,
                }
            }
            "log-level" => {
                s.log_level = if value == "debug" { LogLevel::Debug } else { LogLevel::Info };
            }
            _ => return,
        }
        self.apply_settings_edit(s);
    }

    fn save_setting(&mut self, name: &str, value: &str) {
        let mut s = self.current_settings();
        let bad = match name {
            "mixed-port" => match value.trim().parse::<u16>() {
                Ok(v) => {
                    s.mixed_port = v;
                    None
                }
                Err(_) => Some("Mixed-порт должен быть числом от 1024 до 65535."),
            },
            "clash-port" => match value.trim().parse::<u16>() {
                Ok(v) => {
                    s.clash_port = v;
                    None
                }
                Err(_) => Some("Порт Clash API должен быть числом от 1024 до 65535."),
            },
            "mtu" => match value.trim().parse::<u32>() {
                Ok(v) => {
                    s.mtu = v;
                    None
                }
                Err(_) => Some("MTU должен быть числом от 576 до 9000."),
            },
            "dns-server" => {
                s.dns_server = value.trim().to_string();
                None
            }
            _ => {
                self.setting_action(&format!("{name}={value}"));
                return;
            }
        };
        if let Some(message) = bad {
            self.settings_error = Some(message.to_string());
            self.toast("warn", "Проверьте параметры", message);
            return;
        }
        self.apply_settings_edit(s);
    }

    fn pick_profile(&mut self, id: &str) {
        let id = id.to_string();
        self.dialog.clear();
        // Это осознанный выбор пользователя: автопереключение больше не
        // должно возвращать его на прежний сервер за спиной.
        self.state.clear_auto_failover_state();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-profile".into())
            .spawn(move || {
                let result = state.set_active_profile_blocking(Some(id));
                let _ = tx.send(BgMsg::ProfileActivated(result));
            });
    }

    fn toggle_profile_role(&mut self, id: &str) {
        match self.state.toggle_profile_primary_blocking(id) {
            Ok(primary) => {
                self.toast(
                    "ok",
                    if primary { "Профиль основной" } else { "Профиль резервный" },
                    if primary {
                        "Теперь он в группе основных: при обрыве ShelbyThrone будет пробовать основные серверы раньше резервных."
                    } else {
                        "Теперь он запасной: к нему ShelbyThrone перейдёт, только если основные серверы недоступны."
                    },
                );
            }
            Err(e) => self.toast("error", "Не удалось изменить роль профиля", short(&e, 240)),
        }
    }

    fn test_profile(&mut self, id: &str) {
        if !self.testing_profiles.insert(id.to_string()) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-profile-test".into())
            .spawn(move || {
                let result = state.test_profile_blocking(&id);
                let _ = tx.send(BgMsg::ProfileTested(result));
            });
    }

    fn delete_profile(&mut self, id: &str) {
        let name = self
            .snapshot
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "профиль".to_string());
        if !confirm("Удалить профиль?", &format!("Профиль «{name}» будет удалён вместе с сохранёнными параметрами.")) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-profile-delete".into())
            .spawn(move || {
                let result = state.delete_profile_blocking(&id);
                let _ = tx.send(BgMsg::ProfileDeleted(result));
            });
    }

    fn refresh_subscription(&mut self, id: &str) {
        if !self.busy_subscriptions.insert(id.to_string()) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-sub-refresh".into())
            .spawn(move || {
                let result = state.refresh_subscription_blocking(&id);
                let _ = tx.send(BgMsg::SubscriptionRefreshed { id, result });
            });
    }

    fn delete_subscription(&mut self, id: &str) {
        let name = self
            .snapshot
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "подписка".to_string());
        if !confirm(
            "Удалить подписку?",
            &format!("Подписка «{name}» и её профили будут удалены. Ручные профили останутся."),
        ) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-sub-delete".into())
            .spawn(move || {
                let result = state.delete_subscription_blocking(&id);
                let _ = tx.send(BgMsg::SubscriptionDeleted(result));
            });
    }
    fn import_share(&mut self, text: &str) {
        if self.import_busy {
            return;
        }
        let text = text.trim().to_string();
        if text.is_empty() {
            return;
        }
        self.import_busy = true;
        self.domain_error.clear();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-import-share".into())
            .spawn(move || {
                let result = state.import_share_text_blocking(&text);
                let _ = tx.send(BgMsg::ShareImported(result));
            });
    }

    fn import_subscription(&mut self, url: &str, name: &str) {
        if self.import_busy {
            return;
        }
        let url = url.trim().to_string();
        if url.is_empty() {
            return;
        }
        let name = if name.trim().is_empty() { None } else { Some(name.trim().to_string()) };
        self.import_busy = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-import-sub".into())
            .spawn(move || {
                let result = state.import_subscription_blocking(&url, name);
                let _ = tx.send(BgMsg::SubscriptionImported(result));
            });
    }

    fn create_local_list(&mut self, name: &str, entries: &str) {
        if self.lists_busy {
            return;
        }
        self.lists_busy = true;
        let name = name.trim().to_string();
        let entries = entries.trim().to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-local-list".into())
            .spawn(move || {
                let result = state.create_local_list_blocking(&name, &entries);
                let _ = tx.send(BgMsg::LocalList(result));
            });
    }

    fn add_domain(&mut self, value: &str) {
        let value = value.trim().to_string();
        if value.is_empty() {
            return;
        }
        let kind = self.domain_kind.as_str();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-domain-add".into())
            .spawn(move || {
                let result = state.add_domain_rule_blocking(&value, Some(kind));
                let _ = tx.send(BgMsg::DomainAdded(result));
            });
    }

    fn remove_domain(&mut self, id: &str) {
        let value = self
            .snapshot
            .domain_rules
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.value.clone())
            .unwrap_or_else(|| "правило".to_string());
        if !confirm("Удалить правило?", &format!("Правило «{value}» будет удалено из списка и перестанет влиять на маршрутизацию.")) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-domain-remove".into())
            .spawn(move || {
                let result = state.remove_domain_rule_blocking(&id);
                let _ = tx.send(BgMsg::DomainRemoved(result));
            });
    }

    fn remove_rule_set(&mut self, id: &str) {
        let name = self
            .snapshot
            .rule_sets
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "список".to_string());
        if !confirm("Удалить список?", &format!("Список «{name}» будет удалён. При необходимости его можно будет импортировать снова.")) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-ruleset-remove".into())
            .spawn(move || {
                let result = state.remove_rule_set_blocking(&id);
                let _ = tx.send(BgMsg::RuleSetRemoved(result));
            });
    }

    fn refresh_lists(&mut self) {
        if self.lists_busy {
            return;
        }
        self.lists_busy = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-lists".into())
            .spawn(move || {
                let result = state.update_forkop_lists_blocking();
                let _ = tx.send(BgMsg::Forkop(result));
            });
    }

    fn refresh_processes(&mut self) {
        if self.processes_busy || self.processes_adding {
            return;
        }
        self.processes_busy = true;
        self.process_error = None;
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("shelby-task-manager".into())
            .spawn(move || {
                let result = Ok(win::running_processes());
                let _ = tx.send(BgMsg::Processes(result));
            })
        {
            self.processes_busy = false;
            self.process_error = Some(format!("Не удалось запустить список программ: {e}"));
        }
    }

    fn toggle_process(&mut self, name: &str) {
        let key = name.trim().to_ascii_lowercase();
        if key.is_empty()
            || self.processes_busy
            || self.processes_adding
            || !self.processes.iter().any(|p| p.name.eq_ignore_ascii_case(&key))
            || self
                .snapshot
                .app_rules
                .iter()
                .any(|a| a.process_name.eq_ignore_ascii_case(&key))
        {
            return;
        }
        if !self.process_selected.remove(&key) {
            self.process_selected.insert(key);
        }
    }

    fn add_selected_processes(&mut self) {
        if self.processes_busy || self.processes_adding || self.process_selected.is_empty() {
            return;
        }
        let candidates: Vec<AppCandidate> = self
            .processes
            .iter()
            .filter(|p| self.process_selected.contains(&p.name.to_ascii_lowercase()))
            .filter(|p| {
                !self
                    .snapshot
                    .app_rules
                    .iter()
                    .any(|a| a.process_name.eq_ignore_ascii_case(&p.name))
            })
            .map(|p| AppCandidate {
                process_name: p.name.clone(),
                path: Some(p.path.clone()),
            })
            .collect();
        if candidates.is_empty() {
            self.process_selected.clear();
            self.toast(
                "warn",
                "Выбранные приложения уже добавлены",
                "Отметьте другую программу в списке.",
            );
            return;
        }
        let count = candidates.len();
        self.processes_adding = true;
        self.process_error = None;
        let state = self.state.clone();
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("shelby-task-add".into())
            .spawn(move || {
                let result = state.add_app_rules_blocking(candidates);
                let _ = tx.send(BgMsg::AppsAdded { result, count });
            })
        {
            self.processes_adding = false;
            self.process_error = Some(format!("Не удалось запустить добавление: {e}"));
        }
    }

    fn add_app(&mut self, name: &str) {
        let name = name.trim().to_string();
        if name.is_empty() {
            return;
        }
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-app-add".into())
            .spawn(move || {
                let result = state.add_app_rules_blocking(vec![AppCandidate {
                    process_name: name,
                    path: None,
                }]);
                let _ = tx.send(BgMsg::AppsAdded { result, count: 1 });
            });
    }

    fn choose_app(&mut self) {
        let Some(files) = rfd::FileDialog::new()
            .set_title("Выберите приложения")
            .add_filter("Приложения (.exe)", &["exe"])
            .pick_files()
        else {
            return;
        };
        if files.is_empty() {
            return;
        }
        let count = files.len();
        let candidates: Vec<AppCandidate> = files
            .into_iter()
            .map(|p| AppCandidate {
                process_name: p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
                path: Some(p.to_string_lossy().to_string()),
            })
            .collect();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-app-pick".into())
            .spawn(move || {
                let result = state.add_app_rules_blocking(candidates);
                let _ = tx.send(BgMsg::AppsAdded { result, count });
            });
    }

    fn remove_app(&mut self, id: &str) {
        let name = self
            .snapshot
            .app_rules
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.process_name.clone())
            .unwrap_or_else(|| "приложение".to_string());
        if !confirm(
            "Удалить приложение?",
            &format!("Правило для «{name}» будет удалено. Программа продолжит работать как обычно."),
        ) {
            return;
        }
        let id = id.to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-app-remove".into())
            .spawn(move || {
                let result = state.remove_app_rule_blocking(&id);
                let _ = tx.send(BgMsg::AppRemoved(result));
            });
    }

    fn run_doctor(&mut self, fix: bool) {
        if self.doctor_running {
            return;
        }
        self.doctor_running = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-doctor".into())
            .spawn(move || {
                state.log("info", &format!("Мастер починки: старт (apply_fix={fix})"));
                let report = doctor::run_doctor(
                    &state,
                    DoctorOptions {
                        apply_fix: fix,
                        allow_tun_fallback: fix,
                    },
                );
                state.set_doctor_report(report.clone());
                let _ = tx.send(BgMsg::Doctor { result: Ok(report), fix });
            });
    }

    fn reload_logs(&mut self) {
        self.logs_busy = true;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-logs".into())
            .spawn(move || {
                let result = Ok(state.logs(300));
                let _ = tx.send(BgMsg::Logs(result));
            });
    }

    fn check_update(&mut self, id: ComponentId) {
        let row = self.update_states.entry(id).or_default();
        if row.checking || row.installing {
            return;
        }
        row.checking = true;
        row.error = None;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-update-check".into())
            .spawn(move || {
                let result = updates::check(id, &state.resources_dir);
                let _ = tx.send(BgMsg::UpdateChecked { id, result });
            });
    }

    fn check_all_updates(&mut self, manual: bool) {
        if manual {
            self.update_check_started = true;
            let any = self
                .update_states
                .values()
                .any(|r| r.checking || r.installing || r.info.is_some());
            if any {
                // Повторная ручная проверка: обновляем все компоненты и приложение.
                for row in self.update_states.values_mut() {
                    row.error = None;
                }
            }
        }
        for id in ComponentId::ALL {
            self.check_update(id);
        }
    }

    fn install_update(&mut self, id: ComponentId) {
        if id == ComponentId::App {
            return;
        }
        if self.update_states.values().any(|r| r.installing) {
            return;
        }
        let row = self.update_states.entry(id).or_default();
        if row.installing || row.checking {
            return;
        }
        if !row.info.as_ref().map(|i| i.available).unwrap_or(false) {
            return;
        }
        row.installing = true;
        row.error = None;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-update-install".into())
            .spawn(move || {
                let result = state.update_component_blocking(id);
                let _ = tx.send(BgMsg::ComponentUpdated { id, result });
            });
    }

    fn app_update_action(&mut self) {
        if self.app_staging {
            return;
        }
        if self.app_stage.is_some() {
            self.apply_staged_update();
            return;
        }
        let info = self
            .update_states
            .get(&ComponentId::App)
            .and_then(|r| r.info.as_ref())
            .cloned();
        match info {
            Some(info) if info.available => self.stage_app_update(),
            _ => self.check_update(ComponentId::App),
        }
    }

    fn stage_app_update(&mut self) {
        if self.app_staging {
            return;
        }
        self.app_staging = true;
        self.app_stage_error = None;
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-app-update".into())
            .spawn(move || {
                let result = updates::stage_app_update(&state.data_dir, &state.resources_dir);
                let _ = tx.send(BgMsg::AppStaged(result));
            });
    }

    fn apply_staged_update(&mut self) {
        let Some(stage) = self.app_stage.clone() else {
            return;
        };
        let install_dir = match std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        {
            Some(p) => p,
            None => {
                self.app_stage_error = Some("Не удалось определить папку ShelbyThrone".to_string());
                return;
            }
        };
        let connected = matches!(
            self.snapshot.status.phase,
            CorePhase::Running | CorePhase::Starting
        );
        match updates::spawn_update_helper_connected(
            &self.state.data_dir,
            &stage.payload_root,
            &install_dir,
            connected,
        ) {
            Ok(()) => {
                self.state.log(
                    "info",
                    &format!("Обновление {} подготовлено: перезапуск для установки", stage.version),
                );
                // Установщик заменит resources (включая exe помощника), поэтому
                // здесь его останавливаем. Обычный выход, наоборот, оставляет
                // помощник для уже пропатченного droute Discord.
                self.state.shutdown_for_update();
                self.quit_started = true;
                self.tray_state = None;
                let _ = self.ui.hide();
                let _ = slint::quit_event_loop();
            }
            Err(e) => {
                self.app_stage_error = Some(e.clone());
                self.toast("error", "Не удалось запустить установку обновления", short(&e, 240));
            }
        }
    }

    fn open_data_folder(&mut self) {
        let data = self.state.data_dir.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-open-data".into())
            .spawn(move || {
                let result = std::process::Command::new("explorer")
                    .arg(&data)
                    .spawn()
                    .map(|_| ())
                    .map_err(|e| format!("Не удалось запустить Проводник: {e}"));
                if let Err(e) = result {
                    let _ = tx.send(BgMsg::Backup {
                        result: Err(e),
                        imported: false,
                    });
                }
            });
    }

    fn backup_export(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Сохранить резервную копию")
            .set_file_name("ShelbyThrone-backup.json")
            .add_filter("Резервная копия ShelbyThrone", &["json"])
            .save_file()
        else {
            return;
        };
        let path_string = path.to_string_lossy().to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-backup-export".into())
            .spawn(move || {
                let result = state.export_backup_blocking(&path_string);
                let _ = tx.send(BgMsg::Backup { result, imported: false });
            });
    }

    fn backup_import(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Импортировать резервную копию")
            .add_filter("Резервная копия ShelbyThrone", &["json"])
            .pick_file()
        else {
            return;
        };
        let path_string = path.to_string_lossy().to_string();
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-backup-import".into())
            .spawn(move || {
                let result = state.import_backup_blocking(&path_string);
                let _ = tx.send(BgMsg::Backup { result, imported: true });
            });
    }

    fn restart_app(&mut self) {
        if self.quit_started {
            return;
        }
        let was_connected = matches!(
            self.snapshot.status.phase,
            CorePhase::Running | CorePhase::Starting
        );
        let state = self.state.clone();
        let tx = self.tx.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-restart".into())
            .spawn(move || {
                state.shutdown_for_restart();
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
                let _ = tx.send(BgMsg::RestartReady(result));
            });
    }

    /// TUN нельзя включить в обычном процессе: Windows создаст адаптер только
    /// у администратора. Показываем штатный UAC-запрос и после согласия
    /// передаём новому процессу флаг `--elevate-tun`. Старый экземпляр
    /// останавливает ядро и выходит, а elevated-копия ждёт его PID.
    fn request_elevated_restart(&mut self, connect_after: bool) {
        if self.elevating || self.quit_started {
            return;
        }
        self.elevating = true;
        self.settings_error = None;
        let pid = std::process::id();
        let args = format!(
            "--elevate-tun --wait-pid {pid}{}",
            if connect_after { " --connect" } else { "" }
        );
        let state = self.state.clone();
        let tx = self.tx.clone();
        let spawned = std::thread::Builder::new()
            .name("shelby-elevate".into())
            .spawn(move || {
                let result = std::env::current_exe()
                    .map_err(|e| format!("Не удалось определить путь к приложению: {e}"))
                    .and_then(|exe| {
                        shelbythrone_lib::win::shell_execute_runas(&exe, &args)
                    });
                if result.is_ok() {
                    // Elevated-копия уже запущена и ждёт этот PID. Возвращаем
                    // системный прокси и освобождаем порты до её старта.
                    state.shutdown_for_restart();
                }
                let _ = tx.send(BgMsg::ElevationReady(result));
            });
        match spawned {
            Ok(_) => self.toast(
                "warn",
                "Нужны права администратора",
                "Подтвердите запрос Windows (UAC). ShelbyThrone перезапустится сам и включит TUN.",
            ),
            Err(e) => {
                self.elevating = false;
                self.toast(
                    "error",
                    "Не удалось запросить права администратора",
                    short(&e.to_string(), 240),
                );
            }
        }
    }

    fn request_quit(&mut self) {
        if self.quit_started {
            return;
        }
        self.quit_started = true;
        self.tray_state = None;
        let _ = self.ui.hide();
        // Выход полностью снимает droute и возвращает Discord в сток. Если
        // Discord был открыт, он закроется лишь на время очистки и откроется
        // снова уже в обычном режиме.
        self.state.shutdown();
        let _ = slint::quit_event_loop();
    }

    fn handle_tray(&mut self, cmd: tray::TrayCommand) {
        match cmd {
            tray::TrayCommand::ToggleWindow => {
                if self.ui.window().is_visible() {
                    let _ = self.ui.hide();
                } else {
                    let _ = self.ui.show();
                }
            }
            tray::TrayCommand::ShowWindow => {
                let _ = self.ui.show();
            }
            tray::TrayCommand::ToggleConnection => self.act_toggle(),
            tray::TrayCommand::SetMode(mode) => {
                let mut s = self.current_settings();
                if s.mode != mode {
                    s.mode = mode;
                    self.apply_settings_edit(s);
                }
            }
            tray::TrayCommand::SetProfile(id) => self.pick_profile(&id),
            tray::TrayCommand::Restart => self.restart_app(),
            tray::TrayCommand::Quit => self.request_quit(),
        }
    }
}

fn install_callbacks(rc: &Rc<RefCell<Controller>>, ui: &MainWindow) {
    let actions = ui.global::<Actions>();
    {
        let weak = Rc::downgrade(rc);
        actions.on_act(move |command, arg| {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().handle_action(command.as_str(), arg.as_str());
            }
        });
    }
    {
        let weak = Rc::downgrade(rc);
        actions.on_share(move |text| {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().import_share(text.as_str());
            }
        });
    }
    {
        let weak = Rc::downgrade(rc);
        actions.on_subscribe(move |url, name| {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().import_subscription(url.as_str(), name.as_str());
            }
        });
    }
    {
        let weak = Rc::downgrade(rc);
        actions.on_create_list(move |name, entries| {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().create_local_list(name.as_str(), entries.as_str());
            }
        });
    }
    {
        let weak = Rc::downgrade(rc);
        actions.on_save_setting(move |name, value| {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().save_setting(name.as_str(), value.as_str());
            }
        });
    }
}

fn spawn_background_tasks(state: Arc<AppState>, skip_discord_bootstrap: bool) {
    // Статистика, здоровье ядер и авто-переключение.
    {
        let st = state.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-monitor".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(1000));
                st.monitor_tick();
            });
    }
    // Геолокация серверов и фактического выхода.
    {
        let st = state.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-geo".into())
            .spawn(move || {
                let mut next_attempt: HashMap<String, Instant> = HashMap::new();
                let mut last_exit_attempt: Option<Instant> = None;
                loop {
                    std::thread::sleep(Duration::from_secs(5));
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
                        }
                    }
                    if st.exit_country_needed() {
                        let due = last_exit_attempt
                            .map(|t| t.elapsed() >= Duration::from_secs(15))
                            .unwrap_or(true);
                        if due {
                            last_exit_attempt = Some(Instant::now());
                            st.lookup_exit_country_blocking();
                        }
                    } else {
                        last_exit_attempt = None;
                    }
                }
            });
    }
    // droute и локальный SOCKS-помощник Discord.
    if !skip_discord_bootstrap {
        let st = state.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-discord-helper".into())
            .spawn(move || {
                match st.apply_discord_helper_blocking() {
                    Ok(msg) => st.log("info", &format!("Discord / droute: {msg}")),
                    Err(e) => {
                        st.log("warn", &format!("Помощник Discord: {e}"));
                    }
                }
                if shelbythrone_lib::discord_droute::discord_running()
                    && (st.current_settings().discord_helper
                        || shelbythrone_lib::discord_droute::any_integration_installed(
                            &st.data_dir,
                        ))
                {
                    ensure_discord_apply_when_closed(st.clone());
                }
            });
    }
    // Задержка всех серверов: новые и устаревшие профили проверяются сами,
    // чтобы в списке не оставалось вечных прочерков. Активный сервер, пока VPN
    // подключён, дополнительно обновляется монитором через реальный выход.
    {
        let st = state.clone();
        let _ = std::thread::Builder::new()
            .name("shelby-latency".into())
            .spawn(move || {
                let mut last_attempt: HashMap<String, Instant> = HashMap::new();
                loop {
                    std::thread::sleep(Duration::from_secs(3));
                    let now = now_ms();
                    let profiles = st.snapshot().profiles;
                    for p in profiles {
                        let stale = p.latency_ms.is_none()
                            || p.latency_ms == Some(0)
                            || p.tested_at
                                .map(|t| now.saturating_sub(t) >= 600_000)
                                .unwrap_or(true);
                        if !stale {
                            continue;
                        }
                        if last_attempt
                            .get(&p.id)
                            .map(|t| t.elapsed() < Duration::from_secs(30))
                            .unwrap_or(false)
                        {
                            continue;
                        }
                        last_attempt.insert(p.id.clone(), Instant::now());
                        // Синхронно, в отдельном фоновом потоке: у каждого
                        // сервера свой таймаут, UI при этом не блокируется.
                        let _ = st.test_profile_blocking(&p.id);
                    }
                    last_attempt.retain(|_, t| t.elapsed() < Duration::from_secs(120));
                }
            });
    }
}

pub fn run(state: Arc<AppState>, opts: &LaunchOptions) -> Result<(), slint::PlatformError> {
    if opts.elevate_for_tun {
        let mut settings = state.current_settings();
        settings.tun_enabled = true;
        settings.system_proxy = true;
        if let Err(e) = state.update_settings(settings) {
            state.log(
                "warn",
                &format!("Не удалось включить TUN после перезапуска с правами администратора: {e}"),
            );
        }
    }
    let ui = MainWindow::new()?;
    let controller = Controller::new(ui.clone_strong(), state.clone(), opts);
    // Крестик окна завершает приложение полностью, а не оставляет процесс
    // висеть в трее. Для сворачивания без выхода есть отдельный пункт меню
    // «Свернуть в трей».
    {
        let weak = Rc::downgrade(&controller);
        ui.window().on_close_requested(move || {
            if let Some(c) = weak.upgrade() {
                c.borrow_mut().request_quit();
            }
            slint::CloseRequestResponse::HideWindow
        });
    }
    let start_hidden = opts.minimized || state.current_settings().start_minimized;
    if !start_hidden {
        ui.show()?;
    }
    let result = slint::run_event_loop_until_quit();
    // Controller (и Timer) drops before повторная страховочная остановка ядра.
    drop(controller);
    state.shutdown();
    result
}

fn confirm(title: &str, description: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(description)
        .set_level(rfd::MessageLevel::Warning)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}

fn plural_ru(n: u64, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    let n10 = n % 10;
    let n100 = n % 100;
    if n10 == 1 && n100 != 11 {
        one
    } else if (2..=4).contains(&n10) && !(12..=14).contains(&n100) {
        few
    } else {
        many
    }
}
fn short(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn notes_preview(notes: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in notes.lines() {
        let raw = line.trim();
        // Заголовки — оформление для GitHub, а не пункт списка изменений.
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let mut text = raw
            .trim_start_matches(|c| c == '-' || c == '*' || c == '+')
            .trim();
        if let Some((number, rest)) = text.split_once(". ") {
            if !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()) {
                text = rest.trim();
            }
        }
        let text = text
            .replace("**", "")
            .replace('`', "");
        if text.is_empty() {
            continue;
        }
        lines.push(format!("• {text}"));
        if lines.len() >= 6 {
            break;
        }
    }
    short(&lines.join("\n"), 1100)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fmt_duration(total_secs: u64) -> String {
    if total_secs == 0 {
        return "0 с".to_string();
    }
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h} ч {m} мин")
    } else if m > 0 {
        format!("{m} мин {s} с")
    } else {
        format!("{s} с")
    }
}

fn fmt_decimal(value: f64, digits: usize) -> String {
    format!("{value:.digits$}").replace('.', ",")
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 Б".to_string();
    }
    let units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx + 1 < units.len() {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} {}", value as u64, units[idx])
    } else if value >= 100.0 {
        format!("{} {}", fmt_decimal(value, 0), units[idx])
    } else {
        format!("{} {}", fmt_decimal(value, 1), units[idx])
    }
}

fn fmt_mbit(bytes_per_sec: u64) -> String {
    fmt_decimal(bytes_per_sec as f64 * 8.0 / 1_000_000.0, 1)
}

fn fmt_relative(now_ms: u64, ts_ms: u64) -> String {
    if ts_ms == 0 {
        return "—".to_string();
    }
    let diff = now_ms.saturating_sub(ts_ms) / 1000;
    if diff < 5 {
        "только что".to_string()
    } else if diff < 60 {
        format!("{diff} с назад")
    } else if diff < 3600 {
        format!("{} мин назад", diff / 60)
    } else if diff < 86_400 {
        format!("{} ч назад", diff / 3600)
    } else if diff < 172_800 {
        "вчера".to_string()
    } else {
        format!("{} дн. назад", diff / 86_400)
    }
}

fn tun_stack_label(stack: TunStack) -> &'static str {
    match stack {
        TunStack::Gvisor => "gVisor",
        TunStack::Mixed => "Mixed",
        TunStack::System => "System",
    }
}

fn tun_stack_key(stack: TunStack) -> &'static str {
    match stack {
        TunStack::Gvisor => "gvisor",
        TunStack::Mixed => "mixed",
        TunStack::System => "system",
    }
}

fn domain_kind_label(kind: DomainKind) -> &'static str {
    match kind {
        DomainKind::Domain => "ДОМЕН",
        DomainKind::Keyword => "КЛЮЧЕВОЕ СЛОВО",
        DomainKind::Ip => "IP",
        DomainKind::Cidr => "CIDR",
    }
}

fn next_domain_kind(kind: DomainKind) -> DomainKind {
    match kind {
        DomainKind::Domain => DomainKind::Keyword,
        DomainKind::Keyword => DomainKind::Ip,
        DomainKind::Ip => DomainKind::Cidr,
        DomainKind::Cidr => DomainKind::Domain,
    }
}

fn rule_category_label(category: &str, source: &str) -> String {
    match (category, source) {
        ("local", _) | (_, "local") => "свой",
        ("imported", _) | (_, "import") => "импорт",
        (_, "ShelbyThrone") => "ShelbyThrone",
        ("forkop", _) | ("custom", _) => "публичный",
        _ => "список",
    }
    .to_string()
}

/// Разделяет готовые списки на три смысловые группы в интерфейсе:
/// собственные наборы ShelbyThrone, публичные подборки и свои/импортированные.
fn rule_set_group(r: &RuleSetInfo) -> &'static str {
    if matches!(r.category.as_str(), "local" | "imported")
        || matches!(r.source.as_str(), "local" | "import")
    {
        "own"
    } else if r.source.eq_ignore_ascii_case("ShelbyThrone")
        || matches!(r.id.as_str(), "steam-workshop" | "cloudflare-basic")
    {
        "shelby"
    } else {
        "public"
    }
}

fn process_initial(name: &str) -> String {
    name
        .chars()
        .find(|c| c.is_alphanumeric())
        .and_then(|c| c.to_uppercase().next())
        .map(|c| c.to_string())
        .unwrap_or_else(|| "•".to_string())
}

fn country_name(p: &Profile) -> String {
    p.exit_country
        .clone()
        .or_else(|| p.country.clone())
        .or_else(|| p.exit_city.clone())
        .or_else(|| p.city.clone())
        .unwrap_or_else(|| "Страна не определена".to_string())
}

fn profile_country_code(p: &Profile) -> String {
    // Код и название должны описывать одну и ту же страну. Старые данные могли
    // сохранить только exit_country_code без exit_country — тогда показываем
    // пару страна/код сервера, а не флаг от неполной записи выхода.
    let code = p
        .exit_country_code
        .as_deref()
        .filter(|_| p.exit_country.is_some())
        .or(p.country_code.as_deref())
        .or(p.exit_country_code.as_deref())
        .unwrap_or("");
    let letters: String = code.chars().filter(|c| c.is_ascii_alphabetic()).take(2).collect();
    if letters.len() == 2 {
        letters.to_ascii_uppercase()
    } else if !p.server.is_empty() {
        "VPN".to_string()
    } else {
        String::new()
    }
}

fn component_id_from_key(key: &str) -> Option<ComponentId> {
    match key {
        "app" => Some(ComponentId::App),
        "sing-box" => Some(ComponentId::SingBox),
        "xray" => Some(ComponentId::Xray),
        "droute-electron" => Some(ComponentId::DrouteElectron),
        "droute-phoenix" => Some(ComponentId::DroutePhoenix),
        _ => None,
    }
}

fn core_info<'a>(snap: &'a AppSnapshot, id: ComponentId) -> Option<&'a CoreInfo> {
    match id {
        ComponentId::App => None,
        ComponentId::SingBox => Some(&snap.cores.sing_box),
        ComponentId::Xray => Some(&snap.cores.xray),
        ComponentId::DrouteElectron => Some(&snap.cores.droute_electron),
        ComponentId::DroutePhoenix => Some(&snap.cores.droute_phoenix),
    }
}

#[cfg(test)]
mod notes_tests {
    use super::notes_preview;

    #[test]
    fn update_notes_are_human_readable() {
        let notes = "# ShelbyThrone 1.1.0\n\n## Что нового\n\n- **Диспетчер задач** показывает запущенные программы.\n- Списки разделены по источникам.\n\n## Скачать\n\nРаспакуйте архив.";
        let preview = notes_preview(notes);
        let lines: Vec<&str> = preview.lines().collect();
        assert!(lines.len() <= 6);
        assert_eq!(lines[0], "• Диспетчер задач показывает запущенные программы.");
        assert_eq!(lines[1], "• Списки разделены по источникам.");
        assert!(!preview.contains("**"));
        assert!(!preview.contains("ShelbyThrone 1.1.0"));
    }
}
