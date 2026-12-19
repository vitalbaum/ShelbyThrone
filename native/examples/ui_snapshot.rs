//! QA-пример: рендерит окно ShelbyThrone через headless-бэкенд Slint в PNG.
//!
//! Запуск (окно на рабочем столе не открывается):
//!   cargo run --release --example ui_snapshot -- qa/ui-render
//!
//! Это не пользовательская функция приложения: пример нужен для проверки
//! вёрстки тем, логотипа, графика и диалога профилей без захвата экрана.

use std::path::{Path, PathBuf};

use slint::{ComponentHandle, Image, ModelRc, VecModel};

slint::include_modules!();

fn image_path(relative: &str) -> Image {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    Image::load_from_path(&base.join("ui").join(relative)).expect("изображение интерфейса")
}

fn base_view(theme: &str) -> View {
    let mut v = View::default();
    v.appearance = theme.into();
    v.page = "home".into();
    v.version = "1.1.7".into();
    v.is_connected = true;
    v.phase = "running".into();
    v.secure_label = "ЗАЩИЩЕНО".into();
    v.state_kind = "ok".into();
    v.tech_label = "Системный прокси".into();
    v.hero_title = "Подключено".into();
    v.hero_sub = "Трафик идёт через защищённый туннель".into();
    v.has_profile = true;
    v.has_profiles = true;
    v.profile_count = 3;
    v.active_profile_id = "de-1".into();
    v.role_summary = "Основных: 1 · резервных: 2".into();
    v.role_hint = "Основной — приоритетный сервер: с него начинается подключение. Если он перестанет отвечать, ShelbyThrone сам перейдёт на резервный. Когда основной снова оживёт — вернётся на него. Нажмите на метку роли в строке, чтобы её изменить.".into();
    v.server_name = "Германия · Франкфурт".into();
    v.server_meta = "VLESS · Reality".into();
    v.server_protocol = "vless".into();
    v.server_country = "DE".into();
    v.latency = "63".into();
    v.rx_text = "12,4 МБ".into();
    v.tx_text = "3,1 МБ".into();
    v.rate_text = "8,6".into();
    v.rate_unit = "Мбит/с".into();
    v.server_flag = image_path("flags/de.png");
    v.has_server_flag = true;
    v.mode = "full".into();
    v.transport = "system".into();
    v.tun_stack = "mixed".into();
    v.route_title = "Весь трафик через VPN".into();
    v.route_desc = "Все приложения идут через защищённый туннель".into();
    v.route_flow = "VPN".into();
    v.route_note = "Правила не используются — через VPN идёт весь трафик.".into();
    v.tun_label = "Системный прокси".into();
    v.server_label = "Германия".into();
    v.server_note = "Frankfurt · VLESS".into();
    v.internet_note = "Свободный интернет".into();
    v.active_lists = "Правила не используются".into();
    v.discord_enabled = true;
    v.discord_branch = "phoenix".into();
    v.discord_electron_detected = true;
    v.discord_phoenix_detected = true;
    v.discord_clients = "Найдено: Discord · Discord Phoenix (Sunbird) · Discord Phoenix\nПрименено: Discord · Discord Phoenix (Sunbird) · Discord Phoenix".into();
    v.discord_status_title = "droute активен".into();
    v.discord_status_detail = "Применён к: Discord · Discord Phoenix (Sunbird) · Discord Phoenix. Голос, видео и демонстрация экрана идут через VPN.".into();
    v.update_badge = "Обновления".into();
    v.has_update = false;
    v.update_checking = false;
    v.updates_checked = true;
    v.auto_switch = true;
    v.auto_connect = false;
    v.save_state = "".into();
    v.app_version = "1.1.7".into();
    v.app_latest = "1.1.7".into();
    v.app_checked = true;
    v.app_status = "Установлена 1.1.7 · актуальная версия".into();
    v
}

fn profiles() -> Vec<ProfileRow> {
    let flag = image_path("flags/de.png");
    let flag2 = image_path("flags/nl.png");
    vec![
        ProfileRow {
            id: "de-1".into(),
            name: "Германия · Франкфурт".into(),
            meta: "VLESS · Reality · de.example.com:443".into(),
            protocol: "vless".into(),
            server: "de.example.com".into(),
            country: "DE".into(),
            latency: "63 мс".into(),
            active: true,
            testing: false,
            flag: flag.clone(),
            has_flag: true,
            primary: true,
        },
        ProfileRow {
            id: "nl-1".into(),
            name: "Нидерланды · Амстердам".into(),
            meta: "VLESS · Reality · nl.example.com:443".into(),
            protocol: "vless".into(),
            server: "nl.example.com".into(),
            country: "NL".into(),
            latency: "74 мс".into(),
            active: false,
            testing: false,
            flag: flag2.clone(),
            has_flag: true,
            primary: false,
        },
        ProfileRow {
            id: "fi-1".into(),
            name: "Финляндия · Хельсинки".into(),
            meta: "VLESS · Reality · fi.example.com:443".into(),
            protocol: "vless".into(),
            server: "fi.example.com".into(),
            country: "FI".into(),
            latency: "—".into(),
            active: false,
            testing: false,
            flag: Image::default(),
            has_flag: false,
            primary: false,
        },
    ]
}

fn ruleset(id: &str, name: &str, desc: &str, category: &str, group: &str, entries: &str, enabled: bool) -> RuleSetRow {
    RuleSetRow {
        id: id.into(),
        name: name.into(),
        desc: desc.into(),
        category: category.into(),
        group: group.into(),
        entries: entries.into(),
        enabled,
        removable: false,
    }
}

fn rule_sets() -> Vec<RuleSetRow> {
    vec![
        ruleset(
            "steam-workshop",
            "STEAM WORKSHOP",
            "Домены Steam Community, загрузок и статики мастерской Steam.",
            "ShelbyThrone",
            "shelby",
            "4 записей",
            true,
        ),
        ruleset(
            "cloudflare-basic",
            "CLOUDFLARE БАЗОВЫЙ",
            "Домены Cloudflare, проверок challenges.cloudflare.com и ECH.",
            "ShelbyThrone",
            "shelby",
            "3 записей",
            false,
        ),
        ruleset(
            "forkop-ru-blocked-all",
            "RU Blocked (всё)",
            "Объединённый список заблокированных в России доменов и подсетей (РКН и гео).",
            "публичный",
            "public",
            "76036 записей",
            false,
        ),
        ruleset(
            "forkop-ru-blocked-rkn",
            "RU Blocked (РКН)",
            "Реестр Роскомнадзора: домены и подсети заблокированных ресурсов.",
            "публичный",
            "public",
            "74665 записей",
            false,
        ),
        ruleset(
            "forkop-youtube",
            "YouTube",
            "Домены YouTube.",
            "публичный",
            "public",
            "181 записей",
            false,
        ),
        ruleset(
            "forkop-discord",
            "Discord",
            "Домены и подсети Discord.",
            "публичный",
            "public",
            "38 записей",
            false,
        ),
        ruleset(
            "forkop-chatgpt",
            "ChatGPT",
            "Домены OpenAI и ChatGPT.",
            "публичный",
            "public",
            "23 записей",
            false,
        ),
        ruleset(
            "forkop-telegram",
            "Telegram",
            "Домены и подсети Telegram.",
            "публичный",
            "public",
            "33 записей",
            false,
        ),
        ruleset(
            "forkop-instagram",
            "Instagram",
            "Домены Instagram и Threads.",
            "публичный",
            "public",
            "75 записей",
            false,
        ),
        ruleset(
            "forkop-twitch",
            "Twitch",
            "Домены Twitch.",
            "публичный",
            "public",
            "35 записей",
            false,
        ),
        ruleset(
            "forkop-spotify",
            "Spotify",
            "Домены Spotify.",
            "публичный",
            "public",
            "25 записей",
            false,
        ),
        ruleset(
            "forkop-roblox",
            "Roblox",
            "Домены и подсети Roblox.",
            "публичный",
            "public",
            "59 записей",
            false,
        ),
    ]
}

fn app_rules() -> Vec<AppRow> {
    vec![AppRow {
        id: "app-discord".into(),
        process_name: "Discord.exe".into(),
        path: r"C:\Users\user\AppData\Local\Discord\app-1.0.9200\Discord.exe".into(),
    }]
}

fn process_row(
    name: &str,
    _title: &str,
    path: &str,
    initial: &str,
    instances: &str,
    selected: bool,
    already_added: bool,
) -> ProcessRow {
    ProcessRow {
        name: name.into(),
        path: path.into(),
        initial: initial.into(),
        instances: instances.into(),
        selected,
        already_added,
    }
}

fn processes() -> Vec<ProcessRow> {
    vec![
        process_row(
            "Discord.exe",
            "Discord",
            r"C:\Users\user\AppData\Local\Discord\app-1.0.9200\Discord.exe",
            "D",
            "2 копии",
            false,
            true,
        ),
        process_row(
            "obs64.exe",
            "OBS Studio",
            r"C:\Program Files\obs-studio\bin\64bit\obs64.exe",
            "O",
            "",
            false,
            false,
        ),
        process_row(
            "Spotify.exe",
            "Spotify",
            r"C:\Users\user\AppData\Roaming\Spotify\Spotify.exe",
            "S",
            "",
            false,
            false,
        ),
        process_row(
            "steam.exe",
            "Steam",
            r"C:\Program Files (x86)\Steam\steam.exe",
            "S",
            "",
            true,
            false,
        ),
        process_row(
            "Telegram.exe",
            "Telegram",
            r"C:\Users\user\AppData\Roaming\Telegram Desktop\Telegram.exe",
            "T",
            "",
            true,
            false,
        ),
        process_row(
            "Code.exe",
            "Visual Studio Code",
            r"C:\Users\user\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            "V",
            "",
            false,
            false,
        ),
        process_row(
            "explorer.exe",
            "Проводник",
            r"C:\Windows\explorer.exe",
            "П",
            "",
            false,
            false,
        ),
        process_row(
            "OneDrive.exe",
            "",
            r"C:\Users\user\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            "O",
            "",
            false,
            false,
        ),
        process_row(
            "WindowsTerminal.exe",
            "Терминал",
            r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\WindowsTerminal.exe",
            "Т",
            "",
            false,
            false,
        ),
    ]
}

fn component(
    id: &str,
    kind: &str,
    name: &str,
    subtitle: &str,
    version: &str,
    channel: &str,
) -> ComponentRow {
    ComponentRow {
        id: id.into(),
        kind: kind.into(),
        name: name.into(),
        subtitle: subtitle.into(),
        version: version.into(),
        latest: version.into(),
        status: "Актуальная версия".into(),
        tone: "ok".into(),
        can_update: false,
        busy: false,
        progress: "".into(),
        channel: channel.into(),
        installed: true,
        repo: "".into(),
        checked: true,
    }
}

fn components() -> Vec<ComponentRow> {
    vec![
        component(
            "sing-box",
            "sing-box",
            "sing-box",
            "Ядро маршрутизации VPN",
            "1.14.10",
            "GitHub · SagerNet/sing-box",
        ),
        component(
            "xray",
            "xray",
            "Xray-core",
            "XHTTP и запасное ядро",
            "26.11.9",
            "GitHub · XTLS/Xray-core",
        ),
        component(
            "droute-electron",
            "droute-electron",
            "droute · Electron",
            "Discord Stable, PTB, Canary",
            "2.3.1",
            "GitHub · snowluwu/droute",
        ),
        component(
            "droute-phoenix",
            "droute-phoenix",
            "droute · Phoenix",
            "Discord Phoenix и Sunbird",
            "3.0.0-rc.2",
            "GitHub · snowluwu/droute",
        ),
    ]
}

fn save(ui: &MainWindow, dir: &Path, name: &str) {
    let snapshot = ui.window().take_snapshot().expect("headless snapshot");
    let path = dir.join(name);
    let bytes: Vec<u8> = snapshot
        .as_slice()
        .iter()
        .flat_map(|p| [p.r, p.g, p.b, p.a])
        .collect();
    image::save_buffer(
        &path,
        &bytes,
        snapshot.width(),
        snapshot.height(),
        image::ExtendedColorType::Rgba8,
    )
    .expect("PNG-снимок");
    println!("{} ({}x{})", path.display(), snapshot.width(), snapshot.height());
}

fn main() {
    // Без окна и без системного ввода: только software-renderer Slint.
    slint::platform::set_platform(Box::new(i_slint_backend_testing::TestingBackend::new(
        i_slint_backend_testing::TestingBackendOptions {
            mock_time: true,
            threading: false,
            renderer_name: Some("software".into()),
        },
    )))
    .expect("headless platform");
    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("qa/ui-render"));
    std::fs::create_dir_all(&out).expect("папка для снимков");

    let ui = MainWindow::new().expect("MainWindow");
    let data = ui.global::<Data>();
    let model: Vec<ProfileRow> = profiles();
    data.set_profiles(ModelRc::new(VecModel::from(model.clone())));
    let rules = rule_sets();
    let for_group = |name: &str| -> Vec<RuleSetRow> {
        rules
            .iter()
            .filter(|r| r.group.as_str() == name)
            .cloned()
            .collect()
    };
    data.set_shelby_rule_sets(ModelRc::new(VecModel::from(for_group("shelby"))));
    data.set_public_rule_sets(ModelRc::new(VecModel::from(for_group("public"))));
    data.set_own_rule_sets(ModelRc::new(VecModel::from(Vec::<RuleSetRow>::new())));
    data.set_app_rules(ModelRc::new(VecModel::from(app_rules())));
    data.set_processes(ModelRc::new(VecModel::from(processes())));
    data.set_components(ModelRc::new(VecModel::from(components())));
    ui.show().expect("headless show");

    for theme in ["black", "polar", "ember", "forest", "violet", "paper"] {
        ui.global::<Theme>().set_name(theme.into());
        let mut view = base_view(theme);
        if theme == "paper" {
            view.state_kind = "ok".into();
            view.secure_label = "ЗАЩИЩЕНО".into();
        }
        data.set_view(view);
        slint::platform::update_timers_and_animations();
        save(&ui, &out, &format!("home-{theme}.png"));
    }

    ui.global::<Theme>().set_name("black".into());
    let mut view = base_view("black");
    view.page = "home".into();
    view.dialog = "".into();
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "home.png");

    let mut view = base_view("black");
    view.page = "settings".into();
    view.settings_tab = "discord".into();
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "settings.png");

    // Все найденные клиенты показываются одновременно, без выбора ветки.
    let mut view = base_view("black");
    view.page = "home".into();
    view.discord_branch = "electron".into();
    view.discord_clients = "Найдено: Discord · Discord Phoenix (Sunbird) · Discord Phoenix\nПрименено: Discord · Discord Phoenix (Sunbird) · Discord Phoenix".into();
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "home-discord-electron.png");

    view.page = "settings".into();
    view.settings_tab = "discord".into();
    data.set_view(view);
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "settings-discord-electron.png");

    let mut view = base_view("black");
    view.page = "settings".into();
    view.settings_tab = "updates".into();
    view.app_version = "1.0.0".into();
    view.app_latest = "1.1.0".into();
    view.app_available = true;
    view.app_checked = true;
    view.app_checking = false;
    view.update_count = 1;
    view.app_size = "62,4 МБ".into();
    view.app_notes = "• В приложениях появился диспетчер задач: отмечайте уже запущенные программы без ручного ввода имён.\n• Steam Workshop и Cloudflare базовый — в блоке «Списки от ShelbyThrone», остальные наборы — в «Публичных списках».\n• Автопереключение на резервный сервер и возврат на основной после его восстановления.\n• TUN сам запрашивает права администратора и продолжает подключение после перезапуска.\n• Discord Electron, Phoenix и Sunbird учитываются одновременно, без выбора ветки.\n• Исправлены пинг и счётчики трафика, проверка обновлений больше не падает с HTTP 403. Добавлена чёрная тема.".into();
    if let Ok(notes) = std::env::var("ST_UI_NOTES") {
        view.app_notes = notes.into();
    }
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "updates.png");

    let mut view = base_view("black");
    view.page = "rules".into();
    view.rules_tab = "lists".into();
    view.rules_count = rules.len() as i32;
    view.shelby_list_count = rules.iter().filter(|r| r.group == "shelby").count() as i32;
    view.public_list_count = rules.iter().filter(|r| r.group == "public").count() as i32;
    view.own_list_count = rules.iter().filter(|r| r.group == "own").count() as i32;
    view.lists_busy = false;
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "ruleset.png");

    let mut view = base_view("black");
    view.page = "rules".into();
    view.rules_tab = "apps".into();
    view.dialog = "task-manager".into();
    view.app_count = 1;
    view.process_count = processes().len() as i32;
    view.process_selected = 2;
    view.processes_busy = false;
    view.processes_adding = false;
    view.process_error = "".into();
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "apps.png");

    let mut view = base_view("black");
    view.page = "settings".into();
    view.settings_tab = "appearance".into();
    view.is_connected = false;
    view.secure_label = "НЕ ЗАЩИЩЕНО".into();
    view.state_kind = "neutral".into();
    view.phase = "stopped".into();
    view.hero_title = "Отключено".into();
    view.hero_sub = "Нажмите большую кнопку, чтобы подключиться".into();
    data.set_view(view.clone());
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "appearance-black.png");

    view.page = "home".into();
    view.dialog = "profiles".into();
    data.set_view(view);
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "profiles-black.png");

    let mut view = base_view("black");
    view.page = "diagnostics".into();
    data.set_view(view);
    slint::platform::update_timers_and_animations();
    save(&ui, &out, "diagnostics.png");

    println!("Готово: {} снимков", 16);
}
