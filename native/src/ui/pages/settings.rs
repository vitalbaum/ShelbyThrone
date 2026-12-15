//! Настройки: тема, подключение, «Для продвинутых», сведения о приложении.

use eframe::egui::{self, pos2, vec2, Align, Context, CornerRadius, CursorIcon, Frame, Id, Layout, Margin, Response, ScrollArea, Sense, Stroke, StrokeKind, Ui};
use shelbythrone_lib::models::{DnsMode, LogLevel, Settings, ThemeMode, TunStack};

use crate::app::{App, BusyKey, SaveState};
use crate::ui::icons::{self, Icon};
use crate::ui::status::mode_name;
use crate::ui::theme::{self, mix, with_alpha, Face, Palette};
use crate::ui::widgets::{self, button, text, text_trunc, BtnKind, BtnSize, Tone};

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette) {
    let snap = app.snapshot.clone();
    let settings = app.settings();
    let ctx = ui.ctx().clone();

    // --- Синхронизация текстовых черновиков с сервером (не трогаем то, что в фокусе / с ошибкой)
    let targets = [
        settings.mixed_port.to_string(),
        settings.clash_port.to_string(),
        settings.mtu.to_string(),
        settings.dns_server.clone(),
    ];
    let ui_state = &mut app.settings_ui;
    if !ui_state.focused[0] && ui_state.errors[0].is_none() && ui_state.mixed_text != targets[0] {
        ui_state.mixed_text = targets[0].clone();
    }
    if !ui_state.focused[1] && ui_state.errors[1].is_none() && ui_state.clash_text != targets[1] {
        ui_state.clash_text = targets[1].clone();
    }
    if !ui_state.focused[2] && ui_state.errors[2].is_none() && ui_state.mtu_text != targets[2] {
        ui_state.mtu_text = targets[2].clone();
    }
    if settings.dns_mode == DnsMode::System {
        ui_state.errors[3] = None;
        ui_state.focused[3] = false;
        ui_state.dns_text = settings.dns_server.clone();
    } else if !ui_state.focused[3] && ui_state.errors[3].is_none() && ui_state.dns_text != targets[3] {
        ui_state.dns_text = targets[3].clone();
    }

    ScrollArea::vertical().id_salt("page-settings").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let inner_w = ui.available_width();

        // Верхняя строка с индикатором сохранения
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let lead_w = (inner_w - 266.0).max(160.0);
            ui.vertical(|ui| {
                ui.set_width(lead_w);
                widgets::wrapped(
                    ui,
                    "Изменения сохраняются сразу — нажимать «Сохранить» не нужно.",
                    Face::Regular, 12.5, pal.muted, lead_w, Align::LEFT,
                );
            });
            ui.add_space(8.0);
            let rest_w = (inner_w - lead_w - 8.0 - 16.0).max(120.0);
            ui.allocate_ui_with_layout(vec2(rest_w, 24.0), Layout::right_to_left(Align::Center), |ui| {
                save_indicator(ui, pal, app.save_state, app.settings_error.as_deref());
            });
        });
        if app.save_state == SaveState::Error {
            if let Some(err) = app.settings_error.clone() {
                let low = err.to_lowercase();
                if !(low.contains("tun") || low.contains("администратор")) {
                    ui.add_space(6.0);
                    widgets::callout(ui, pal, Tone::Danger, Some(Icon::AlertTriangle), |ui| {
                        widgets::wrapped(ui, &format!("Не удалось сохранить настройки: {err}"), Face::Regular, 12.0, pal.text2, inner_w - 60.0, Align::LEFT);
                    });
                }
            }
        }
        ui.add_space(12.0);

        // ---------------- Оформление ----------------
        widgets::card(ui, pal, |ui| {
            text(ui, "Оформление", Face::SemiBold, 16.0, pal.text);
            text(ui, "Тема применяется сразу и запоминается. Быстро переключить её можно кнопкой в верхней панели.", Face::Regular, 12.5, pal.muted);
            ui.add_space(10.0);
            let current = settings.theme;
            let mut chosen: Option<ThemeMode> = None;
            ui.columns(3, |cols| {
                if theme_card(&mut cols[0], pal, ThemeMode::System, current == ThemeMode::System) {
                    chosen = Some(ThemeMode::System);
                }
                if theme_card(&mut cols[1], pal, ThemeMode::Dark, current == ThemeMode::Dark) {
                    chosen = Some(ThemeMode::Dark);
                }
                if theme_card(&mut cols[2], pal, ThemeMode::Light, current == ThemeMode::Light) {
                    chosen = Some(ThemeMode::Light);
                }
            });
            if let Some(mode) = chosen {
                if mode != current {
                    app.set_theme_mode(&ctx, mode);
                }
            }
        });
        ui.add_space(16.0);

        // ---------------- Подключение ----------------
        widgets::card(ui, pal, |ui| {
            let inner_w = ui.available_width();
            let mode_text = format!("режим: {}", mode_name(settings.mode));
            let pill_w = widgets::measure(ui, &mode_text, Face::SemiBold, 11.0) + 18.0;
            ui.horizontal(|ui| {
                let tw = (inner_w - pill_w - 24.0).max(120.0);
                ui.vertical(|ui| {
                    ui.set_width(tw);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    text(ui, "Подключение", Face::SemiBold, 16.0, pal.text);
                    widgets::wrapped(ui, "Как трафик попадает в VPN: через системный прокси или через виртуальный адаптер TUN. Режим маршрутизации меняется на главной.", Face::Regular, 12.5, pal.muted, tw, Align::LEFT);
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    widgets::pill(ui, pal, &mode_text, Tone::Outline, true);
                });
            });

            // Системный прокси
            let mut sys_checked = settings.system_proxy;
            let mut sys_badges: Vec<(&str, Tone)> = Vec::new();
            if settings.tun_enabled {
                sys_badges.push(("не используется при TUN", Tone::Outline));
            }
            if snap.status.phase == shelbythrone_lib::models::CorePhase::Running && snap.status.system_proxy_applied {
                sys_badges.push(("применён сейчас", Tone::Success));
            }
            setting_row(ui, pal, "Системный прокси", &sys_badges, &format!("Прописывает прокси 127.0.0.1:{} в настройки Windows — браузеры и большинство программ подхватят его сами. Прежние настройки сохраняются и возвращаются при отключении. Когда включён TUN, системный прокси не применяется.", settings.mixed_port), |ui| {
                if widgets::toggle(ui, pal, "set-system-proxy", sys_checked, true, app.save_state == SaveState::Saving) {
                    sys_checked = !sys_checked;
                    let mut s = app.base_settings();
                    s.system_proxy = sys_checked;
                    app.apply_settings(&ctx, s);
                }
            });

            // TUN
            let mut tun_checked = settings.tun_enabled;
            let mut tun_badges: Vec<(&str, Tone)> = Vec::new();
            if snap.status.tun_active {
                tun_badges.push(("TUN активен", Tone::Success));
            }
            if !snap.is_admin {
                tun_badges.push(("нужны права администратора", Tone::Warn));
            }
            setting_row(ui, pal, "TUN", &tun_badges, "Перехватывает трафик всех приложений через виртуальный адаптер и позволяет правилам для приложений работать. Требуются права администратора. Когда TUN включён, системный прокси не применяется.", |ui| {
                if widgets::toggle(ui, pal, "set-tun", tun_checked, true, app.save_state == SaveState::Saving) {
                    tun_checked = !tun_checked;
                    let mut s = app.base_settings();
                    s.tun_enabled = tun_checked;
                    app.apply_settings(&ctx, s);
                }
            });
            if app.save_state == SaveState::Error {
                if let Some(err) = app.settings_error.clone() {
                    let low = err.to_lowercase();
                    if low.contains("tun") || low.contains("администратор") {
                        widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                            widgets::wrapped(ui, &format!("TUN не переключён. {err}"), Face::Regular, 12.0, pal.text2, inner_w - 80.0, Align::LEFT);
                            if !snap.is_admin {
                                ui.add_space(4.0);
                                if button(ui, pal, "Запустить от имени администратора", BtnKind::Secondary, Some(Icon::Shield), BtnSize::Sm, !app.is_busy(&BusyKey::Elevate)).clicked() {
                                    app.relaunch_elevated(&ctx);
                                }
                            }
                        });
                    }
                }
            }

            // Стек TUN
            setting_row(ui, pal, "Стек TUN", &[], "Mixed — рекомендуется: работает почти со всеми сетями. System — системный стек Windows. gVisor — изолированный стек в памяти. Используется, когда TUN включён.", |ui| {
                let mut stack = settings.tun_stack;
                egui::ComboBox::from_id_salt("set-tun-stack")
                    .selected_text(egui::RichText::new(stack_label(stack)).font(theme::font(Face::Medium, 12.5)).color(pal.text))
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for (value, label) in [(TunStack::Mixed, "Mixed — рекомендуется"), (TunStack::System, "System — стек Windows"), (TunStack::Gvisor, "gVisor — изолированный")] {
                            if ui.selectable_value(&mut stack, value, label).changed() {
                                let mut s = app.base_settings();
                                s.tun_stack = stack;
                                app.apply_settings(&ctx, s);
                            }
                        }
                    });
            });

            // TUN-страховка
            let mut fb_checked = settings.tun_fallback;
            setting_row(ui, pal, "TUN-страховка", &[], "Если мастеру починки не удалось применить системный прокси, он попробует включить TUN. Это работает только при запуске от имени администратора.", |ui| {
                if widgets::toggle(ui, pal, "set-tun-fallback", fb_checked, true, app.save_state == SaveState::Saving) {
                    fb_checked = !fb_checked;
                    let mut s = app.base_settings();
                    s.tun_fallback = fb_checked;
                    app.apply_settings(&ctx, s);
                }
            });

            // Автопереключение сервера
            let mut sw_checked = settings.auto_switch;
            setting_row(ui, pal, "Автопереключение сервера", &[], "Если подключённый сервер перестанет отвечать, ShelbyThrone сам выберет следующий сервер из той же подписки (или из всех профилей, если он один), чтобы связь не пропадала.", |ui| {
                if widgets::toggle(ui, pal, "set-auto-switch", sw_checked, true, app.save_state == SaveState::Saving) {
                    sw_checked = !sw_checked;
                    let mut s = app.base_settings();
                    s.auto_switch = sw_checked;
                    app.apply_settings(&ctx, s);
                }
            });

            // Помощник Discord
            let mut discord_checked = settings.discord_helper;
            setting_row(ui, pal, "Помощник Discord (голос)", &[], "Автоматически настраивает голос/RTC обычного Discord (Electron, включая PTB и Canary) через локальный SOCKS ShelbyThrone, без TUN. Настраивать вручную ничего не нужно. Помощник работает в фоне и через VPN, когда ShelbyThrone подключён. Поддержка Discord Phoenix/Sunbird будет добавлена после официального релиза Phoenix.", |ui| {
                if widgets::toggle(ui, pal, "set-discord-helper", discord_checked, true, app.save_state == SaveState::Saving) {
                    discord_checked = !discord_checked;
                    let mut s = app.base_settings();
                    s.discord_helper = discord_checked;
                    app.apply_settings(&ctx, s);
                }
            });
        });
        ui.add_space(16.0);

        // ---------------- Для продвинутых ----------------
        widgets::card(ui, pal, |ui| {
            let inner_w = ui.available_width();
            let adv_id = Id::new("advanced-toggle");
            let (rect, _) = ui.allocate_exact_size(vec2(inner_w, 48.0), Sense::hover());
            let resp = ui.interact(rect, adv_id, Sense::click());
            let hov = ui.ctx().animate_bool_with_time(adv_id.with("hov"), resp.hovered(), 0.12);
            if hov > 0.0 {
                ui.painter().rect_filled(rect, CornerRadius::same(12), with_alpha(pal.surface_hover, (hov * 255.0) as u8));
            }
            let (tile, _) = ui.allocate_exact_size(vec2(38.0, 38.0), Sense::hover());
            ui.painter().rect(tile, CornerRadius::same(12), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
            icons::paint_centered(ui.painter(), tile.center(), 19.0, Icon::Sliders, pal.accent_ink, 1.9);
            ui.painter().text(pos2(rect.left() + 50.0, rect.top() + 17.0), egui::Align2::LEFT_CENTER, "Для продвинутых", theme::font(Face::SemiBold, 14.5), pal.text);
            ui.painter().text(pos2(rect.left() + 50.0, rect.top() + 35.0), egui::Align2::LEFT_CENTER, "Порты, DNS, MTU, локальная сеть, логи и запуск", theme::font(Face::Regular, 12.5), pal.muted);
            icons::paint_centered(ui.painter(), pos2(rect.right() - 20.0, rect.center().y), 16.0, if app.settings_ui.advanced_open { Icon::ChevronDown } else { Icon::ChevronRight }, pal.muted, 1.9);
            let resp = if resp.hovered() { resp.on_hover_cursor(CursorIcon::PointingHand) } else { resp };
            if resp.clicked() {
                app.settings_ui.advanced_open = !app.settings_ui.advanced_open;
            }
            if app.settings_ui.advanced_open {
                ui.add_space(6.0);
                widgets::divider(ui, pal);
                ui.add_space(6.0);
                ui.columns(2, |cols| {
                    port_field(app, &mut cols[0], pal, 0, "Порт mixed", "Локальный порт для браузеров и приложений: от 1024 до 65535. По умолчанию 20808.", &ctx);
                    port_field(app, &mut cols[1], pal, 1, "Порт Clash API", "Порт для статистики ядра (Clash API). Не должен совпадать с портом mixed. По умолчанию 20809.", &ctx);
                });
                ui.add_space(12.0);
                ui.columns(2, |cols| {
                    // DNS-режим
                    let col = &mut cols[0];
                    text(col, "Режим DNS", Face::Medium, 12.5, pal.text2);
                    col.add_space(4.0);
                    let mut mode = settings.dns_mode;
                    egui::ComboBox::from_id_salt("set-dns-mode")
                        .selected_text(egui::RichText::new(dns_label(mode)).font(theme::font(Face::Medium, 12.5)).color(pal.text))
                        .width((col.available_width() - 16.0).max(120.0))
                        .show_ui(col, |ui| {
                            for (value, label) in [
                                (DnsMode::System, "Как в системе"),
                                (DnsMode::Https, "DNS через HTTPS (DoH)"),
                                (DnsMode::Udp, "DNS по UDP"),
                                (DnsMode::Tcp, "DNS по TCP"),
                            ] {
                                if ui.selectable_value(&mut mode, value, label).changed() {
                                    let mut s = app.base_settings();
                                    s.dns_mode = mode;
                                    app.settings_ui.errors[3] = None;
                                    app.settings_ui.focused[3] = false;
                                    app.apply_settings(&ctx, s);
                                    app.settings_ui.dns_text = app.base_settings().dns_server;
                                }
                            }
                        });
                    col.add_space(4.0);
                    widgets::wrapped(col, "«Как в системе» — ничего не менять. В режимах HTTPS, UDP и TCP DNS-запросы идут через выбранный сервер; при VPN-подключении — вместе с трафиком.", Face::Regular, 12.0, pal.muted, col.available_width(), Align::LEFT);
                    // DNS-сервер
                    let col = &mut cols[1];
                    port_field(app, col, pal, 3, "DNS-сервер", if settings.dns_mode == DnsMode::System { "Сейчас используется DNS из Windows — адрес сервера не применяется." } else { "Адрес DNS-сервера, например 1.1.1.1 или dns.google." }, &ctx);
                    let _ = col;
                });
                ui.add_space(12.0);
                ui.columns(2, |cols| {
                    port_field(app, &mut cols[0], pal, 2, "MTU", "Размер пакета TUN: от 576 до 9000. 1400 подходит почти всем; уменьшайте, если сайты открываются нестабильно.", &ctx);
                    let col = &mut cols[1];
                    text(col, "Уровень логов", Face::Medium, 12.5, pal.text2);
                    col.add_space(4.0);
                    let mut level = settings.log_level;
                    egui::ComboBox::from_id_salt("set-log-level")
                        .selected_text(egui::RichText::new(log_label(level)).font(theme::font(Face::Medium, 12.5)).color(pal.text))
                        .width((col.available_width() - 16.0).max(120.0))
                        .show_ui(col, |ui| {
                            for (value, label) in [
                                (LogLevel::Debug, "Подробный (debug)"),
                                (LogLevel::Info, "Обычный (info)"),
                                (LogLevel::Warn, "Предупреждения (warn)"),
                                (LogLevel::Error, "Только ошибки (error)"),
                            ] {
                                if ui.selectable_value(&mut level, value, label).changed() {
                                    let mut s = app.base_settings();
                                    s.log_level = level;
                                    app.apply_settings(&ctx, s);
                                }
                            }
                        });
                    col.add_space(4.0);
                    widgets::wrapped(col, "Подробность технического лога. «Обычный» подходит для повседневной работы, «Подробный» полезен, если просите помощи с диагностикой.", Face::Regular, 12.0, pal.muted, col.available_width(), Align::LEFT);
                });
                ui.add_space(8.0);
                widgets::divider(ui, pal);
                let toggles: [(&str, &str, fn(&mut Settings) -> &mut bool); 4] = [
                    ("Доступ из локальной сети", "Разрешает другим устройствам в вашей сети подключаться к локальному порту прокси. Включайте, только если доверяете сети: иначе соседи смогут пользоваться вашим VPN.", |s| &mut s.allow_lan),
                    ("Запускать при входе в Windows", "ShelbyThrone будет тихо стартовать вместе с системой и ждать в трее. Отдельное окно при этом не появится.", |s| &mut s.launch_at_login),
                    ("Стартовать свёрнутым в трей", "При запуске окно не появится — останется только значок в трее. Удобно вместе с автозапуском.", |s| &mut s.start_minimized),
                    ("Подключаться при запуске", "Если профиль уже выбран, ShelbyThrone попробует подключиться сразу после запуска. Работает и при старте свёрнутым — в фоне.", |s| &mut s.auto_connect),
                ];
                for (i, (label, hint, get)) in toggles.iter().enumerate() {
                    let mut checked = *get(&mut app.base_settings());
                    setting_row(ui, pal, label, &[], hint, |ui| {
                        if widgets::toggle(ui, pal, ("adv-toggle", i), checked, true, app.save_state == SaveState::Saving) {
                            checked = !checked;
                            let mut s = app.base_settings();
                            *get(&mut s) = checked;
                            app.apply_settings(&ctx, s);
                        }
                    });
                }
            }
        });
        ui.add_space(16.0);

        // ---------------- Резервная копия и перенос ----------------
        widgets::card(ui, pal, |ui| {
            let busy = app.is_busy(&BusyKey::Backup);
            text(ui, "Резервная копия и перенос", Face::SemiBold, 16.0, pal.text);
            widgets::wrapped(
                ui,
                "Сохраните настройки, профили, подписки, правила и импортированные/локальные списки в один JSON-файл. На другом компьютере установите ShelbyThrone и импортируйте этот файл. Файл содержит ключи профилей — храните его в надёжном месте.",
                Face::Regular, 12.5, pal.muted, ui.available_width(), Align::LEFT,
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if button(ui, pal, "Экспортировать настройки", BtnKind::Primary, Some(Icon::Download), BtnSize::Md, !busy).clicked() {
                    app.export_backup_dialog(&ctx);
                }
                if button(ui, pal, "Импортировать настройки", BtnKind::Secondary, Some(Icon::Upload), BtnSize::Md, !busy).clicked() {
                    app.import_backup_dialog(&ctx);
                }
            });
        });
        ui.add_space(16.0);

        // ---------------- Приложение и диагностика ----------------
        widgets::card(ui, pal, |ui| {
            let inner_w = ui.available_width();
            text(ui, "Приложение и диагностика", Face::SemiBold, 16.0, pal.text);
            text(ui, "Версия, ядра, права и папка с данными. Здесь же можно открыть технический лог.", Face::Regular, 12.5, pal.muted);
            ui.add_space(8.0);
            info_row(ui, pal, inner_w, Icon::Folder, "Папка данных", Some(&snap.data_dir), &format!("Настройки, профили, правила, резервная копия системного прокси и логи. Ресурсы: {}", snap.resources_dir), |ui| {
                if button(ui, pal, "Открыть папку", BtnKind::Secondary, Some(Icon::Folder), BtnSize::Sm, true).clicked() {
                    app.open_data_folder(&ctx);
                }
            });
            info_row(ui, pal, inner_w, Icon::Terminal, "Технический лог", None, "Последние строки логов приложения, sing-box и xray. Пароли и токены туда не записываются.", |ui| {
                if button(ui, pal, "Показать лог", BtnKind::Secondary, Some(Icon::Terminal), BtnSize::Sm, true).clicked() {
                    app.open_logs(&ctx);
                }
            });
            // Ядра
            info_row_custom(ui, pal, inner_w, Icon::Server, "Ядра", |ui, tw| {
                ui.horizontal_wrapped(|ui| {
                    let sb = if snap.cores.sing_box.available {
                        format!("sing-box · {}", snap.cores.sing_box.version.clone().unwrap_or_else(|| "версия неизвестна".into()))
                    } else {
                        "sing-box · не найдено".to_string()
                    };
                    widgets::pill(ui, pal, &sb, if snap.cores.sing_box.available { Tone::Success } else { Tone::Danger }, true);
                    let xr = if snap.cores.xray.available {
                        format!("xray · {}", snap.cores.xray.version.clone().unwrap_or_else(|| "версия неизвестна".into()))
                    } else {
                        "xray · не найдено".to_string()
                    };
                    widgets::pill(ui, pal, &xr, if snap.cores.xray.available { Tone::Success } else { Tone::Danger }, true);
                });
                ui.add_space(2.0);
                widgets::wrapped(ui, "xray нужен только для профилей XHTTP/XDRIVE. Если ядро не найдено, проверьте папку resources\\cores.", Face::Regular, 12.0, pal.muted, tw, Align::LEFT);
            }, None);
            // Права администратора
            let admin_badge = if snap.is_admin { ("есть", Tone::Success) } else { ("нет", Tone::Warn) };
            info_row_custom(ui, pal, inner_w, Icon::Shield, "Права администратора", |ui, tw| {
                widgets::pill(ui, pal, admin_badge.0, admin_badge.1, true);
                ui.add_space(2.0);
                widgets::wrapped(
                    ui,
                    if snap.is_admin {
                        "Доступны TUN, правила для приложений и TUN-страховка мастера починки."
                    } else {
                        "Без них недоступны TUN, правила для приложений и TUN-страховка. Системный прокси и остальные функции работают как обычно."
                    },
                    Face::Regular, 12.0, pal.muted, tw, Align::LEFT,
                );
            }, if snap.is_admin {
                None
            } else {
                None
            });
            if !snap.is_admin {
                if button(ui, pal, "Перезапустить от имени администратора", BtnKind::Secondary, Some(Icon::Shield), BtnSize::Sm, !app.is_busy(&BusyKey::Elevate)).clicked() {
                    app.relaunch_elevated(&ctx);
                }
            }
            ui.add_space(10.0);
            widgets::divider(ui, pal);
            ui.horizontal_wrapped(|ui| {
                text(ui, format!("Версия {}", snap.version), Face::Regular, 11.5, pal.muted);
                text(ui, "·", Face::Regular, 11.5, pal.faint);
                text(ui, snap.os.clone(), Face::Regular, 11.5, pal.muted);
                text(ui, "·", Face::Regular, 11.5, pal.faint);
                text(ui, if snap.portable { "portable-сборка" } else { "установленная версия" }, Face::Regular, 11.5, pal.muted);
                text(ui, "·", Face::Regular, 11.5, pal.faint);
                text(ui, format!("папка: {}", snap.data_dir), Face::Regular, 11.5, pal.faint);
            });
        });
        ui.add_space(20.0);
    });
}

// ---------------------------------------------------------------------------
// Вспомогательные элементы
// ---------------------------------------------------------------------------

fn save_indicator(ui: &mut Ui, pal: &Palette, state: SaveState, error: Option<&str>) {
    match state {
        SaveState::Idle => {
            text(ui, "Все изменения сохранены", Face::Regular, 12.0, pal.muted);
        }
        SaveState::Saving => {
            ui.horizontal(|ui| {
                widgets::spinner(ui, pal, 14.0, pal.info);
                text(ui, "Сохраняем…", Face::Medium, 12.0, pal.info);
            });
        }
        SaveState::Saved(_) => {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(15.0, 16.0), Sense::hover());
                icons::paint_centered(ui.painter(), r.center(), 14.0, Icon::CircleCheck, pal.success, 1.9);
                text(ui, "Сохранено", Face::Medium, 12.0, pal.success);
            });
        }
        SaveState::Error => {
            let msg = error.unwrap_or("Не удалось сохранить");
            let short = widgets::ellipsize(msg, 32);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(15.0, 16.0), Sense::hover());
                icons::paint_centered(ui.painter(), r.center(), 14.0, Icon::AlertTriangle, pal.danger, 2.0);
                text(ui, format!("Не удалось сохранить: {short}"), Face::Medium, 12.0, pal.danger);
            });
        }
    }
}

fn theme_card(ui: &mut Ui, pal: &Palette, mode: ThemeMode, active: bool) -> bool {
    let width = ui.available_width();
    let height = 172.0;
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let id = ui.id().with(("theme-card", theme_name_theme(mode)));
    let resp = ui.interact(rect, id, Sense::click());
    let hover = ui.ctx().animate_bool_with_time(id.with("hov"), resp.hovered(), 0.12);
    if active {
        ui.painter().rect(rect, CornerRadius::same(16), pal.surface, Stroke::new(1.4, pal.accent_border), StrokeKind::Inside);
    } else {
        ui.painter().rect(rect, CornerRadius::same(16), mix(pal.surface2, pal.surface3, hover * 0.6), Stroke::new(1.0, mix(pal.border, pal.border_strong, hover)), StrokeKind::Inside);
    }
    let inner = rect.shrink2(vec2(12.0, 10.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner).layout(Layout::top_down(Align::LEFT)), |ui| {
        ui.set_width(inner.width());
        ui.spacing_mut().item_spacing.y = 5.0;
        let (prev, _) = ui.allocate_exact_size(vec2(inner.width(), 88.0), Sense::hover());
        paint_theme_preview(ui.painter(), prev, mode);
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let (ic, _) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::hover());
            let icon = match mode {
                ThemeMode::System => Icon::Monitor,
                ThemeMode::Dark => Icon::Moon,
                ThemeMode::Light => Icon::Sun,
            };
            if active {
                widgets::gradient_circle(ui.painter(), ic.center(), 13.0, pal.accent_a, pal.accent_b, true);
                icons::paint_centered(ui.painter(), ic.center(), 14.0, icon, pal.on_accent, 1.9);
            } else {
                ui.painter().circle_filled(ic.center(), 13.0, pal.surface3);
                icons::paint_centered(ui.painter(), ic.center(), 14.0, icon, pal.text2, 1.9);
            }
            text(ui, theme_label(mode), Face::SemiBold, 13.5, pal.text);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (rc, _) = ui.allocate_exact_size(vec2(20.0, 20.0), Sense::hover());
                if active {
                    widgets::gradient_circle(ui.painter(), rc.center(), 10.0, pal.accent_a, pal.accent_b, true);
                    icons::paint_centered(ui.painter(), rc.center(), 11.0, Icon::Check, pal.on_accent, 2.9);
                } else {
                    ui.painter().circle_stroke(rc.center(), 9.0, Stroke::new(1.5, pal.border_strong));
                }
            });
        });
        widgets::wrapped(ui, theme_hint(mode), Face::Regular, 11.5, pal.muted, inner.width(), Align::LEFT);
    });
    let resp = if resp.hovered() { resp.on_hover_cursor(CursorIcon::PointingHand) } else { resp };
    resp.clicked()
}

fn theme_name_theme(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::System => "system",
        ThemeMode::Dark => "dark",
        ThemeMode::Light => "light",
    }
}

fn theme_label(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::System => "Как в системе",
        ThemeMode::Dark => "Тёмная",
        ThemeMode::Light => "Светлая",
    }
}

fn theme_hint(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::System => "Повторять тему Windows",
        ThemeMode::Dark => "Графитовые слои, мягкий свет",
        ThemeMode::Light => "Светлый фон, белые карточки",
    }
}

fn paint_theme_preview(painter: &egui::Painter, rect: egui::Rect, mode: ThemeMode) {
    let r = CornerRadius::same(11);
    let (bg0, bg1) = match mode {
        ThemeMode::Dark => (egui::Color32::from_rgb(0x0c, 0x11, 0x17), egui::Color32::from_rgb(0x0c, 0x11, 0x17)),
        ThemeMode::Light => (egui::Color32::from_rgb(0xee, 0xf3, 0xf6), egui::Color32::from_rgb(0xee, 0xf3, 0xf6)),
        ThemeMode::System => (egui::Color32::from_rgb(0x0c, 0x11, 0x17), egui::Color32::from_rgb(0xee, 0xf3, 0xf6)),
    };
    widgets::gradient_rrect(painter, rect, 11.0, bg0, bg1);
    let win = rect.shrink2(vec2(12.0, 11.0));
    let (win_bg, side_bg, line, title, border) = match mode {
        ThemeMode::Dark => (
            egui::Color32::from_rgb(0x11, 0x18, 0x21),
            egui::Color32::from_rgb(0x0e, 0x15, 0x1d),
            egui::Color32::from_rgba_unmultiplied(158, 190, 220, 70),
            egui::Color32::from_rgba_unmultiplied(233, 241, 248, 150),
            egui::Color32::from_rgba_unmultiplied(158, 190, 220, 36),
        ),
        ThemeMode::Light => (
            egui::Color32::WHITE,
            egui::Color32::from_rgb(0xe8, 0xef, 0xf4),
            egui::Color32::from_rgba_unmultiplied(16, 32, 43, 40),
            egui::Color32::from_rgba_unmultiplied(16, 32, 43, 115),
            egui::Color32::from_rgba_unmultiplied(16, 32, 43, 26),
        ),
        ThemeMode::System => (
            egui::Color32::from_rgb(0x11, 0x18, 0x21),
            egui::Color32::from_rgb(0x0e, 0x15, 0x1d),
            egui::Color32::from_rgba_unmultiplied(150, 170, 190, 70),
            egui::Color32::from_rgba_unmultiplied(210, 222, 235, 130),
            egui::Color32::from_rgba_unmultiplied(120, 140, 160, 60),
        ),
    };
    if mode == ThemeMode::System {
        // левая тёмная половина
        let left_clip = egui::Rect::from_min_max(win.min, pos2(win.center().x, win.max.y));
        let p = painter.with_clip_rect(left_clip);
        p.rect(win, r, win_bg, Stroke::new(1.0, border), StrokeKind::Inside);
        p.rect_filled(egui::Rect::from_min_max(win.min, pos2(win.left() + win.width() * 0.24, win.max.y)), r, side_bg);
        let _ = (line, title);
        // правая светлая половина
        let right_clip = egui::Rect::from_min_max(pos2(win.center().x, win.min.y), win.max);
        let p2 = painter.with_clip_rect(right_clip);
        p2.rect(win, r, egui::Color32::WHITE, Stroke::new(1.0, BorderLight), StrokeKind::Inside);
        p2.rect_filled(egui::Rect::from_min_max(win.min, pos2(win.left() + win.width() * 0.24, win.max.y)), r, egui::Color32::from_rgb(0xe8, 0xef, 0xf4));
        // полосы по центру
        for (i, (frac, wfrac)) in [(0.30, 0.5), (0.43, 0.42), (0.56, 0.36)].iter().enumerate() {
            let y = win.top() + win.height() * frac;
            let x = win.left() + win.width() * 0.32;
            let w = win.width() * wfrac;
            let col = if x + w / 2.0 > win.center().x { egui::Color32::from_rgba_unmultiplied(16, 32, 43, 45) } else { egui::Color32::from_rgba_unmultiplied(233, 241, 248, 80) };
            painter.rect_filled(egui::Rect::from_min_size(pos2(x, y), vec2(w, if i == 0 { 5.0 } else { 4.0 })), CornerRadius::same(2), col);
        }
    } else {
        painter.rect(win, r, win_bg, Stroke::new(1.0, border), StrokeKind::Inside);
        painter.rect_filled(egui::Rect::from_min_max(win.min, pos2(win.left() + win.width() * 0.24, win.max.y)), r, side_bg);
        for (i, (frac, wfrac)) in [(0.30, 0.5), (0.43, 0.42), (0.56, 0.36)].iter().enumerate() {
            let y = win.top() + win.height() * frac;
            let x = win.left() + win.width() * 0.32;
            let w = win.width() * wfrac;
            painter.rect_filled(egui::Rect::from_min_size(pos2(x, y), vec2(w, if i == 0 { 5.0 } else { 4.0 })), CornerRadius::same(2), if i == 0 { title } else { line });
        }
    }
    // акцентная «кнопка»
    let pill = egui::Rect::from_min_size(pos2(win.left() + win.width() * 0.32, win.bottom() - 17.0), vec2(38.0, 9.0));
    widgets::gradient_rrect(painter, pill, 5.0, egui::Color32::from_rgb(0x36, 0xe6, 0xb0), egui::Color32::from_rgb(0x25, 0xb8, 0xff));
    let _ = (r, bg0, bg1);
}

const BorderLight: egui::Color32 = egui::Color32::from_rgba_premultiplied(16, 32, 43, 26);

fn setting_row(ui: &mut Ui, pal: &Palette, label: &str, badges: &[(&str, Tone)], hint: &str, control: impl FnOnce(&mut Ui)) {
    let inner_w = ui.available_width();
    ui.add_space(8.0);
    let ctrl_w = 270.0_f32.min(inner_w * 0.46);
    let text_w = (inner_w - ctrl_w - 16.0).max(200.0);
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.horizontal_wrapped(|ui| {
                text(ui, label, Face::Medium, 13.5, pal.text);
                for (b, t) in badges {
                    widgets::pill(ui, pal, b, *t, true);
                }
            });
            widgets::wrapped(ui, hint, Face::Regular, 12.0, pal.muted, text_w, Align::LEFT);
        });
        ui.allocate_ui_with_layout(vec2(ctrl_w, 32.0), Layout::right_to_left(Align::Center), |ui| {
            control(ui);
        });
    });
}

fn info_row(ui: &mut Ui, pal: &Palette, inner_w: f32, icon: Icon, title: &str, value: Option<&str>, hint: &str, control: impl FnOnce(&mut Ui)) {
    ui.add_space(8.0);
    let text_w = (inner_w - 60.0 - 230.0).max(200.0);
    ui.horizontal_top(|ui| {
        let (tile, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
        ui.painter().rect(tile, CornerRadius::same(11), pal.surface2, Stroke::new(1.0, pal.border_subtle), StrokeKind::Inside);
        icons::paint_centered(ui.painter(), tile.center(), 17.0, icon, pal.text2, 1.9);
        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            text(ui, title, Face::Medium, 13.5, pal.text);
            if let Some(v) = value {
                widgets::wrapped(ui, v, Face::Mono, 11.5, pal.text2, text_w, Align::LEFT);
            }
            widgets::wrapped(ui, hint, Face::Regular, 12.0, pal.muted, text_w, Align::LEFT);
        });
        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
            control(ui);
        });
    });
}

fn info_row_custom(ui: &mut Ui, pal: &Palette, inner_w: f32, icon: Icon, title: &str, body: impl FnOnce(&mut Ui, f32), control: Option<(&str, bool)>) {
    ui.add_space(8.0);
    let text_w = (inner_w - 60.0 - if control.is_some() { 250.0 } else { 10.0 }).max(200.0);
    ui.horizontal_top(|ui| {
        let (tile, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
        ui.painter().rect(tile, CornerRadius::same(11), pal.surface2, Stroke::new(1.0, pal.border_subtle), StrokeKind::Inside);
        icons::paint_centered(ui.painter(), tile.center(), 17.0, icon, pal.text2, 1.9);
        ui.add_space(2.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 3.0;
            text(ui, title, Face::Medium, 13.5, pal.text);
            body(ui, text_w);
        });
        if control.is_some() {
            let _ = control;
            // Кнопка добавляется вызывающим кодом ниже строки.
        }
    });
}

fn port_field(app: &mut App, ui: &mut Ui, pal: &Palette, idx: usize, label: &str, hint: &str, ctx: &Context) {
    let enabled = if idx == 3 { app.settings().dns_mode != DnsMode::System } else { true };
    let ui_state = &mut app.settings_ui;
    let error = ui_state.errors[idx].clone();
    let id = match idx {
        0 => "set-mixed-port",
        1 => "set-clash-port",
        2 => "set-mtu",
        _ => "set-dns-server",
    };
    let w = ui.available_width();
    text(ui, label, Face::Medium, 12.5, pal.text2);
    ui.add_space(4.0);
    let resp: Response = {
        let text_ref = match idx {
            0 => &mut ui_state.mixed_text,
            1 => &mut ui_state.clash_text,
            2 => &mut ui_state.mtu_text,
            _ => &mut ui_state.dns_text,
        };
        widgets::text_input(ui, pal, id, text_ref, "", w, enabled, error.is_some(), true)
    };
    ui_state.focused[idx] = resp.has_focus();
    let commit = resp.lost_focus();
    ui.add_space(4.0);
    if let Some(e) = error.as_deref() {
        widgets::field_error(ui, pal, e);
    } else {
        widgets::wrapped(ui, hint, Face::Regular, 12.0, pal.muted, (w - 4.0).max(100.0), Align::LEFT);
    }
    if commit {
        commit_field(app, ctx, idx);
    }
}

fn commit_field(app: &mut App, ctx: &Context, idx: usize) {
    let settings = app.settings();
    let raw = match idx {
        0 => app.settings_ui.mixed_text.trim().to_string(),
        1 => app.settings_ui.clash_text.trim().to_string(),
        2 => app.settings_ui.mtu_text.trim().to_string(),
        _ => app.settings_ui.dns_text.trim().to_string(),
    };
    match idx {
        0 | 1 => {
            let label = if idx == 0 { "Порт mixed" } else { "Порт Clash API" };
            let parsed = raw.parse::<u16>().ok().filter(|v| (1024..=65535).contains(v));
            let Some(v) = parsed else {
                app.settings_ui.errors[idx] = Some("Порт должен быть целым числом от 1024 до 65535.".to_string());
                return;
            };
            let other = if idx == 0 { settings.clash_port } else { settings.mixed_port };
            if v == other {
                app.settings_ui.errors[idx] = Some("Порты mixed и Clash API не должны совпадать.".to_string());
                return;
            }
            app.settings_ui.errors[idx] = None;
            let current = if idx == 0 { settings.mixed_port } else { settings.clash_port };
            if v != current {
                let mut s = app.base_settings();
                if idx == 0 {
                    s.mixed_port = v;
                } else {
                    s.clash_port = v;
                }
                app.apply_settings(ctx, s);
            }
            let _ = label;
        }
        2 => {
            let parsed = raw.parse::<u32>().ok().filter(|v| (576..=9000).contains(v));
            let Some(v) = parsed else {
                app.settings_ui.errors[2] = Some("MTU должен быть целым числом от 576 до 9000.".to_string());
                return;
            };
            app.settings_ui.errors[2] = None;
            if v != settings.mtu {
                let mut s = app.base_settings();
                s.mtu = v;
                app.apply_settings(ctx, s);
            }
        }
        _ => {
            if settings.dns_mode == DnsMode::System {
                app.settings_ui.errors[3] = None;
                app.settings_ui.dns_text = settings.dns_server.clone();
                return;
            }
            let err = if raw.is_empty() {
                Some("Укажите DNS-сервер (например, 1.1.1.1).".to_string())
            } else if raw.chars().any(|c| c.is_whitespace()) {
                Some("DNS-сервер не должен содержать пробелы.".to_string())
            } else if raw.contains(':') && raw.parse::<std::net::IpAddr>().is_err() {
                Some(format!("DNS-сервер «{raw}» должен быть IP-адресом или доменом без схемы и порта."))
            } else {
                None
            };
            if let Some(e) = err {
                app.settings_ui.errors[3] = Some(e);
                return;
            }
            app.settings_ui.errors[3] = None;
            if raw != settings.dns_server {
                let mut s = app.base_settings();
                s.dns_server = raw;
                app.apply_settings(ctx, s);
            }
        }
    }
}

fn stack_label(s: TunStack) -> &'static str {
    match s {
        TunStack::Mixed => "Mixed — рекомендуется",
        TunStack::System => "System — стек Windows",
        TunStack::Gvisor => "gVisor — изолированный",
    }
}

fn dns_label(m: DnsMode) -> &'static str {
    match m {
        DnsMode::System => "Как в системе",
        DnsMode::Https => "DNS через HTTPS (DoH)",
        DnsMode::Udp => "DNS по UDP",
        DnsMode::Tcp => "DNS по TCP",
    }
}

fn log_label(l: LogLevel) -> &'static str {
    match l {
        LogLevel::Debug => "Подробный (debug)",
        LogLevel::Info => "Обычный (info)",
        LogLevel::Warn => "Предупреждения (warn)",
        LogLevel::Error => "Только ошибки (error)",
    }
}
