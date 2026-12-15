//! Главная: подключение, режимы, метрики, «Что идёт через VPN», профили и подписки.

use eframe::egui::{
    self, pos2, vec2, Align, Align2, Color32, Context, CornerRadius, CursorIcon, Frame, Label, Layout,
    Margin, Rect, Response, RichText, ScrollArea, Sense, Stroke, StrokeKind, Ui, UiBuilder, Vec2,
};
use shelbythrone_lib::models::{AppSnapshot, CorePhase, Profile, RouteMode, RuleSource, Settings};

use crate::app::{latency_color, App, BusyKey, ConfirmAction, HomeTab, Modal, Page};
use crate::ui::icons::{self, Icon};
use crate::ui::status::{
    fmt_bytes, fmt_duration, fmt_latency, fmt_rate, fmt_relative, mode_hint, mode_name,
    mode_short_desc, plural, soft_rule_name, status_line, status_pill, now_ms, join_ru,
};
use crate::ui::theme::{self, mix, with_alpha, Face, Palette};
use crate::ui::widgets::{
    self, button, icon_button, pill_with_icon, text, text_trunc, BtnKind, BtnSize, BtnSpec, Tone,
};

const MODES: [RouteMode; 2] = [RouteMode::Selected, RouteMode::Full];

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette, ) {
    let snap = app.snapshot.clone();
    let settings = app.settings();
    let ctx = ui.ctx().clone();
    ScrollArea::vertical().id_salt("page-home").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add_space(2.0);
        if snap.profiles.is_empty() {
            hero_empty(app, ui, pal, &snap, &ctx);
        } else {
            hero(app, ui, pal, &snap, &settings, &ctx);
        }
        ui.add_space(18.0);
        mode_section(app, ui, pal, &settings, &ctx);
        ui.add_space(18.0);
        let avail = ui.available_width();
        if avail >= 760.0 {
            let gap = 18.0;
            let usable = (avail - 16.0).max(300.0);
            let left = ((usable - gap) * 0.44).floor();
            let right = usable - gap - left;
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(left);
                    route_card(app, ui, pal, &snap, &settings, &ctx);
                });
                ui.add_space(gap);
                ui.vertical(|ui| {
                    ui.set_width(right);
                    lists_card(app, ui, pal, &snap, &ctx);
                });
            });
        } else {
            route_card(app, ui, pal, &snap, &settings, &ctx);
            ui.add_space(18.0);
            lists_card(app, ui, pal, &snap, &ctx);
        }
        ui.add_space(4.0);
        if button(
            ui,
            pal,
            "Для продвинутых — порты, DNS, MTU, TUN и автозапуск",
            BtnKind::Ghost,
            Some(Icon::Sliders),
            BtnSize::Sm,
            true,
        )
        .on_hover_cursor(CursorIcon::PointingHand)
        .clicked()
        {
            app.settings_ui.advanced_open = true;
            app.page = Page::Settings;
        }
        ui.add_space(22.0);
    });
}

fn hero_empty(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, ctx: &Context) {
    let frame = Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(32, 34))
        .shadow(theme::card_shadow(pal));
    frame
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(Layout::top_down(Align::Center), |ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(88.0), Sense::hover());
                ui.painter().rect(rect, CornerRadius::same(26), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
                if let Some(tex) = &app.logo {
                    let r = Rect::from_center_size(rect.center(), Vec2::splat(64.0));
                    let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
                    ui.painter().image(tex.id(), r, uv, Color32::WHITE);
                }
                ui.add_space(10.0);
                text(ui, "Пока нет ни одного профиля", Face::SemiBold, 22.0, pal.text);
                ui.add_space(2.0);
                let w = ui.available_width().min(540.0);
                widgets::wrapped(
                    ui,
                    "Добавьте подписку или вставьте ссылку — ShelbyThrone разберёт её на профили, покажет задержку и подключится в один клик. Пока профиля нет, подключаться некуда.",
                    Face::Regular,
                    13.5,
                    pal.text2,
                    w,
                    Align::Center,
                );
                ui.add_space(10.0);
                let specs = [
                    BtnSpec::new("Добавить подписку", BtnKind::Primary).icon(Icon::Plus).size(BtnSize::Lg),
                    BtnSpec::new("Вставить ссылку", BtnKind::Secondary).icon(Icon::Link).size(BtnSize::Lg),
                ];
                let res = widgets::button_row(ui, pal, &specs, true);
                if res[0].clicked() {
                    app.open_subscription_modal();
                }
                if res[1].clicked() {
                    app.open_share_modal();
                }
                ui.add_space(10.0);
                widgets::wrapped(
                    ui,
                    "Поддерживаются vless, vmess, trojan, shadowsocks, hysteria2, tuic, wireguard и другие форматы ссылок и подписок.",
                    Face::Regular,
                    12.0,
                    pal.muted,
                    w,
                    Align::Center,
                );
            });
        });
    let _ = (snap, ctx);
}

fn power_button(ui: &mut Ui, pal: &Palette, on: bool, busy: bool, direct_mode: bool) -> Response {
    let size = 142.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let center = rect.center();
    let id = response.id;
    let hover = ui.ctx().animate_bool_with_time(id.with("hov"), response.hovered() && !busy, 0.16);
    let press = if response.is_pointer_button_down_on() { 0.92 } else { 1.0 };
    // Свечение
    let glow = if on && !busy { 0.75 } else { 0.22 };
    widgets::radial_glow(ui.painter(), center, 112.0, pal.accent_a, (64.0 * glow + hover * 14.0) as u8);
    widgets::radial_glow(ui.painter(), center, 88.0, pal.accent_b, (36.0 * glow) as u8);
    // Кольцо
    let ring_r = 66.0;
    if on {
        let n = 48;
        for i in 0..n {
            let a0 = (i as f32 / n as f32) * std::f32::consts::TAU + 0.6;
            let a1 = ((i + 1) as f32 / n as f32) * std::f32::consts::TAU + 0.6;
            let c = mix(pal.accent_a, pal.accent_b, (i as f32 / n as f32 + 0.15) % 1.0);
            let p0 = pos2(center.x + ring_r * a0.cos(), center.y + ring_r * a0.sin());
            let p1 = pos2(center.x + ring_r * a1.cos(), center.y + ring_r * a1.sin());
            ui.painter().line_segment([p0, p1], Stroke::new(4.0, c));
        }
    } else {
        ui.painter().circle_stroke(center, ring_r, Stroke::new(3.5, mix(pal.border_strong, pal.surface3, 0.4)));
    }
    // Ядро
    let core_r = 62.0 * press;
    if on && !direct_mode {
        widgets::gradient_circle(ui.painter(), center, core_r, mix(pal.accent_a, Color32::WHITE, hover * 0.1), mix(pal.accent_b, Color32::WHITE, hover * 0.1), true);
        ui.painter().circle_stroke(center, core_r, Stroke::new(1.0, with_alpha(Color32::WHITE, 60)));
        icons::paint_centered(ui.painter(), center, 46.0, Icon::Power, pal.on_accent, 2.2);
    } else if on && direct_mode {
        widgets::gradient_circle(ui.painter(), center, core_r, pal.surface3, pal.surface2, false);
        ui.painter().circle_stroke(center, core_r, Stroke::new(1.0, pal.border_strong));
        icons::paint_centered(ui.painter(), center, 46.0, Icon::Power, pal.text, 2.2);
    } else {
        widgets::gradient_circle(ui.painter(), center, core_r, pal.surface3, pal.surface, false);
        ui.painter().circle_stroke(center, core_r, Stroke::new(1.0, pal.border));
        icons::paint_centered(ui.painter(), center, 46.0, Icon::Power, mix(pal.text2, pal.text, hover), 2.2);
    }
    if busy {
        // затемняем ядро и показываем спиннер
        ui.painter().circle_filled(center, core_r, with_alpha(pal.surface, 170));
        let spin = widgets::spinner(ui, pal, 42.0, if on && !direct_mode { pal.accent_a } else { pal.accent_ink });
        let _ = spin;
    }
    if response.has_focus() {
        ui.painter().circle_stroke(center, size / 2.0 - 1.0, Stroke::new(1.5, pal.accent_ink2));
    }
    if !busy {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

fn hero(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, settings: &Settings, ctx: &Context) {
    let active_profile = snap.profiles.iter().find(|p| Some(&p.id) == snap.active_profile_id.as_ref());
    let was_warning = !snap.app_rules.is_empty() && !snap.status.tun_active;
    let running = snap.status.phase == CorePhase::Running;
    widgets::card(ui, pal, |ui| {
        let avail = ui.available_width();
        let gap = 24.0;
        let usable = (avail - 18.0).max(300.0);
        let left_w = ((usable - gap) * 0.49).floor();
        let right_w = usable - gap - left_w;
        ui.horizontal_top(|ui| {
            // ----- Левая колонка -----
            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    ui.set_width(left_w);
                    ui.spacing_mut().item_spacing = vec2(8.0, 8.0);

                    // верхние пилюли
                    let (label, tone) = status_pill(&snap.status);
                    let chip_w = widgets::measure(ui, label, Face::SemiBold, 12.5) + 34.0;
                    let mode_label = mode_name(snap.settings.mode);
                    let mode_w = widgets::measure(ui, mode_label, Face::SemiBold, 11.5) + 18.0;
                    let total = chip_w + 8.0 + mode_w;
                    ui.horizontal(|ui| {
                        ui.add_space(((left_w - total) / 2.0).max(0.0));
                        crate::app::window_status_chip(ui, pal, label, tone);
                        ui.add_space(2.0);
                        widgets::pill(ui, pal, mode_label, Tone::Outline, false);
                    });
                    ui.add_space(2.0);

                    let running = snap.status.phase == CorePhase::Running;
                    let busy = app.is_busy(&BusyKey::Connect) || matches!(snap.status.phase, CorePhase::Starting | CorePhase::Stopping);
                    let direct_mode = snap.settings.mode == RouteMode::Direct;
                    let resp = power_button(ui, pal, running, busy, direct_mode);
                    if resp.clicked() && !busy {
                        app.toggle_connection(ctx);
                    }
                    let caption = if busy {
                        if matches!(snap.status.phase, CorePhase::Stopping) { "Отключаемся…" } else { "Подключаемся…" }
                    } else if running {
                        if direct_mode { "Ядро запущено — нажмите, чтобы остановить" } else { "Подключено — нажмите, чтобы отключить" }
                    } else if snap.status.phase == CorePhase::Error {
                        "Повторить подключение"
                    } else if snap.active_profile_id.is_none() {
                        "Сначала выберите профиль"
                    } else {
                        "Нажмите, чтобы подключиться"
                    };
                    text(ui, caption, Face::Medium, 13.0, pal.text2);

                    let line = status_line(snap);
                    widgets::wrapped(
                        ui,
                        &line,
                        Face::Regular,
                        13.5,
                        if snap.status.phase == CorePhase::Error { pal.danger } else { pal.text2 },
                        left_w - 10.0,
                        Align::Center,
                    );

                    if snap.status.phase == CorePhase::Error {
                        widgets::callout(ui, pal, Tone::Danger, Some(Icon::AlertTriangle), |ui| {
                            text(ui, "Ядро не запустилось.", Face::SemiBold, 12.5, pal.text);
                            if let Some(err) = &snap.status.last_error {
                                widgets::wrapped(ui, err, Face::Regular, 12.0, pal.text2, left_w - 80.0, Align::LEFT);
                            }
                            ui.add_space(4.0);
                            if button(ui, pal, "Открыть починку прокси", BtnKind::Secondary, Some(Icon::Wrench), BtnSize::Sm, true).clicked() {
                                app.page = Page::Doctor;
                            }
                        });
                    }
                    if let Some(p) = active_profile {
                        if matches!(p.core, shelbythrone_lib::models::CoreKind::Xray) && !snap.cores.xray.available {
                            widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                                widgets::wrapped(
                                    ui,
                                    &format!("Для профиля «{}» нужен xray, но его нет в папке ядер. Выберите другой профиль или проверьте resources\\cores\\xray.exe.", p.name),
                                    Face::Regular, 12.0, pal.text2, left_w - 90.0, Align::LEFT,
                                );
                            });
                        }
                    }

                    // Карточка профиля
                    Frame::new()
                        .fill(pal.surface2)
                        .stroke(Stroke::new(1.0, pal.border))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width((left_w - 14.0).max(240.0));
                            ui.horizontal(|ui| {
                                widgets::icon_tile(ui, 38.0, pal.accent_soft, pal.accent_border, Icon::Globe, pal.accent_ink, 18.0);
                                ui.add_space(2.0);
                                let text_w = (ui.available_width() - 100.0).max(80.0);
                                ui.vertical(|ui| {
                                    ui.set_width(text_w);
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    text(ui, "ПРОФИЛЬ", Face::SemiBold, 9.5, pal.muted);
                                    if let Some(p) = active_profile {
                                        text_trunc(ui, p.name.clone(), Face::SemiBold, 13.5, pal.text);
                                        let exit_label = crate::ui::country::exit_display(
                                            p.exit_country_code.as_deref(),
                                            p.exit_country.as_deref(),
                                        );
                                        let server_label = crate::ui::country::server_display(
                                            &p.name,
                                            &p.server,
                                            p.country_code.as_deref(),
                                            p.country.as_deref(),
                                        );
                                        let country = exit_label.or_else(|| {
                                            server_label.map(|c| format!("сервер: {c}"))
                                        });
                                        let details = match country {
                                            Some(c) => format!("{} · {} · {}:{} · {}", c, p.protocol, p.server, p.port, fmt_latency(p.latency_ms)),
                                            None => format!("{} · {}:{} · {}", p.protocol, p.server, p.port, fmt_latency(p.latency_ms)),
                                        };
                                        text_trunc(
                                            ui,
                                            details,
                                            Face::Regular,
                                            12.0,
                                            pal.muted,
                                        );
                                        let auto = if settings.auto_switch {
                                            if snap.profiles.len() > 1 {
                                                "Автопереключение: включено".to_string()
                                            } else {
                                                "Автопереключение: включено (нужен второй сервер)".to_string()
                                            }
                                        } else {
                                            "Автопереключение: выключено".to_string()
                                        };
                                        text_trunc(ui, auto, Face::Regular, 11.0, pal.muted);
                                    } else {
                                        text(ui, "Не выбран", Face::SemiBold, 13.5, pal.text);
                                        text(ui, "Выберите сервер, чтобы подключиться", Face::Regular, 12.0, pal.muted);
                                    }
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if button(ui, pal, if active_profile.is_some() { "Сменить" } else { "Выбрать" }, BtnKind::Secondary, None, BtnSize::Sm, true).clicked() {
                                        app.open_profile_picker();
                                    }
                                });
                            });
                        });

                    // Переключатель способа подключения: системный прокси / TUN.
                    ui.add_space(2.0);
                    let transport_idx = if settings.tun_enabled { 1 } else { 0 };
                    if let Some(idx) = widgets::segmented(
                        ui,
                        pal,
                        "home-transport",
                        &["Системный прокси", "TUN"],
                        transport_idx,
                        true,
                        true,
                    ) {
                        app.choose_transport(ctx, idx == 1);
                    }
                    let transport_hint = if settings.tun_enabled {
                        "TUN перехватывает трафик всех приложений. Нужны права администратора."
                    } else {
                        "Системный прокси подхватывают браузеры и большинство программ."
                    };
                    widgets::wrapped(ui, transport_hint, Face::Regular, 11.0, pal.muted, left_w - 8.0, Align::Center);
                    if settings.tun_enabled && !snap.is_admin {
                        if button(
                            ui,
                            pal,
                            "Перезапустить с правами администратора",
                            BtnKind::Secondary,
                            Some(Icon::Shield),
                            BtnSize::Sm,
                            !app.is_busy(&BusyKey::Elevate),
                        )
                        .on_hover_text("TUN требует прав администратора. Приложение перезапустится и сразу подключится.")
                        .clicked()
                        {
                            app.prompt_elevate_for_tun();
                        }
                    }
                    // Пилюли состояния прокси / TUN
                    if running {
                        let (value, tone, icon) = if snap.status.tun_active {
                            ("TUN активен — трафик идёт через виртуальный адаптер".to_string(), Tone::Success, Icon::Shield)
                        } else if snap.status.system_proxy_applied {
                            (format!("Системный прокси включён · 127.0.0.1:{}", snap.status.mixed_port), Tone::Success, Icon::CircleCheck)
                        } else if settings.system_proxy {
                            ("Системный прокси не применён".to_string(), Tone::Warn, Icon::AlertTriangle)
                        } else {
                            (format!("Системный прокси выключен — работает только локальный порт {}", snap.status.mixed_port), Tone::Warn, Icon::Info)
                        };
                        let w = widgets::measure(ui, &value, Face::SemiBold, 11.0) + 15.0 + 16.0;
                        ui.horizontal(|ui| {
                            ui.add_space(((left_w - w) / 2.0).max(0.0));
                            pill_with_icon(ui, pal, &value, tone, Some(icon));
                        });
                    }
                });
            });

            ui.add_space(gap);

            // ----- Правая колонка: метрики -----
            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.spacing_mut().item_spacing = vec2(10.0, 10.0);
                let tile_w = ((right_w - 10.0) / 2.0).floor();
                let latency = active_profile.and_then(|p| p.latency_ms);
                let latency_hint = match active_profile {
                    Some(p) => {
                        if p.latency_ms.is_some() {
                            if running { "через VPN до выхода".to_string() } else { "до сервера".to_string() }
                        } else {
                            "ещё не измерялась".to_string()
                        }
                    }
                    None => "профиль не выбран".to_string(),
                };
                let metrics: [(Icon, &str, String, String, Color32); 6] = [
                    (Icon::Gauge, "Задержка", if active_profile.is_some() { fmt_latency(latency) } else { "—".to_string() }, latency_hint, latency_color(pal, latency)),
                    (
                        Icon::ArrowDown,
                        "Скорость ↓",
                        if running { fmt_rate(snap.status.download_rate) } else { "—".to_string() },
                        if running { "скачивание".to_string() } else { "нет подключения".to_string() },
                        pal.text,
                    ),
                    (
                        Icon::ArrowUp,
                        "Скорость ↑",
                        if running { fmt_rate(snap.status.upload_rate) } else { "—".to_string() },
                        if running { "отдача".to_string() } else { "нет подключения".to_string() },
                        pal.text,
                    ),
                    (Icon::Download, "Получено", fmt_bytes(snap.status.download_bytes), "за текущее подключение".to_string(), pal.text),
                    (Icon::Upload, "Отправлено", fmt_bytes(snap.status.upload_bytes), "за текущее подключение".to_string(), pal.text),
                    (
                        Icon::Clock,
                        "Время работы",
                        if running { fmt_duration(snap.status.uptime_secs) } else { "—".to_string() },
                        if running { format!("соединений: {}", snap.status.connections) } else { "ядро остановлено".to_string() },
                        pal.text,
                    ),
                ];
                for pair in metrics.chunks(2) {
                    ui.horizontal(|ui| {
                        for m in pair {
                            metric_tile(ui, pal, tile_w, m.0, m.1, &m.2, &m.3, m.4);
                        }
                    });
                }
                if was_warning {
                    widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                        widgets::wrapped(
                            ui,
                            "Правила для приложений работают через TUN (нужны права администратора). Сейчас TUN выключен, поэтому приложения идут в обход этих правил.",
                            Face::Regular, 12.0, pal.text2, right_w - 60.0, Align::LEFT,
                        );
                    });
                }
            });
        });
    });
}

fn metric_tile(ui: &mut Ui, pal: &Palette, width: f32, icon: Icon, label: &str, value: &str, hint: &str, value_color: Color32) {
    Frame::new()
        .fill(pal.surface2)
        .stroke(Stroke::new(1.0, pal.border_subtle))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width((width - 26.0).max(80.0));
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                    icons::paint_centered(ui.painter(), r.center(), 13.0, icon, pal.muted, 1.9);
                    text(ui, label, Face::Medium, 11.5, pal.muted);
                });
                text(ui, value, Face::MonoSemiBold, 18.5, value_color);
                text_trunc(ui, hint, Face::Regular, 11.5, pal.muted);
            });
        });
}

fn mode_section(app: &mut App, ui: &mut Ui, pal: &Palette, settings: &Settings, ctx: &Context) {
    ui.horizontal(|ui| {
        text(ui, "Режим работы", Face::SemiBold, 15.0, pal.text);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            text(ui, "Применяется сразу", Face::Regular, 12.0, pal.muted);
        });
    });
    ui.add_space(4.0);
    let active = settings.mode;
    let mut clicked: Option<RouteMode> = None;
    ui.columns(2, |cols| {
        for (i, mode) in MODES.iter().copied().enumerate() {
            let col = &mut cols[i];
            if mode_card(col, pal, mode, mode == active) {
                clicked = Some(mode);
            }
        }
    });
    if let Some(mode) = clicked {
        if mode != active {
            let mut s = app.base_settings();
            s.mode = mode;
            app.apply_settings(ctx, s);
        }
    }
}

fn mode_card(ui: &mut Ui, pal: &Palette, mode: RouteMode, active: bool) -> bool {
    let width = ui.available_width();
    let pad = 16.0;
    let inner_w = (width - pad * 2.0).max(80.0);
    let short_h = widgets::measure_wrapped(ui, mode_short_desc(mode), Face::Regular, 12.0, inner_w);
    let hint_h = widgets::measure_wrapped(ui, mode_hint(mode), Face::Regular, 11.0, inner_w);
    let height = pad + 38.0 + 8.0 + 20.0 + 4.0 + short_h + 6.0 + hint_h + pad;
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let id = ui.id().with(("mode-card", mode.as_str()));
    let response = ui.interact(rect, id, Sense::click());
    let hover = ui.ctx().animate_bool_with_time(id.with("hov"), response.hovered(), 0.14);
    let r = CornerRadius::same(16);
    // фон
    ui.painter().rect_filled(rect, r, pal.surface);
    if active {
        ui.painter().rect_filled(rect, r, mix(pal.surface, pal.accent_a, if pal.dark { 0.09 } else { 0.11 }));
    } else if hover > 0.0 {
        ui.painter().rect_filled(rect, r, with_alpha(pal.surface2, (hover * 255.0) as u8));
    }
    let border = if active { pal.accent_border } else { mix(pal.border, pal.border_strong, hover) };
    ui.painter().rect_stroke(rect, r, Stroke::new(if active { 1.4 } else { 1.0 }, border), StrokeKind::Inside);
    let inner = rect.shrink2(vec2(pad, pad - 2.0));
    ui.scope_builder(UiBuilder::new().max_rect(inner).layout(Layout::top_down(Align::LEFT)), |ui| {
        ui.set_width(inner_w);
        ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
        ui.horizontal(|ui| {
            let (ic, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
            if active {
                widgets::gradient_rrect(ui.painter(), ic, 12.0, pal.accent_a, pal.accent_b);
                icons::paint_centered(ui.painter(), ic.center(), 20.0, mode_icon(mode), pal.on_accent, 2.0);
            } else {
                ui.painter().rect(ic, CornerRadius::same(12), pal.surface2, Stroke::new(1.0, pal.border), StrokeKind::Inside);
                icons::paint_centered(ui.painter(), ic.center(), 20.0, mode_icon(mode), pal.text2, 2.0);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (rc, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                if active {
                    widgets::gradient_circle(ui.painter(), rc.center(), 11.0, pal.accent_a, pal.accent_b, true);
                    icons::paint_centered(ui.painter(), rc.center(), 12.0, Icon::Check, pal.on_accent, 2.9);
                } else {
                    ui.painter().circle_stroke(rc.center(), 10.0, Stroke::new(1.5, pal.border_strong));
                }
            });
        });
        ui.add_space(2.0);
        text(ui, mode_name(mode), Face::SemiBold, 14.5, pal.text);
        widgets::wrapped(ui, mode_short_desc(mode), Face::Regular, 12.0, pal.text2, inner_w, Align::LEFT);
        widgets::wrapped(ui, mode_hint(mode), Face::Regular, 11.0, pal.muted, inner_w, Align::LEFT);
    });
    let response = if response.hovered() { response.on_hover_cursor(CursorIcon::PointingHand) } else { response };
    response.clicked()
}

fn mode_icon(mode: RouteMode) -> Icon {
    match mode {
        RouteMode::Selected => Icon::Sliders,
        RouteMode::Full => Icon::Globe,
        RouteMode::Direct => Icon::Power,
    }
}

// ---------------------------------------------------------------------------
// «Что идёт через VPN»
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteKind {
    RuleSet,
    Domains,
    Apps,
    Scanner,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Proxy,
    Direct,
    Always,
    Off,
    NeedsTun,
}

#[derive(Clone)]
struct RouteEntry {
    kind: RouteKind,
    title: String,
    detail: String,
    direction: Direction,
}

fn route_entries(snap: &AppSnapshot, mode: RouteMode) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    if mode == RouteMode::Direct {
        return out;
    }
    let set_direction = if mode == RouteMode::Selected { Direction::Proxy } else { Direction::Direct };
    let manual_direction = set_direction;
    for rs in snap.rule_sets.iter().filter(|r| r.enabled) {
        out.push(RouteEntry {
            kind: RouteKind::RuleSet,
            title: soft_rule_name(&rs.name),
            detail: rs.description.clone(),
            direction: set_direction,
        });
    }
    push_domains(&mut out, snap, RuleSource::Manual, RouteKind::Domains, "Домены и адреса", manual_direction);
    if !snap.app_rules.is_empty() {
        let direction = if !snap.status.tun_active {
            Direction::NeedsTun
        } else if mode == RouteMode::Selected {
            Direction::Proxy
        } else {
            Direction::Direct
        };
        out.push(RouteEntry {
            kind: RouteKind::Apps,
            title: format!("Приложения · {}", snap.app_rules.len()),
            detail: snap.app_rules.iter().take(3).map(|a| a.process_name.clone()).collect::<Vec<_>>().join(", "),
            direction,
        });
    }
            push_domains(&mut out, snap, RuleSource::Scanner, RouteKind::Scanner, "Авто-правила", Direction::Always);
    out
}

fn push_domains(out: &mut Vec<RouteEntry>, snap: &AppSnapshot, source: RuleSource, kind: RouteKind, prefix: &str, direction: Direction) {
    let values: Vec<String> = snap.domain_rules.iter().filter(|r| r.source == source).map(|r| r.value.clone()).collect();
    if values.is_empty() {
        return;
    }
    let mut detail = values.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if values.len() > 3 {
        detail.push_str(&format!(" и ещё {}", values.len() - 3));
    }
    out.push(RouteEntry { kind, title: format!("{prefix} · {}", values.len()), detail, direction });
}

fn direction_pill(ui: &mut Ui, pal: &Palette, direction: Direction) {
    match direction {
        Direction::Proxy => {
            pill_with_icon(ui, pal, "в VPN", Tone::Accent, Some(Icon::ArrowRight));
        }
        Direction::Direct => {
            pill_with_icon(ui, pal, "напрямую", Tone::Info, Some(Icon::ArrowRight));
        }
        Direction::Always => {
            pill_with_icon(ui, pal, "в VPN всегда", Tone::Scan, Some(Icon::Radar));
        }
        Direction::NeedsTun => {
            pill_with_icon(ui, pal, "нужен TUN", Tone::Warn, Some(Icon::Minus));
        }
        Direction::Off => {
            pill_with_icon(ui, pal, "не действует", Tone::Neutral, Some(Icon::Minus));
        }
    }
}

fn route_row(ui: &mut Ui, pal: &Palette, index: usize, entry: &RouteEntry, inner_w: f32) {
    let (_, _) = widgets::row_frame(ui, pal, ("route", index), 46.0, false, |ui| {
        let (tile, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
        ui.painter().rect(tile, CornerRadius::same(10), pal.surface2, Stroke::new(1.0, pal.border_subtle), StrokeKind::Inside);
        let icon = match entry.kind {
            RouteKind::RuleSet => Icon::ListChecks,
            RouteKind::Domains => Icon::Globe,
            RouteKind::Apps => Icon::AppWindow,
            RouteKind::Scanner => Icon::Radar,
        };
        icons::paint_centered(ui.painter(), tile.center(), 16.0, icon, pal.text2, 1.9);
        ui.add_space(2.0);
        let text_w = (inner_w - 170.0).max(90.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 1.0;
            text_trunc(ui, entry.title.clone(), Face::SemiBold, 13.0, pal.text);
            text_trunc(ui, entry.detail.clone(), Face::Regular, 11.5, pal.muted);
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            direction_pill(ui, pal, entry.direction);
        });
    });
}

fn route_card(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, settings: &Settings, ctx: &Context) {
    let mode = settings.mode;
    widgets::card(ui, pal, |ui| {
        let card_w = ui.available_width();
        let sub = match mode {
            RouteMode::Selected => "Через VPN идут только выбранные правила. Остальное — напрямую.",
            RouteMode::Full => "Весь трафик идёт через VPN — списки, домены и приложения в этом режиме не действуют.",
            RouteMode::Direct => "VPN не используется — весь трафик идёт напрямую.",
        };
        ui.horizontal(|ui| {
            let tw = (ui.available_width() - 150.0).max(120.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                ui.spacing_mut().item_spacing.y = 2.0;
                text(ui, "Что идёт через VPN", Face::SemiBold, 16.0, pal.text);
                widgets::wrapped(ui, sub, Face::Regular, 12.5, pal.muted, tw, Align::LEFT);
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if mode != RouteMode::Full {
                    if button(ui, pal, "Настроить", BtnKind::Ghost, Some(Icon::ChevronRight), BtnSize::Sm, true).clicked() {
                        app.page = Page::Rules;
                    }
                }
            });
        });
        ui.add_space(10.0);
        let inner_w = (card_w - 20.0).max(150.0);
        if mode == RouteMode::Full {
            route_note(
                ui,
                pal,
                Tone::Success,
                Icon::Globe,
                "Весь трафик идёт через VPN",
                "Списки, домены и приложения отключены в этом режиме, чтобы не делать лишних исключений. Чтобы управлять ими, переключитесь на «Только выбранное — в VPN».",
                inner_w,
                None,
                ctx,
            );
            return;
        }
        if mode == RouteMode::Direct {
            route_note(
                ui,
                pal,
                Tone::Plain,
                Icon::Power,
                "VPN не используется",
                "Весь трафик идёт напрямую. Списки, домены и приложения сохранены и заработают, как только вы включите «Только выбранное» или «Весь трафик в VPN».",
                inner_w,
                None,
                ctx,
            );
            return;
        }
        let entries = route_entries(snap, mode);
        let inactive: Vec<RouteEntry> = entries.iter().filter(|e| e.direction == Direction::NeedsTun).cloned().collect();
        if mode == RouteMode::Selected {
            let applied: Vec<RouteEntry> = entries.iter().filter(|e| e.direction != Direction::NeedsTun).cloned().collect();
            if applied.is_empty() {
                let title = "Через VPN пока ничего не идёт";
                let body = if inactive.is_empty() {
                    "Включите список в «Правилах» или добавьте домен — всё остальное останется напрямую."
                } else {
                    "Включите список в «Правилах» или добавьте домен. Приложения из списка ниже пока не учитываются: для них нужен TUN."
                };
                empty_route(ui, pal, title, body, inner_w, ctx);
            } else {
                caption(ui, pal, "Через VPN идут:");
                for (i, entry) in applied.iter().enumerate() {
                    route_row(ui, pal, i, entry, inner_w);
                }
            }
        } else {
            // full
            let exceptions: Vec<RouteEntry> = entries.iter().filter(|e| e.direction == Direction::Direct).cloned().collect();
            let always: Vec<RouteEntry> = entries.iter().filter(|e| e.direction == Direction::Always).cloned().collect();
            if exceptions.is_empty() {
                let body = if inactive.is_empty() {
                    "Исключений нет. Отметьте список, домен или приложение — и этот трафик пойдёт напрямую, минуя VPN."
                } else {
                    "Исключений нет — весь трафик идёт через VPN. Приложения из списка ниже пока не учитываются: для них нужен TUN."
                };
                route_note(ui, pal, Tone::Success, Icon::Globe, "Весь трафик идёт через VPN", body, inner_w, Some(("Добавить исключения", Page::Rules)), ctx);
            } else {
                caption(ui, pal, "Идут напрямую — это исключения:");
                for (i, entry) in exceptions.iter().enumerate() {
                    route_row(ui, pal, i, entry, inner_w);
                }
            }
            if !always.is_empty() {
                ui.add_space(8.0);
                widgets::divider(ui, pal);
                caption(ui, pal, "Всегда через VPN:");
                for (i, entry) in always.iter().enumerate() {
                    route_row(ui, pal, 100 + i, entry, inner_w);
                }
                ui.add_space(4.0);
                widgets::callout(ui, pal, Tone::Info, Some(Icon::Info), |ui| {
                    widgets::wrapped(ui, "Авто-правила всегда идут через VPN, даже в этом режиме.", Face::Regular, 11.5, pal.text2, inner_w - 50.0, Align::LEFT);
                });
            }
        }
        if !inactive.is_empty() {
            if mode == RouteMode::Full || !entries.iter().all(|e| e.direction == Direction::NeedsTun) {
                ui.add_space(8.0);
                widgets::divider(ui, pal);
            }
            caption(ui, pal, "Пока не применяются:");
            for (i, entry) in inactive.iter().enumerate() {
                route_row(ui, pal, 200 + i, entry, inner_w);
            }
            ui.add_space(4.0);
            widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                widgets::wrapped(
                    ui,
                    "Правила для приложений работают только через TUN (нужны права администратора). Пока TUN выключен, приложения идут в обход этих правил.",
                    Face::Regular, 11.5, pal.text2, inner_w - 50.0, Align::LEFT,
                );
            });
        }
    });
}

fn caption(ui: &mut Ui, pal: &Palette, value: &str) {
    ui.add_space(2.0);
    text(ui, value.to_uppercase(), Face::SemiBold, 9.5, pal.muted);
    ui.add_space(2.0);
}

#[allow(clippy::too_many_arguments)]
fn route_note(ui: &mut Ui, pal: &Palette, tone: Tone, icon: Icon, title: &str, body: &str, inner_w: f32, action: Option<(&str, Page)>, ctx: &Context) {
    let _ = ctx;
    let (fg, bg, border) = widgets::tone_colors(pal, tone);
    let frame = Frame::new().fill(bg).stroke(Stroke::new(1.0, border)).corner_radius(CornerRadius::same(14)).inner_margin(Margin::symmetric(14, 14));
    frame.show(ui, |ui| {
        ui.set_width(inner_w.max(120.0));
        ui.horizontal(|ui| {
            let (tile, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
            ui.painter().rect(tile, CornerRadius::same(12), pal.surface, Stroke::new(1.0, pal.border), StrokeKind::Inside);
            icons::paint_centered(ui.painter(), tile.center(), 20.0, icon, if matches!(tone, Tone::Plain) { pal.accent_ink } else { fg }, 1.9);
            ui.add_space(4.0);
            let tw = (ui.available_width() - 8.0).max(100.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                text(ui, title, Face::SemiBold, 13.5, pal.text);
                widgets::wrapped(ui, body, Face::Regular, 12.0, pal.text2, tw, Align::LEFT);
            });
        });
    });
    let _ = action;
}

fn empty_route(ui: &mut Ui, pal: &Palette, title: &str, body: &str, inner_w: f32, ctx: &Context) {
    let _ = ctx;
    Frame::new().fill(pal.surface2).stroke(Stroke::new(1.0, pal.border)).corner_radius(CornerRadius::same(14)).inner_margin(Margin::symmetric(16, 16)).show(ui, |ui| {
        ui.set_width(inner_w.max(120.0));
        ui.vertical_centered(|ui| {
            widgets::icon_tile(ui, 40.0, pal.accent_soft, pal.accent_border, Icon::Globe, pal.accent_ink, 19.0);
            ui.add_space(4.0);
            text(ui, title, Face::SemiBold, 13.5, pal.text);
            widgets::wrapped(ui, body, Face::Regular, 12.0, pal.muted, (inner_w - 30.0).max(80.0), Align::Center);
        });
    });
}

// ---------------------------------------------------------------------------
// Профили и подписки
// ---------------------------------------------------------------------------

fn lists_card(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, ctx: &Context) {
    widgets::card(ui, pal, |ui| {
        let card_w = ui.available_width();
        let wide = card_w >= 560.0;
        if wide {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 360.0).max(140.0));
                    text(ui, "Профили и подписки", Face::SemiBold, 16.0, pal.text);
                    text(ui, "Выберите сервер для подключения или добавьте новые.", Face::Regular, 12.5, pal.muted);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, pal, "Добавить подписку", BtnKind::Secondary, Some(Icon::Plus), BtnSize::Sm, true).clicked() {
                        app.open_subscription_modal();
                    }
                    if button(ui, pal, "Вставить ссылку", BtnKind::Ghost, Some(Icon::Link), BtnSize::Sm, true).clicked() {
                        app.open_share_modal();
                    }
                });
            });
        } else {
            text(ui, "Профили и подписки", Face::SemiBold, 16.0, pal.text);
            text(ui, "Выберите сервер для подключения или добавьте новые.", Face::Regular, 12.5, pal.muted);
            ui.add_space(6.0);
            let row_w = ui.available_width();
            ui.allocate_ui_with_layout(vec2(row_w, 34.0), Layout::right_to_left(Align::Center), |ui| {
                if button(ui, pal, "Добавить подписку", BtnKind::Secondary, Some(Icon::Plus), BtnSize::Sm, true).clicked() {
                    app.open_subscription_modal();
                }
                if button(ui, pal, "Вставить ссылку", BtnKind::Ghost, Some(Icon::Link), BtnSize::Sm, true).clicked() {
                    app.open_share_modal();
                }
            });
        }
        ui.add_space(8.0);
        let tabs = [format!("Профили · {}", snap.profiles.len()), format!("Подписки · {}", snap.subscriptions.len())];
        let tab_refs: Vec<&str> = tabs.iter().map(|s| s.as_str()).collect();
        let selected = if app.home.tab == HomeTab::Profiles { 0 } else { 1 };
        if let Some(idx) = widgets::segmented(ui, pal, "home-tabs", &tab_refs, selected, true, true) {
            app.home.tab = if idx == 0 { HomeTab::Profiles } else { HomeTab::Subscriptions };
        }
        ui.add_space(8.0);
        let inner_w = card_w - 16.0;
        match app.home.tab {
            HomeTab::Profiles => {
                if snap.profiles.is_empty() {
                    widgets::empty_state(ui, pal, Icon::Server, "Профилей пока нет", "Добавьте подписку или вставьте ссылку — серверы появятся в этом списке.", |ui| {
                        if button(ui, pal, "Добавить подписку", BtnKind::Primary, Some(Icon::Plus), BtnSize::Sm, true).clicked() {
                            app.open_subscription_modal();
                        }
                    });
                } else {
                    for p in &snap.profiles {
                        profile_row(app, ui, pal, snap, p, inner_w, ctx);
                    }
                }
            }
            HomeTab::Subscriptions => {
                if snap.subscriptions.is_empty() {
                    widgets::empty_state(ui, pal, Icon::Rss, "Подписок пока нет", "Добавьте ссылку на подписку — ShelbyThrone загрузит из неё профили. Обновить их можно в любой момент кнопкой рядом с подпиской.", |ui| {
                        if button(ui, pal, "Добавить подписку", BtnKind::Primary, Some(Icon::Plus), BtnSize::Sm, true).clicked() {
                            app.open_subscription_modal();
                        }
                    });
                } else {
                    for sub in &snap.subscriptions {
                        subscription_row(app, ui, pal, sub, inner_w, ctx);
                    }
                }
            }
        }
    });
}

fn profile_row(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, p: &Profile, inner_w: f32, ctx: &Context) {
    let active = snap.active_profile_id.as_deref() == Some(p.id.as_str());
    let testing = app.is_busy(&BusyKey::TestProfile(p.id.clone()));
    let exit_label = crate::ui::country::exit_display(
        p.exit_country_code.as_deref(),
        p.exit_country.as_deref(),
    );
    let server_label = crate::ui::country::server_display(
        &p.name,
        &p.server,
        p.country_code.as_deref(),
        p.country.as_deref(),
    );
    let country = exit_label.or_else(|| server_label.map(|c| format!("сервер: {c}")));
    let meta = match country {
        Some(country) => format!("{country} · {} · {}:{}", p.protocol, p.server, p.port),
        None => format!("{} · {}:{}", p.protocol, p.server, p.port),
    };
    let row_w = (inner_w - 22.0).max(200.0);
    let (resp, _) = widgets::row_frame(ui, pal, ("profile", &p.id), 54.0, active, |ui| {
        let (rc, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
        if active {
            widgets::gradient_circle(ui.painter(), rc.center(), 11.0, pal.accent_a, pal.accent_b, true);
            icons::paint_centered(ui.painter(), rc.center(), 12.0, Icon::Check, pal.on_accent, 2.9);
        } else {
            ui.painter().circle_stroke(rc.center(), 10.0, Stroke::new(1.5, pal.border_strong));
        }
        ui.add_space(2.0);
        let text_w = (row_w - 230.0).max(80.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            text_trunc(ui, p.name.clone(), Face::SemiBold, 13.5, pal.text);
            text_trunc(ui, meta.clone(), Face::Regular, 11.5, pal.muted);
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, pal, Icon::Trash, 30.0, true, true, "Удалить профиль").clicked() {
                app.modal = Modal::Confirm {
                    title: "Удалить профиль?".to_string(),
                    message: format!(
                        "Профиль «{}» будет удалён с этого компьютера.{}{}",
                        p.name,
                        if active { " Он выбран для подключения — VPN будет отключён." } else { "" },
                        " Вернуть его можно, только добавив ссылку или подписку заново."
                    ),
                    confirm_label: "Удалить".to_string(),
                    danger: true,
                    busy: false,
                    action: ConfirmAction::DeleteProfile { id: p.id.clone(), name: p.name.clone() },
                };
            }
            if testing {
                widgets::spinner(ui, pal, 22.0, pal.accent_ink);
            } else if icon_button(ui, pal, Icon::Wave, 30.0, true, false, "Проверить задержку").clicked() {
                app.test_profile(ctx, p.id.clone(), p.name.clone());
            }
            let lat = fmt_latency(p.latency_ms);
            ui.add_space(2.0);
            let lw = widgets::measure(ui, &lat, Face::SemiBold, 12.0).max(46.0) + 6.0;
            let (lrect, _) = ui.allocate_exact_size(vec2(lw, 22.0), Sense::hover());
            ui.painter().text(lrect.right_center(), Align2::RIGHT_CENTER, lat, theme::font(Face::SemiBold, 12.0), latency_color(pal, p.latency_ms));
        });
    });
    if resp.clicked() && !active {
        app.set_active_profile(ctx, Some(p.id.clone()));
    } else if resp.hovered() {
        let _ = resp.on_hover_cursor(CursorIcon::PointingHand);
    }
    ui.add_space(2.0);
}

fn subscription_row(app: &mut App, ui: &mut Ui, pal: &Palette, sub: &shelbythrone_lib::models::Subscription, inner_w: f32, ctx: &Context) {
    let refreshing = app.is_busy(&BusyKey::RefreshSub(sub.id.clone()));
    let row_w = (inner_w - 22.0).max(200.0);
    let has_error = sub.last_error.is_some();
    let height = if has_error { 76.0 } else { 60.0 };
    let now = now_ms();
    let (_, _) = widgets::row_frame(ui, pal, ("subscription", &sub.id), height, false, |ui| {
        let (tile, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
        ui.painter().rect(tile, CornerRadius::same(10), pal.info_soft, Stroke::new(1.0, pal.info_border), StrokeKind::Inside);
        icons::paint_centered(ui.painter(), tile.center(), 16.0, Icon::Rss, pal.info, 1.9);
        ui.add_space(2.0);
        let text_w = (row_w - 230.0).max(80.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                let badge_w = if sub.auto_update { 44.0 } else { 0.0 };
                text_trunc(ui, sub.name.clone(), Face::SemiBold, 13.5, pal.text);
                if sub.auto_update {
                    widgets::pill(ui, pal, "авто", Tone::Outline, true);
                }
                let _ = badge_w;
            });
            text_trunc(ui, sub.url.clone(), Face::Mono, 11.0, pal.muted);
            text_trunc(
                ui,
                format!(
                    "{} {} · обновлено {}",
                    sub.profile_count,
                    plural(sub.profile_count as u64, "профиль", "профиля", "профилей"),
                    fmt_relative(now, sub.updated_at)
                ),
                Face::Regular, 11.5, pal.muted,
            );
            if let Some(err) = &sub.last_error {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::new(13.0, 14.0), Sense::hover());
                    icons::paint_centered(ui.painter(), r.center(), 12.0, Icon::AlertTriangle, pal.warning, 2.0);
                    text_trunc(ui, err.clone(), Face::Regular, 11.0, pal.warning);
                });
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, pal, Icon::Trash, 30.0, true, true, "Удалить подписку").clicked() {
                app.modal = Modal::Confirm {
                    title: "Удалить подписку?".to_string(),
                    message: format!("Подписка «{}» будет удалена из списка. Обновить её больше не получится, пока вы не добавите её снова.", sub.name),
                    confirm_label: "Удалить".to_string(),
                    danger: true,
                    busy: false,
                    action: ConfirmAction::DeleteSubscription { id: sub.id.clone(), name: sub.name.clone() },
                };
            }
            if refreshing {
                widgets::spinner(ui, pal, 22.0, pal.accent_ink);
            } else if icon_button(ui, pal, Icon::Refresh, 30.0, true, false, "Обновить подписку").clicked() {
                app.refresh_subscription(ctx, sub.id.clone());
            }
        });
    });
    ui.add_space(2.0);
}
