//! Приложения и домены.

use eframe::egui::{self, Align, CornerRadius, CursorIcon, Frame, Key, Layout, Margin, ScrollArea, Sense, Stroke, StrokeKind, Ui};
use shelbythrone_lib::models::{AppCandidate, AppRule, AppSnapshot, DomainKind, DomainRule, RouteMode, RuleSource};

use crate::app::{App, BusyKey, Modal};
use crate::ui::icons::Icon;
use crate::ui::status::{fmt_relative, mode_name, now_ms, plural};
use crate::ui::theme::{Face, Palette};
use crate::ui::widgets::{self, button, icon_button, pill, pill_with_icon, text, text_trunc, BtnKind, BtnSize, Tone};

const KINDS: [DomainKind; 4] = [DomainKind::Domain, DomainKind::Keyword, DomainKind::Ip, DomainKind::Cidr];

fn kind_label(kind: DomainKind) -> &'static str {
    match kind {
        DomainKind::Domain => "Домен",
        DomainKind::Keyword => "Ключевое слово",
        DomainKind::Ip => "IP-адрес",
        DomainKind::Cidr => "Подсеть",
    }
}

fn kind_placeholder(kind: DomainKind) -> &'static str {
    match kind {
        DomainKind::Domain => "example.com",
        DomainKind::Keyword => "openai",
        DomainKind::Ip => "203.0.113.10",
        DomainKind::Cidr => "203.0.113.0/24",
    }
}

fn validate_process_name(raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Err("Укажите имя файла, например Telegram.exe.".to_string());
    }
    if v.contains('\\') || v.contains('/') || v.as_bytes().get(1) == Some(&b':') {
        return Err("Укажите только имя файла, например Telegram.exe. Путь можно выбрать кнопкой «Выбрать .exe».".to_string());
    }
    if v.chars().any(|c| c.is_whitespace()) {
        return Err("В имени файла не должно быть пробелов. Пример: Telegram.exe.".to_string());
    }
    if v.chars().any(|c| "<>:\"|?*".contains(c)) {
        return Err("Имя файла содержит недопустимые символы.".to_string());
    }
    if !v.to_lowercase().ends_with(".exe") {
        return Err("Имя должно заканчиваться на .exe — например, Telegram.exe.".to_string());
    }
    if v.chars().count() > 120 {
        return Err("Слишком длинное имя файла.".to_string());
    }
    Ok(v.to_string())
}

#[derive(Clone, Copy)]
struct RoutePill {
    label: &'static str,
    tone: Tone,
    icon: Icon,
}

fn apps_pill(mode: RouteMode, tun_active: bool) -> RoutePill {
    match mode {
        RouteMode::Direct => RoutePill { label: "не действует", tone: Tone::Neutral, icon: Icon::Minus },
        _ if !tun_active => RoutePill { label: "нужен TUN", tone: Tone::Warn, icon: Icon::Minus },
        RouteMode::Selected => RoutePill { label: "в VPN", tone: Tone::Accent, icon: Icon::ArrowRight },
        RouteMode::Full => RoutePill { label: "напрямую", tone: Tone::Info, icon: Icon::ArrowRight },
    }
}

fn manual_domain_pill(mode: RouteMode) -> RoutePill {
    match mode {
        RouteMode::Selected => RoutePill { label: "в VPN", tone: Tone::Accent, icon: Icon::ArrowRight },
        RouteMode::Full => RoutePill { label: "напрямую", tone: Tone::Info, icon: Icon::ArrowRight },
        RouteMode::Direct => RoutePill { label: "не действует", tone: Tone::Neutral, icon: Icon::Minus },
    }
}

fn scanner_pill(mode: RouteMode) -> RoutePill {
    match mode {
        RouteMode::Direct => RoutePill { label: "не действует", tone: Tone::Neutral, icon: Icon::Minus },
        _ => RoutePill { label: "в VPN всегда", tone: Tone::Scan, icon: Icon::Radar },
    }
}

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette) {
    ScrollArea::vertical().id_salt("page-apps").auto_shrink([false, false]).show(ui, |ui| {
        section(app, ui, pal);
    });
}

/// Содержимое раздела «Приложения и домены» без собственной прокрутки — используется
/// на объединённой странице «Правила».
pub fn section(app: &mut App, ui: &mut Ui, pal: &Palette) {
    let snap = app.snapshot.clone();
    let settings = app.settings();
    let ctx = ui.ctx().clone();
    let mode = settings.mode;
    let tun_active = snap.status.tun_active;

    ui.set_width(ui.available_width());
        let avail = ui.available_width();
        if avail >= 1080.0 {
            let gap = 18.0;
            let col_w = ((avail - gap - 16.0) / 2.0).floor();
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(col_w);
                    apps_card(app, ui, pal, &snap, mode, tun_active, &ctx);
                });
                ui.add_space(gap);
                ui.vertical(|ui| {
                    ui.set_width(col_w);
                    domains_card(app, ui, pal, &snap, mode, tun_active, &ctx);
                });
            });
        } else {
            apps_card(app, ui, pal, &snap, mode, tun_active, &ctx);
            ui.add_space(16.0);
            domains_card(app, ui, pal, &snap, mode, tun_active, &ctx);
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(15.0, 16.0), Sense::hover());
            crate::ui::icons::paint_centered(ui.painter(), r.center(), 14.0, Icon::Info, pal.faint, 1.9);
            let mut note = format!(
                "Сейчас выбран режим «{}». Изменения правил применяются сразу — если VPN подключён, ядро перезапустится с новыми правилами.",
                mode_name(mode)
            );
            if !tun_active && mode != RouteMode::Direct {
                note.push_str(" Приложения учитываются только при включённом TUN и правах администратора.");
            }
            widgets::wrapped(ui, &note, Face::Regular, 12.0, pal.muted, ui.available_width(), Align::LEFT);
        });
    ui.add_space(20.0);
}

fn apps_card(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, mode: RouteMode, tun_active: bool, ctx: &egui::Context) {
    let choosing = false;
    let _ = choosing;
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        let pill_info = apps_pill(mode, tun_active);
        ui.horizontal(|ui| {
            let tw = (inner_w - 140.0).max(120.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    text(ui, "Приложения", Face::SemiBold, 16.0, pal.text);
                    pill(ui, pal, &snap.app_rules.len().to_string(), Tone::Neutral, true);
                });
                let help = if mode == RouteMode::Full {
                    "Сейчас режим «Весь трафик в VPN» — списки и правила для приложений отключены. Чтобы управлять ими, выберите «Только выбранное — в VPN».".to_string()
                } else if !tun_active {
                    "Правила для приложений применяются только при включённом TUN. Пока TUN выключен, этот список ни на что не влияет.".to_string()
                } else if mode == RouteMode::Selected {
                    "Отмеченные приложения пойдут через VPN, остальные — напрямую.".to_string()
                } else {
                    "В режиме «Весь трафик в VPN» приложения не используются как исключения — весь трафик идёт через VPN.".to_string()
                };
                widgets::wrapped(ui, &help, Face::Regular, 12.5, pal.muted, tw, Align::LEFT);
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                pill_with_icon(ui, pal, pill_info.label, pill_info.tone, Some(pill_info.icon));
            });
        });
        ui.add_space(10.0);
        // Подсказка про TUN
        if tun_active {
            widgets::callout(ui, pal, Tone::Success, Some(Icon::Shield), |ui| {
                let msg = if mode == RouteMode::Direct {
                    "TUN активен. Правила для приложений готовы, но сейчас выбран режим «Всё напрямую» — они не действуют."
                } else {
                    "TUN активен. Правила для приложений работают."
                };
                widgets::wrapped(ui, msg, Face::Regular, 12.0, pal.text2, inner_w - 64.0, Align::LEFT);
            });
        } else {
            widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                widgets::wrapped(
                    ui,
                    "Правила для приложений работают через TUN (нужны права администратора). В режиме системного прокси приложения не определяются — они пойдут в обход этих правил.",
                    Face::Regular, 12.0, pal.text2, inner_w - 70.0, Align::LEFT,
                );
                ui.add_space(4.0);
                if snap.is_admin {
                    if button(ui, pal, "Включить TUN", BtnKind::Secondary, Some(Icon::Shield), BtnSize::Sm, true).clicked() {
                        let mut s = app.base_settings();
                        s.tun_enabled = true;
                        app.apply_settings(ctx, s);
                    }
                } else if button(ui, pal, "Запустить от имени администратора", BtnKind::Secondary, Some(Icon::Shield), BtnSize::Sm, !app.is_busy(&BusyKey::Elevate)).clicked() {
                    app.relaunch_elevated(ctx);
                }
            });
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if button(ui, pal, "Выбрать .exe", BtnKind::Secondary, Some(Icon::Folder), BtnSize::Md, true).clicked() {
                app.choose_apps_dialog(ctx);
            }
            if button(
                ui,
                pal,
                "Диспетчер задач",
                BtnKind::Secondary,
                Some(Icon::AppWindow),
                BtnSize::Md,
                true,
            )
            .on_hover_text("Показать запущенные процессы и добавить нужный .exe без выбора файла")
            .clicked()
            {
                app.open_process_modal();
            }
            ui.add_space(2.0);
            text(ui, "Или поймайте .exe в списке запущенных процессов", Face::Regular, 12.0, pal.muted);
        });
        ui.add_space(8.0);
        // Форма добавления по имени
        let btn_w = widgets::button_width(ui, "Добавить", Some(Icon::Plus), BtnSize::Md);
        let input_w = (inner_w - btn_w - 8.0).max(120.0);
        let app_text_before = app.apps.app_text.clone();
        let mut submit = false;
        ui.horizontal(|ui| {
            let err = app.apps.app_error.clone();
            let resp = widgets::text_input(ui, pal, "app-name-input", &mut app.apps.app_text, "Имя файла, например Telegram.exe", input_w, true, err.is_some(), true);
            if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submit = true;
            }
            if button(ui, pal, "Добавить", BtnKind::Secondary, Some(Icon::Plus), BtnSize::Md, !app.apps.app_text.trim().is_empty()).clicked() {
                submit = true;
            }
        });
        if submit {
            match validate_process_name(&app.apps.app_text) {
                Err(e) => app.apps.app_error = Some(e),
                Ok(name) => {
                    if snap.app_rules.iter().any(|a| a.process_name.eq_ignore_ascii_case(&name)) {
                        app.apps.app_error = Some(format!("Приложение «{name}» уже есть в списке."));
                    } else {
                        app.apps.app_error = None;
                        app.apps.app_text.clear();
                        app.add_app_by_name(ctx, name);
                    }
                }
            }
        }
        if let Some(err) = app.apps.app_error.clone() {
            widgets::field_error(ui, pal, &err);
        }
        let _ = app_text_before;
        ui.add_space(8.0);
        if snap.app_rules.is_empty() {
            widgets::empty_state(ui, pal, Icon::AppWindow, "Приложений пока нет", "Выберите .exe кнопкой выше или введите имя процесса вручную — например, Telegram.exe. Одно правило действует на весь компьютер, путь указывать необязательно.", |_ui| {});
        } else {
            for rule in &snap.app_rules {
                app_rule_row(app, ui, pal, rule, mode, tun_active, inner_w, ctx);
            }
        }
    });
}

fn app_rule_row(app: &mut App, ui: &mut Ui, pal: &Palette, rule: &AppRule, mode: RouteMode, tun_active: bool, inner_w: f32, ctx: &egui::Context) {
    let pill_info = apps_pill(mode, tun_active);
    let row_inner_w = (inner_w - 22.0).max(200.0);
    let (_, _) = widgets::row_frame(ui, pal, ("app-rule", &rule.id), 54.0, false, |ui| {
        widgets::icon_tile(ui, 34.0, pal.surface2, pal.border_subtle, Icon::AppWindow, pal.text2, 16.0);
        ui.add_space(2.0);
        let text_w = (row_inner_w - 220.0).max(100.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                text_trunc(ui, rule.process_name.clone(), Face::MonoSemiBold, 12.5, pal.text);
                pill(ui, pal, "вручную", Tone::Outline, true);
            });
            match &rule.path {
                Some(path) => text_trunc(ui, path.clone(), Face::Mono, 10.5, pal.muted),
                None => text_trunc(ui, "путь не указан — правило по имени процесса", Face::Regular, 11.0, pal.muted),
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, pal, Icon::Trash, 30.0, true, true, "Удалить приложение из списка").clicked() {
                app.remove_app_rule_dialog(ctx, rule.id.clone(), rule.process_name.clone());
            }
            pill_with_icon(ui, pal, pill_info.label, pill_info.tone, Some(pill_info.icon));
        });
    });
    let _ = Modal::None;
}

fn domains_card(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, mode: RouteMode, _tun_active: bool, ctx: &egui::Context) {
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        ui.horizontal(|ui| {
            let tw = (inner_w - 20.0).max(120.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    text(ui, "Домены и адреса", Face::SemiBold, 16.0, pal.text);
                    pill(ui, pal, &snap.domain_rules.len().to_string(), Tone::Neutral, true);
                });
                let help = match mode {
                    RouteMode::Selected => "Отмеченные домены, адреса и ключевые слова идут через VPN. Авто-правила — всегда через VPN.",
                    RouteMode::Full => "Ручные правила станут исключениями и пойдут напрямую. Авто-правила всегда идут через VPN.",
                    RouteMode::Direct => "Сейчас режим «Всё напрямую» — правила не действуют. Они заработают, как только вы смените режим.",
                };
                widgets::wrapped(ui, help, Face::Regular, 12.5, pal.muted, tw, Align::LEFT);
            });
        });
        ui.add_space(10.0);
        // Форма
        let btn_w = widgets::button_width(ui, "Добавить", Some(Icon::Plus), BtnSize::Md);
        let combo_w = 150.0;
        let input_w = (inner_w - combo_w - btn_w - 24.0).max(110.0);
        let mut submit = false;
        let mut kind_changed = false;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("domain-kind")
                .selected_text(egui::RichText::new(kind_label(app.apps.domain_kind)).font(crate::ui::theme::font(Face::Medium, 12.5)).color(pal.text))
                .width(118.0)
                .show_ui(ui, |ui| {
                    for k in KINDS {
                        if ui.selectable_value(&mut app.apps.domain_kind, k, kind_label(k)).changed() {
                            kind_changed = true;
                        }
                    }
                });
            let err = app.apps.domain_error.clone();
            let placeholder = kind_placeholder(app.apps.domain_kind);
            let resp = widgets::text_input(ui, pal, "domain-value-input", &mut app.apps.domain_text, placeholder, input_w, true, err.is_some(), true);
            if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submit = true;
            }
            if button(ui, pal, "Добавить", BtnKind::Secondary, Some(Icon::Plus), BtnSize::Md, !app.apps.domain_text.trim().is_empty()).clicked() {
                submit = true;
            }
        });
        if kind_changed {
            app.apps.domain_error = None;
        }
        if submit {
            let kind = app.apps.domain_kind;
            match shelbythrone_lib::state::normalize_domain_rule(&app.apps.domain_text, Some(kind.as_str())) {
                Err(e) => app.apps.domain_error = Some(e),
                Ok((norm, _)) => {
                    if let Some(existing) = snap.domain_rules.iter().find(|r| r.value.eq_ignore_ascii_case(&norm)) {
                        let what = if existing.source == RuleSource::Scanner { "уже есть в списке (авто-правило)" } else { "уже есть в списке" };
                        app.apps.domain_error = Some(format!("«{norm}» {what}."));
                    } else {
                        app.apps.domain_error = None;
                        app.apps.domain_text.clear();
                        let raw = norm.clone();
                        app.add_domain(ctx, raw, Some(kind.as_str()));
                    }
                }
            }
        }
        if let Some(err) = app.apps.domain_error.clone() {
            widgets::field_error(ui, pal, &err);
        }
        ui.add_space(8.0);
        if snap.domain_rules.is_empty() {
            widgets::empty_state(ui, pal, Icon::Globe, "Правил пока нет", "Добавьте домен, ключевое слово, IP-адрес или подсеть — правило появится здесь и его можно будет включать и выключать.", |_ui| {});
        } else {
            for rule in &snap.domain_rules {
                domain_row(app, ui, pal, rule, mode, inner_w, ctx);
            }
        }
    });
}

fn domain_row(app: &mut App, ui: &mut Ui, pal: &Palette, rule: &DomainRule, mode: RouteMode, inner_w: f32, ctx: &egui::Context) {
    let scanner = rule.source == RuleSource::Scanner;
    let pill_info = if scanner { scanner_pill(mode) } else { manual_domain_pill(mode) };
    let row_inner_w = (inner_w - 22.0).max(200.0);
    let (_, _) = widgets::row_frame(ui, pal, ("domain-rule", &rule.id), 56.0, false, |ui| {
        let (tile, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), Sense::hover());
        let (bg, border, fg) = if scanner { (pal.scan_soft, pal.info_border, pal.scan) } else { (pal.surface2, pal.border_subtle, pal.text2) };
        ui.painter().rect(tile, CornerRadius::same(10), bg, Stroke::new(1.0, border), StrokeKind::Inside);
        crate::ui::icons::paint_centered(ui.painter(), tile.center(), 16.0, if scanner { Icon::Radar } else { Icon::Globe }, fg, 1.9);
        ui.add_space(2.0);
        let text_w = (row_inner_w - 230.0).max(100.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                let shown = widgets::ellipsize(&rule.value, 34);
                let vw = (text_w - 120.0).max(60.0);
                ui.allocate_ui_with_layout(egui::vec2(vw, 18.0), Layout::left_to_right(Align::Center), |ui| {
                    text_trunc(ui, shown, Face::MonoSemiBold, 12.5, pal.text);
                });
                pill(ui, pal, kind_label(rule.kind), Tone::Neutral, true);
            });
            ui.horizontal(|ui| {
                if scanner {
                    pill_with_icon(ui, pal, "добавлен сканером", Tone::Scan, Some(Icon::Radar));
                } else {
                    pill(ui, pal, "вручную", Tone::Outline, true);
                }
                let sub = if rule.note.is_empty() {
                    format!("добавлено {}", fmt_relative(now_ms(), rule.created_at))
                } else {
                    format!("{} · добавлено {}", rule.note, fmt_relative(now_ms(), rule.created_at))
                };
                text_trunc(ui, sub, Face::Regular, 11.0, pal.muted);
            });
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if icon_button(ui, pal, Icon::Trash, 30.0, true, true, "Удалить правило").clicked() {
                app.remove_domain_rule_dialog(ctx, rule.id.clone(), rule.value.clone());
            }
            pill_with_icon(ui, pal, pill_info.label, pill_info.tone, Some(pill_info.icon));
        });
    });
}
