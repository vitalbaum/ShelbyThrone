//! Автосканер.

use eframe::egui::{self, pos2, vec2, Align, Context, CornerRadius, Frame, Key, Layout, Margin, ScrollArea, Sense, Stroke, StrokeKind, Ui};
use shelbythrone_lib::models::{RouteMode, ScannerHit, ScannerSensitivity, ScannerSource};

use crate::app::{App, BusyKey, SaveState};
use crate::ui::icons::{self, Icon};
use crate::ui::status::{fmt_relative, fmt_thousands, now_ms, plural};
use crate::ui::theme::{mix, Face, Palette};
use crate::ui::widgets::{self, button, icon_button, pill, pill_with_icon, text, text_trunc, BtnKind, BtnSize, Tone};

fn sens_name(s: ScannerSensitivity) -> &'static str {
    match s {
        ScannerSensitivity::Low => "Низкая",
        ScannerSensitivity::Normal => "Обычная",
        ScannerSensitivity::High => "Высокая",
    }
}

fn sens_hint(s: ScannerSensitivity) -> &'static str {
    match s {
        ScannerSensitivity::Low => "Замечает только явные сбои. Меньше ложных срабатываний.",
        ScannerSensitivity::Normal => "Баланс: реагирует на повторяющиеся ошибки и таймауты.",
        ScannerSensitivity::High => "Ловит даже одиночные сбои. Срабатываний больше, часть может быть ложной.",
    }
}

fn source_label(s: ScannerSource) -> &'static str {
    match s {
        ScannerSource::Connections => "активное соединение",
        ScannerSource::CoreLog => "лог ядра",
        ScannerSource::Probe => "прямая проверка",
        ScannerSource::OsSocket => "сокеты Windows",
    }
}

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette) {
    let snap = app.snapshot.clone();
    let settings = app.settings();
    let ctx = ui.ctx().clone();
    let scanner = snap.scanner.clone();
    let busy_toggle = app.is_busy(&BusyKey::ScannerToggle);
    let busy_check = app.is_busy(&BusyKey::ScannerCheck);
    let busy_apply = app.is_busy(&BusyKey::ScannerApply);
    let pending_count = scanner.hits.iter().filter(|h| !h.auto_added).count();

    // Синхронизация черновика порога, если поле не в фокусе и нет ошибки.
    if !app.scanner.threshold_focused
        && app.scanner.threshold_error.is_none()
        && app.scanner.threshold_text != settings.scanner_error_threshold.to_string()
    {
        app.scanner.threshold_text = settings.scanner_error_threshold.to_string();
    }

    ScrollArea::vertical().id_salt("page-scanner").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        // Hero
        widgets::card(ui, pal, |ui| {
            let inner_w = ui.available_width();
            ui.horizontal(|ui| {
                let (orb, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
                if scanner.enabled {
                    widgets::gradient_rrect(ui.painter(), orb, 18.0, pal.accent_a, pal.accent_b);
                    icons::paint_centered(ui.painter(), orb.center(), 28.0, Icon::Radar, pal.on_accent, 2.0);
                } else {
                    ui.painter().rect(orb, CornerRadius::same(18), pal.surface2, Stroke::new(1.0, pal.border), StrokeKind::Inside);
                    icons::paint_centered(ui.painter(), orb.center(), 28.0, Icon::Radar, pal.muted, 2.0);
                }
                ui.add_space(4.0);
                let sw = 150.0;
                let tw = (inner_w - 56.0 - sw - 30.0).max(200.0);
                ui.vertical(|ui| {
                    ui.set_width(tw);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.horizontal(|ui| {
                        let title = if !scanner.enabled {
                            "Автосканер выключен"
                        } else if scanner.watching {
                            "Автосканер следит за соединениями"
                        } else {
                            "Автосканер включается…"
                        };
                        text(ui, title, Face::SemiBold, 16.0, pal.text);
                        pill(ui, pal, if scanner.enabled { if scanner.watching { "следит" } else { "запускается" } } else { "выключен" }, if scanner.enabled { Tone::Accent } else { Tone::Neutral }, true);
                    });
                    let body = if scanner.enabled {
                        "Фоновый сканер собирает наблюдения, а кнопка «Проверить сейчас» быстро проверяет текущие вкладки, приложения и свежий DNS-кэш. Найденное применяется только кнопкой «Добавить всё в VPN» — VPN не перезапускается на каждой находке."
                    } else {
                        "Фоновый анализ остановлен. Кнопка «Проверить сейчас» всё равно доступна: она один раз проверит текущие соединения и домены из DNS-кэша. Найденное применяется отдельной кнопкой."
                    };
                    widgets::wrapped(ui, body, Face::Regular, 13.0, pal.text2, tw, Align::LEFT);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (sw_frame, _) = (ui.available_width(), 0.0);
                    let _ = sw_frame;
                    let toggle_on = scanner.enabled;
                    let mut checked = toggle_on;
                    let frame = Frame::new().fill(pal.surface2).stroke(Stroke::new(1.0, pal.border)).corner_radius(CornerRadius::same(18)).inner_margin(Margin::symmetric(12, 8));
                    frame.show(ui, |ui| {
                        ui.horizontal(|ui| {
                            text(ui, if toggle_on { "Включён" } else { "Выключен" }, Face::SemiBold, 12.5, pal.text2);
                            if widgets::toggle(ui, pal, "scanner-main-toggle", checked, !busy_toggle, busy_toggle) {
                                checked = !checked;
                                app.toggle_scanner(&ctx, checked);
                            }
                        });
                    });
                });
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if button(
                    ui,
                    pal,
                    if busy_check { "Проверяем…" } else { "Проверить сейчас" },
                    BtnKind::Primary,
                    Some(Icon::Radar),
                    BtnSize::Md,
                    !busy_check && !busy_apply,
                )
                .on_hover_text("Быстро проверить активные вкладки/приложения и свежий DNS-кэш. Работает даже при выключенном автосканере.")
                .clicked()
                {
                    app.scanner_check_now(&ctx);
                }
                if button(
                    ui,
                    pal,
                    if busy_apply { "Добавляем…".to_string() } else { format!("Добавить всё в VPN ({pending_count})") }.as_str(),
                    BtnKind::Secondary,
                    Some(Icon::Shield),
                    BtnSize::Md,
                    pending_count > 0 && !busy_apply && !busy_check,
                )
                .on_hover_text("Применить все найденные проблемные домены и IP. Подходящие готовые списки включатся автоматически, VPN перезапустится не более одного раза.")
                .clicked()
                {
                    app.scanner_apply_findings(&ctx);
                }
            });
            ui.add_space(14.0);
            // Счётчики
            let sw = (inner_w - 30.0) / 4.0;
            let stats = [
                ("Проверено соединений", fmt_thousands(scanner.scanned_connections), "с момента включения".to_string()),
                ("Помечено проблемными", fmt_thousands(scanner.flagged_count as u64), format!("{} с ошибками", plural(scanner.flagged_count as u64, "цель", "цели", "целей"))),
                ("Авто-правил в прокси", fmt_thousands(scanner.auto_proxy_count as u64), "сейчас в правилах".to_string()),
                ("Авто-добавлений", fmt_thousands(scanner.auto_added_count as u64), "всего найдено и добавлено".to_string()),
            ];
            ui.horizontal(|ui| {
                for (label, value, hint) in &stats {
                    stat_tile(ui, pal, sw, label, value, hint);
                }
            });
            ui.add_space(12.0);
            widgets::callout(ui, pal, Tone::Plain, Some(Icon::Info), |ui| {
                widgets::wrapped(ui, &scanner.note, Face::Regular, 12.0, pal.text2, inner_w - 60.0, Align::LEFT);
            });
            ui.add_space(6.0);
            text(
                ui,
                format!("Последняя проверка: {}", fmt_relative(now_ms(), scanner.last_scan_at.unwrap_or(0))),
                Face::Regular,
                11.5,
                pal.muted,
            );
        });

        ui.add_space(16.0);
        let avail = ui.available_width();
        let two_cols = avail >= 860.0;
        if two_cols {
            let gap = 18.0;
            let usable = (avail - 16.0).max(300.0);
            let left_w = ((usable - gap) * 0.585).floor();
            let right_w = usable - gap - left_w;
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    hits_card(app, ui, pal, &scanner, &ctx);
                });
                ui.add_space(gap);
                ui.vertical(|ui| {
                    ui.set_width(right_w);
                    settings_card(app, ui, pal, &settings, &scanner, &ctx);
                });
            });
        } else {
            hits_card(app, ui, pal, &scanner, &ctx);
            ui.add_space(16.0);
            settings_card(app, ui, pal, &settings, &scanner, &ctx);
        }
        ui.add_space(20.0);
    });
}

fn stat_tile(ui: &mut Ui, pal: &Palette, width: f32, label: &str, value: &str, hint: &str) {
    Frame::new().fill(pal.surface2).stroke(Stroke::new(1.0, pal.border_subtle)).corner_radius(CornerRadius::same(14)).inner_margin(Margin::symmetric(13, 11)).show(ui, |ui| {
        ui.vertical(|ui| {
            ui.set_width((width - 28.0).max(70.0));
            ui.spacing_mut().item_spacing.y = 3.0;
            text_trunc(ui, label.to_string(), Face::Medium, 11.5, pal.muted);
            text(ui, value, Face::MonoSemiBold, 23.0, pal.text);
            widgets::wrapped(ui, hint, Face::Regular, 11.0, pal.muted, (width - 28.0).max(70.0), Align::LEFT);
        });
    });
}

fn hits_card(app: &mut App, ui: &mut Ui, pal: &Palette, scanner: &shelbythrone_lib::models::ScannerState, ctx: &Context) {
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        let scanner_rules = app.snapshot.domain_rules.iter().filter(|r| r.source == shelbythrone_lib::models::RuleSource::Scanner).count();
        let can_clear = scanner.auto_proxy_count > 0 || scanner_rules > 0 || scanner.hits.iter().any(|h| h.auto_added);
        ui.horizontal(|ui| {
            let tw = (inner_w - 230.0).max(120.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    text(ui, "Находки", Face::SemiBold, 16.0, pal.text);
                    pill(ui, pal, &scanner.hits.len().to_string(), Tone::Neutral, true);
                });
                text(ui, "Домены и адреса, которые не открылись напрямую. Свежие — сверху.", Face::Regular, 12.5, pal.muted);
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if button(ui, pal, "Очистить авто-список", BtnKind::Danger, Some(Icon::Trash), BtnSize::Sm, can_clear).on_hover_text("Удалить правила, добавленные сканером").clicked() {
                    app.clear_scanner_auto_dialog(ctx);
                }
            });
        });
        ui.add_space(10.0);
        let mut hits: Vec<ScannerHit> = scanner.hits.clone();
        hits.sort_by(|a, b| b.last_seen_at.cmp(&a.last_seen_at));
        if hits.is_empty() {
            let body = "Нажмите «Проверить сейчас» — ShelbyThrone быстро проверит активные вкладки, приложения и свежий DNS-кэш. Проблемные домены и адреса появятся здесь.";
            widgets::empty_state(ui, pal, Icon::Radar, "Находок пока нет", body, |_ui| {});
        } else {
            let now = now_ms();
            for (i, hit) in hits.iter().enumerate() {
                hit_row(ui, pal, i, hit, now, inner_w);
            }
        }
        ui.add_space(10.0);
        widgets::divider(ui, pal);
        widgets::wrapped(
            ui,
            "«Очистить авто-список» удаляет только правила, которые добавил сканер. Ручные правила и списки остаются на месте.",
            Face::Regular, 11.5, pal.muted, inner_w, Align::LEFT,
        );
    });
}

fn hit_row(ui: &mut Ui, pal: &Palette, index: usize, hit: &ScannerHit, now: u64, inner_w: f32) {
    let row_w = (inner_w - 22.0).max(200.0);
    let height = 76.0;
    let (_, _) = widgets::row_frame(ui, pal, ("hit", index), height, false, |ui| {
        let (tile, _) = ui.allocate_exact_size(vec2(34.0, 34.0), Sense::hover());
        let (bg, border, fg) = if hit.auto_added { (pal.accent_soft, pal.accent_border, pal.accent_ink) } else { (pal.scan_soft, pal.info_border, pal.scan) };
        ui.painter().rect(tile, CornerRadius::same(10), bg, Stroke::new(1.0, border), StrokeKind::Inside);
        icons::paint_centered(ui.painter(), tile.center(), 16.0, if hit.auto_added { Icon::CircleCheck } else { Icon::Radar }, fg, 1.9);
        ui.add_space(2.0);
        let text_w = (row_w - 60.0).max(140.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.horizontal(|ui| {
                let target_w = (text_w - 236.0).max(60.0);
                ui.allocate_ui_with_layout(vec2(target_w, 18.0), Layout::left_to_right(Align::Center), |ui| {
                    text_trunc(ui, hit.target.clone(), Face::MonoSemiBold, 12.5, pal.text);
                });
                pill(ui, pal, if hit.kind == "domain" { "домен" } else { "IP" }, Tone::Neutral, true);
                if hit.auto_added {
                    pill_with_icon(ui, pal, "добавлен в прокси", Tone::Accent, Some(Icon::Check));
                } else {
                    pill(ui, pal, "наблюдаем", Tone::Outline, true);
                }
            });
            text_trunc(ui, hit.reason.clone(), Face::Regular, 13.0, pal.text2);
            let meta = format!(
                "{} · {} {} · {}",
                source_label(hit.source),
                hit.occurrences,
                plural(hit.occurrences as u64, "срабатывание", "срабатывания", "срабатываний"),
                fmt_relative(now, hit.last_seen_at)
            );
            ui.horizontal(|ui| {
                text_trunc(ui, meta, Face::Regular, 11.0, pal.muted);
                ui.add_space(4.0);
                // Шкала оценки
                let (rect, _) = ui.allocate_exact_size(vec2(38.0, 11.0), Sense::hover());
                for i in 0..5 {
                    let cell = egui::Rect::from_min_size(pos2(rect.left() + i as f32 * 7.5, rect.top() + 0.5), vec2(5.0, 10.0));
                    let filled = i < hit.score.min(5) as usize;
                    if filled {
                        ui.painter().rect_filled(cell, CornerRadius::same(2), mix(pal.accent_a, pal.accent_b, i as f32 / 4.0));
                    } else {
                        ui.painter().rect(cell, CornerRadius::same(2), pal.surface3, Stroke::new(1.0, pal.border_subtle), StrokeKind::Inside);
                    }
                }
            });
        });
    });
}

fn settings_card(app: &mut App, ui: &mut Ui, pal: &Palette, settings: &shelbythrone_lib::models::Settings, scanner: &shelbythrone_lib::models::ScannerState, ctx: &Context) {
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        text(ui, "Как сканер ловит проблемы", Face::SemiBold, 16.0, pal.text);
        text(ui, "Настройки применяются сразу и работают, пока сканер включён.", Face::Regular, 12.5, pal.muted);

        if app.save_state == SaveState::Error {
            if let Some(err) = app.settings_error.clone() {
                ui.add_space(8.0);
                widgets::callout(ui, pal, Tone::Danger, Some(Icon::AlertTriangle), |ui| {
                    widgets::wrapped(ui, &format!("Не удалось сохранить. {err}"), Face::Regular, 12.0, pal.text2, inner_w - 60.0, Align::LEFT);
                });
            }
        }

        ui.add_space(12.0);
        text(ui, "Чувствительность", Face::Medium, 13.0, pal.text);
        ui.add_space(6.0);
        let options = ["Низкая", "Обычная", "Высокая"];
        let selected = match settings.scanner_sensitivity {
            ScannerSensitivity::Low => 0,
            ScannerSensitivity::Normal => 1,
            ScannerSensitivity::High => 2,
        };
        if let Some(idx) = widgets::segmented(ui, pal, "scanner-sens", &options, selected, true, true) {
            let mut s = app.base_settings();
            s.scanner_sensitivity = match idx {
                0 => ScannerSensitivity::Low,
                2 => ScannerSensitivity::High,
                _ => ScannerSensitivity::Normal,
            };
            app.apply_settings(ctx, s);
        }
        ui.add_space(6.0);
        text(ui, sens_hint(settings.scanner_sensitivity), Face::Regular, 12.0, pal.muted);

        ui.add_space(10.0);
        widgets::divider(ui, pal);
        text(ui, "Порог срабатывания", Face::Medium, 13.0, pal.text);
        ui.add_space(6.0);
        let displayed = settings.scanner_error_threshold;
        let mut minus = false;
        let mut plus = false;
        let mut commit = false;
        ui.horizontal(|ui| {
            if icon_button(ui, pal, Icon::Minus, 30.0, displayed > 1, false, "Уменьшить порог").clicked() && displayed > 1 {
                minus = true;
            }
            let err = app.scanner.threshold_error.clone();
            let resp = widgets::text_input(ui, pal, "scanner-threshold", &mut app.scanner.threshold_text, "3", 54.0, true, err.is_some(), true);
            app.scanner.threshold_focused = resp.has_focus();
            if resp.lost_focus() {
                commit = true;
            }
            if icon_button(ui, pal, Icon::Plus, 30.0, displayed < 10, false, "Увеличить порог").clicked() && displayed < 10 {
                plus = true;
            }
            ui.add_space(2.0);
            text(ui, "ошибок подряд", Face::Regular, 12.0, pal.muted);
            if app.save_state == SaveState::Saving {
                ui.add_space(4.0);
                widgets::spinner(ui, pal, 16.0, pal.muted);
            }
        });
        if minus || plus {
            let new_val = if plus { (displayed + 1).min(10) } else { displayed.saturating_sub(1).max(1) };
            app.scanner.threshold_text = new_val.to_string();
            app.scanner.threshold_error = None;
            app.scanner.threshold_focused = false;
            commit = false;
            let mut s = app.base_settings();
            s.scanner_error_threshold = new_val;
            app.apply_settings(ctx, s);
        }
        if commit {
            commit_threshold(app, ctx, displayed);
        }
        if let Some(err) = app.scanner.threshold_error.clone() {
            widgets::field_error(ui, pal, &err);
        } else {
            widgets::wrapped(
                ui,
                "Сколько ошибок или таймаутов подряд нужно, чтобы домен попал в список проблемных. Обычно хватает 3.",
                Face::Regular, 12.0, pal.muted, inner_w, Align::LEFT,
            );
        }
        ui.add_space(10.0);
        widgets::divider(ui, pal);
        widgets::callout(ui, pal, Tone::Info, Some(Icon::Info), |ui| {
            widgets::wrapped(
                ui,
                "Автоматического добавления больше нет: найденное применяется только кнопкой «Добавить всё в VPN». Так VPN не перезапускается на каждой находке. Если проблемный домен уже есть в готовом списке, при добавлении включится этот список.",
                Face::Regular, 12.0, pal.text2, inner_w - 60.0, Align::LEFT,
            );
        });
    });
    let _ = (scanner.enabled, RouteMode::Selected);
}

fn commit_threshold(app: &mut App, ctx: &Context, displayed: u32) {
    let raw = app.scanner.threshold_text.trim().to_string();
    match raw.parse::<u32>().ok().filter(|v| (1..=10).contains(v)) {
        None => app.scanner.threshold_error = Some("Порог — целое число от 1 до 10.".to_string()),
        Some(v) => {
            app.scanner.threshold_error = None;
            if v != displayed {
                let mut s = app.base_settings();
                s.scanner_error_threshold = v;
                app.apply_settings(ctx, s);
            }
        }
    }
}
