//! Починка прокси: мастер, прогресс, отчёт.

use eframe::egui::{self, vec2, Align, Context, CornerRadius, CursorIcon, Frame, Layout, Margin, ScrollArea, Sense, Stroke, StrokeKind, Ui};
use shelbythrone_lib::models::{AppSnapshot, DoctorReport, DoctorStepStatus, DoctorVerdict};

use crate::app::{App, BusyKey};
use crate::ui::icons::{self, Icon};
use crate::ui::status::fmt_datetime;
use crate::ui::theme::{Face, Palette};
use crate::ui::widgets::{self, button_row_wrapped, pill, pill_with_icon, text, BtnKind, BtnSize, BtnSpec, Tone};

const CHECKS: [(&str, &str); 6] = [
    ("Права и окружение", "Администратор, переменные прокси, WinHTTP и политики"),
    ("Порты и зависшие процессы", "Кто занял порты и остались ли ядра от прошлых запусков"),
    ("Системный прокси", "Включён ли, куда указывает, хватает ли исключений"),
    ("Ядро и профиль", "Запущено ли ядро и выбран ли профиль подключения"),
    ("Реальный запрос", "Проверка через прокси, а не только «порт открыт»"),
    ("TUN-страховка", "Запасной вариант, если прокси починить не удалось"),
];

const PROGRESS_STEPS: [&str; 5] = [
    "Проверяем права и окружение",
    "Смотрим, какие порты заняты",
    "Проверяем системный прокси",
    "Проверяем ядро и профиль",
    "Проверяем реальный запрос через прокси",
];

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette) {
    let snap = app.snapshot.clone();
    let ctx = ui.ctx().clone();
    ScrollArea::vertical().id_salt("page-doctor").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        hero(app, ui, pal, &ctx);
        ui.add_space(16.0);
        if let Some((fix, started)) = app.doctor_ui.running {
            progress(ui, pal, fix, started.elapsed().as_secs_f32());
        } else if let Some(report) = snap.doctor.clone() {
            report_card(app, ui, pal, &snap, &report, &ctx);
        } else {
            widgets::card(ui, pal, |ui| {
                let w = ui.available_width();
                widgets::empty_state(ui, pal, Icon::Wrench, "Проверка ещё не запускалась", "Нажмите «Проверить и починить» — мастер проверит систему и покажет, что было не так, что удалось исправить и прошёл ли запрос через прокси. Отчёт появится здесь и сохранится до следующей проверки.", |_ui| {});
                let _ = w;
            });
        }
        ui.add_space(20.0);
    });
}

fn hero(app: &mut App, ui: &mut Ui, pal: &Palette, ctx: &Context) {
    let running = app.doctor_ui.running.is_some();
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        let gap = 24.0;
        let usable = (inner_w - 18.0).max(300.0);
        let left_w = ((usable - gap) * 0.57).floor();
        let right_w = usable - gap - left_w;
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.horizontal_top(|ui| {
                    let (tile, _) = ui.allocate_exact_size(vec2(54.0, 54.0), Sense::hover());
                    ui.painter().rect(tile, CornerRadius::same(17), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
                    icons::paint_centered(ui.painter(), tile.center(), 27.0, Icon::Wrench, pal.accent_ink, 1.9);
                    ui.add_space(6.0);
                    let tw = (left_w - 92.0).max(200.0);
                    ui.vertical(|ui| {
                        ui.set_width(tw);
                        ui.spacing_mut().item_spacing.y = 4.0;
                        text(ui, "Проверим и починим подключение", Face::SemiBold, 20.0, pal.text);
                        widgets::wrapped(
                            ui,
                            "Мастер посмотрит права, занятые порты, системный прокси и ядро. Если что-то мешает подключению, он исправит это сам, а затем проверит реальный запрос через прокси. Прежние настройки прокси сохраняются в резервной копии, чужие изменения не затираются.",
                            Face::Regular, 13.0, pal.text2, tw, Align::LEFT,
                        );
                        ui.add_space(8.0);
                        let specs = [
                            BtnSpec::new("Проверить и починить", BtnKind::Primary).icon(Icon::Wrench).size(BtnSize::Lg).enabled(!running),
                            BtnSpec::new("Только диагностика", BtnKind::Secondary).icon(Icon::Info).size(BtnSize::Lg).enabled(!running),
                        ];
                        let res = button_row_wrapped(ui, pal, &specs);
                        if res[0].clicked() && !running {
                            app.start_doctor(ctx, true);
                        }
                        if res[1].clicked() && !running {
                            app.start_doctor(ctx, false);
                        }
                        ui.add_space(2.0);
                        widgets::wrapped(ui, "«Только диагностика» ничего не меняет: мастер покажет, что мешает подключению, а исправлять вы будете сами.", Face::Regular, 12.0, pal.muted, tw, Align::LEFT);
                    });
                });
            });
            ui.add_space(gap);
            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.spacing_mut().item_spacing.y = 8.0;
                text(ui, "ЧТО ПРОВЕРЯЕМ", Face::SemiBold, 9.5, pal.muted);
                for (i, (title, body)) in CHECKS.iter().enumerate() {
                    ui.horizontal_top(|ui| {
                        let (num, _) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
                        ui.painter().rect(num, CornerRadius::same(7), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
                        ui.painter().text(num.center(), egui::Align2::CENTER_CENTER, (i + 1).to_string(), crate::ui::theme::font(Face::SemiBold, 11.0), pal.accent_ink);
                        ui.add_space(2.0);
                        let tw = (right_w - 46.0).max(120.0);
                        ui.vertical(|ui| {
                            ui.set_width(tw);
                            ui.spacing_mut().item_spacing.y = 1.0;
                            text(ui, *title, Face::Medium, 12.5, pal.text);
                            widgets::wrapped(ui, body, Face::Regular, 11.5, pal.muted, tw, Align::LEFT);
                        });
                    });
                }
            });
        });
    });
}

fn progress(ui: &mut Ui, pal: &Palette, fix: bool, elapsed: f32) {
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        ui.horizontal(|ui| {
            widgets::spinner(ui, pal, 22.0, pal.accent_ink);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                text(ui, if fix { "Проверяем и чиним…" } else { "Проверяем, ничего не меняем…" }, Face::SemiBold, 16.0, pal.text);
                text(ui, "Обычно это занимает несколько секунд. Окно можно не закрывать.", Face::Regular, 12.5, pal.muted);
            });
        });
        ui.add_space(12.0);
        let step = ((elapsed / 0.56).floor() as usize).min(PROGRESS_STEPS.len() - 1);
        for (i, label) in PROGRESS_STEPS.iter().enumerate() {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(18.0, 20.0), Sense::hover());
                if i < step {
                    icons::paint_centered(ui.painter(), r.center(), 17.0, Icon::CircleCheck, pal.success, 1.9);
                } else if i == step {
                    let _ = widgets::spinner_at(ui, pal, r.center(), 17.0, pal.accent_ink);
                } else {
                    ui.painter().circle_stroke(r.center(), 7.0, Stroke::new(1.5, pal.border_strong));
                }
                let color = if i < step { pal.text2 } else if i == step { pal.text } else { pal.muted };
                text(ui, *label, if i == step { Face::Medium } else { Face::Regular }, 13.0, color);
            });
            ui.add_space(4.0);
        }
        ui.add_space(8.0);
        widgets::skeleton(ui, pal, (inner_w * 0.92).max(80.0), 10.0, 5.0);
        ui.add_space(6.0);
        widgets::skeleton(ui, pal, (inner_w * 0.64).max(80.0), 10.0, 5.0);
    });
}

fn verdict_style(v: DoctorVerdict) -> (&'static str, Tone, Icon) {
    match v {
        DoctorVerdict::Ok => ("Всё работает", Tone::Success, Icon::CircleCheck),
        DoctorVerdict::Fixed => ("Исправлено", Tone::Success, Icon::Sparkles),
        DoctorVerdict::Partial => ("Частично", Tone::Warn, Icon::AlertTriangle),
        DoctorVerdict::Failed => ("Не удалось", Tone::Danger, Icon::CircleX),
        DoctorVerdict::Diagnosed => ("Только диагностика", Tone::Info, Icon::Info),
    }
}

fn step_style(s: DoctorStepStatus) -> (Tone, Icon, &'static str) {
    match s {
        DoctorStepStatus::Ok => (Tone::Success, Icon::CircleCheck, "в порядке"),
        DoctorStepStatus::Fixed => (Tone::Accent, Icon::Sparkles, "исправлено"),
        DoctorStepStatus::Issue => (Tone::Warn, Icon::AlertTriangle, "проблема"),
        DoctorStepStatus::Failed => (Tone::Danger, Icon::CircleX, "не удалось"),
        DoctorStepStatus::Skipped => (Tone::Neutral, Icon::Minus, "пропущено"),
    }
}

fn report_card(app: &mut App, ui: &mut Ui, pal: &Palette, snap: &AppSnapshot, report: &DoctorReport, ctx: &Context) {
    let (vlabel, vtone, vicon) = verdict_style(report.verdict);
    let (vfg, vbg, vborder) = widgets::tone_colors(pal, vtone);
    widgets::card(ui, pal, |ui| {
        let inner_w = ui.available_width();
        // Заголовок вердикта
        ui.horizontal_top(|ui| {
            let (tile, _) = ui.allocate_exact_size(vec2(54.0, 54.0), Sense::hover());
            ui.painter().rect(tile, CornerRadius::same(17), vbg, Stroke::new(1.0, vborder), StrokeKind::Inside);
            icons::paint_centered(ui.painter(), tile.center(), 26.0, vicon, vfg, 1.9);
            ui.add_space(6.0);
            let tw = (inner_w - 92.0).max(200.0);
            ui.vertical(|ui| {
                ui.set_width(tw);
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    pill(ui, pal, vlabel, vtone, false);
                    text(ui, format!("Последняя проверка: {}", fmt_datetime(report.finished_at)), Face::Regular, 12.0, pal.muted);
                });
                text(ui, report.title.clone(), Face::SemiBold, 20.0, pal.text);
                widgets::wrapped(ui, &report.summary, Face::Regular, 13.5, pal.text2, tw, Align::LEFT);
            });
        });
        ui.add_space(10.0);
        // Флаги
        ui.horizontal_wrapped(|ui| {
            if report.fix_applied {
                pill_with_icon(ui, pal, "Исправления применены", Tone::Success, Some(Icon::CircleCheck));
            } else {
                pill_with_icon(ui, pal, "Изменения не вносились", Tone::Neutral, Some(Icon::Minus));
            }
            if report.system_proxy_configured {
                pill_with_icon(ui, pal, "Системный прокси настроен", Tone::Success, Some(Icon::CircleCheck));
            } else {
                pill_with_icon(ui, pal, "Системный прокси не настроен", Tone::Warn, Some(Icon::AlertTriangle));
            }
            if report.inbound_reachable {
                pill_with_icon(ui, pal, "Локальный порт доступен", Tone::Success, Some(Icon::CircleCheck));
            } else {
                pill_with_icon(ui, pal, "Локальный порт недоступен", Tone::Danger, Some(Icon::CircleX));
            }
            if report.real_request_ok {
                pill_with_icon(ui, pal, "Запрос через прокси прошёл", Tone::Success, Some(Icon::CircleCheck));
            } else {
                pill_with_icon(ui, pal, "Запрос через прокси не прошёл", Tone::Warn, Some(Icon::AlertTriangle));
            }
            if report.tun_fallback_active {
                pill_with_icon(ui, pal, "TUN-страховка активна", Tone::Success, Some(Icon::Shield));
            } else if report.tun_fallback_available {
                pill_with_icon(ui, pal, "TUN-страховка доступна", Tone::Neutral, Some(Icon::Shield));
            }
        });
        ui.add_space(12.0);
        let has_issue = matches!(report.verdict, DoctorVerdict::Partial | DoctorVerdict::Failed)
            || !report.real_request_ok
            || report.steps.iter().any(|s| matches!(s.status, DoctorStepStatus::Issue | DoctorStepStatus::Failed));
        let show_tun = !report.tun_fallback_active && !snap.status.tun_active && has_issue;
        let elevating = app.is_busy(&BusyKey::Elevate);
        let mut specs = vec![
            BtnSpec::new("Повторить проверку", BtnKind::Primary).icon(Icon::Refresh).size(BtnSize::Sm),
            BtnSpec::new("Только диагностика", BtnKind::Ghost).icon(Icon::Info).size(BtnSize::Sm),
        ];
        if show_tun {
            if snap.is_admin {
                specs.push(BtnSpec::new("Включить TUN-страховку", BtnKind::Secondary).icon(Icon::Shield).size(BtnSize::Sm));
            } else {
                specs.push(BtnSpec::new("Запустить от имени администратора", BtnKind::Secondary).icon(Icon::Shield).size(BtnSize::Sm).enabled(!elevating));
            }
        }
        let res = button_row_wrapped(ui, pal, &specs);
        if res[0].clicked() {
            app.start_doctor(ctx, true);
        }
        if res[1].clicked() {
            app.start_doctor(ctx, false);
        }
        if show_tun && res.len() > 2 && res[2].clicked() {
            if snap.is_admin {
                let mut s = app.base_settings();
                s.tun_enabled = true;
                app.apply_settings(ctx, s);
            } else {
                app.relaunch_elevated(ctx);
            }
        }
        if show_tun && !snap.is_admin {
            ui.add_space(8.0);
            widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                widgets::wrapped(
                    ui,
                    "Для TUN-страховки нужны права администратора. Перезапустите ShelbyThrone от имени администратора и повторите проверку — мастер сам включит TUN, если прокси починить не удастся.",
                    Face::Regular, 12.0, pal.text2, inner_w - 60.0, Align::LEFT,
                );
            });
        }
        ui.add_space(12.0);
        widgets::divider(ui, pal);
        // Таймлайн
        ui.horizontal(|ui| {
            text(ui, "Что происходило", Face::SemiBold, 15.0, pal.text);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                text(ui, "по шагам: до, после и подробности", Face::Regular, 12.0, pal.muted);
            });
        });
        ui.add_space(8.0);
        for (i, step) in report.steps.iter().enumerate() {
            let (tone, icon, label) = step_style(step.status);
            let (fg, bg, border) = widgets::tone_colors(pal, tone);
            let content_w = (inner_w - 62.0).max(160.0);
            ui.horizontal_top(|ui| {
                let (tile, _) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::hover());
                ui.painter().rect(tile, CornerRadius::same(10), bg, Stroke::new(1.0, border), StrokeKind::Inside);
                icons::paint_centered(ui.painter(), tile.center(), 16.0, icon, fg, 1.9);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.set_width(content_w);
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.horizontal(|ui| {
                        text(ui, step.title.clone(), Face::SemiBold, 13.5, pal.text);
                        pill(ui, pal, label, tone, true);
                    });
                    Frame::new().fill(pal.surface2).stroke(Stroke::new(1.0, pal.border_subtle)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 9)).show(ui, |ui| {
                        ui.set_width((content_w - 26.0).max(100.0));
                        flow_line(ui, pal, "ДО", &step.before, pal.text2, false);
                        ui.add_space(4.0);
                        flow_line(ui, pal, "ПОСЛЕ", &step.after, pal.text, true);
                    });
                    widgets::wrapped(ui, &step.detail, Face::Regular, 12.0, pal.muted, content_w, Align::LEFT);
                    if i + 1 < report.steps.len() {
                        ui.add_space(4.0);
                    }
                });
            });
            ui.add_space(8.0);
        }
        // Технический лог
        ui.add_space(2.0);
        let log_id = egui::Id::new("doctor-log-toggle");
        let (rect, _) = ui.allocate_exact_size(vec2(inner_w, 42.0), Sense::hover());
        let resp = ui.interact(rect, log_id, egui::Sense::click());
        let hover = ui.ctx().animate_bool_with_time(log_id.with("hov"), resp.hovered(), 0.12);
        let fill = widgets::mix_color(pal.surface2, pal.surface3, hover);
        ui.painter().rect(rect, CornerRadius::same(12), fill, Stroke::new(1.0, pal.border), StrokeKind::Inside);
        icons::paint_centered(ui.painter(), egui::pos2(rect.left() + 22.0, rect.center().y), 15.0, Icon::Terminal, pal.text2, 1.9);
        ui.painter().text(egui::pos2(rect.left() + 36.0, rect.center().y), egui::Align2::LEFT_CENTER, format!("Технический лог проверки · {} строк", report.technical_log.len()), crate::ui::theme::font(Face::Medium, 13.0), pal.text2);
        icons::paint_centered(ui.painter(), egui::pos2(rect.right() - 22.0, rect.center().y), 15.0, if app.doctor_ui.log_open { Icon::ChevronDown } else { Icon::ChevronRight }, pal.muted, 1.9);
        let resp = if resp.hovered() { resp.on_hover_cursor(CursorIcon::PointingHand) } else { resp };
        if resp.clicked() {
            app.doctor_ui.log_open = !app.doctor_ui.log_open;
        }
        if app.doctor_ui.log_open {
            ui.add_space(6.0);
            Frame::new().fill(pal.surface_inset).stroke(Stroke::new(1.0, pal.border_subtle)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(14, 12)).show(ui, |ui| {
                ui.set_width((inner_w - 30.0).max(120.0));
                ScrollArea::vertical().id_salt("doctor-log-scroll").max_height(260.0).auto_shrink([false, false]).show(ui, |ui| {
                    if report.technical_log.is_empty() {
                        text(ui, "Технический лог пуст.", Face::Regular, 12.0, pal.muted);
                    } else {
                        for line in &report.technical_log {
                            let upper = line.to_uppercase();
                            let color = if upper.contains("ERROR") { pal.danger } else if upper.contains("WARN") { pal.warning } else { pal.text2 };
                            ui.add(egui::Label::new(egui::RichText::new(line).font(crate::ui::theme::font(Face::Mono, 11.0)).color(color)).wrap());
                        }
                    }
                });
            });
        }
    });
}

fn flow_line(ui: &mut Ui, pal: &Palette, tag: &str, value: &str, color: egui::Color32, after: bool) {
    ui.horizontal_top(|ui| {
        let (trect, _) = ui.allocate_exact_size(vec2(48.0, 16.0), Sense::hover());
        ui.painter().text(trect.left_top() + vec2(0.0, 2.0), egui::Align2::LEFT_TOP, tag, crate::ui::theme::font(Face::SemiBold, 9.5), if after { pal.accent_ink } else { pal.muted });
        let w = (ui.available_width() - 2.0).max(60.0);
        widgets::wrapped(ui, value, Face::Regular, 12.5, color, w, Align::LEFT);
    });
}
