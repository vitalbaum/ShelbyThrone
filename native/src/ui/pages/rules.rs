//! Правила и списки (.srs).

use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, ScrollArea, Stroke, StrokeKind, Ui};

use crate::app::{App, BusyKey, Modal, Page};
use crate::ui::icons::Icon;
use crate::ui::status::{fmt_bytes, mode_name, plural, soft_rule_name};
use crate::ui::theme::{Face, Palette};
use crate::ui::widgets::{self, button, pill, text, text_trunc, BtnKind, BtnSize, Tone};

struct Group {
    category: &'static str,
    title: &'static str,
    sub: &'static str,
    badge: &'static str,
    tone: Tone,
    empty_title: &'static str,
    empty_text: &'static str,
}

const GROUPS: [Group; 4] = [
    Group {
        category: "local",
        title: "Мои правила",
        sub: "Локальные списки, созданные в приложении",
        badge: "локальный",
        tone: Tone::Accent,
        empty_title: "Локальных списков нет",
        empty_text: "Нажмите «Создать список», введите домены или IP — список появится здесь, как обычный .srs, и его можно будет включать и выключать.",
    },
    Group {
        category: "custom",
        title: "Наборы Shelby Throne",
        sub: "Небольшие списки, подготовленные для ShelbyThrone",
        badge: "Shelby Throne",
        tone: Tone::Accent,
        empty_title: "Наборов Shelby Throne нет",
        empty_text: "Здесь лежат STEAM WORKSHOP и CLOUDFLARE БАЗОВЫЙ.",
    },
    Group {
        category: "forkop",
        title: "Глобальные списки",
        sub: "Обновляемые подборки из forkop-lists и allow-domains",
        badge: "обновляемые",
        tone: Tone::Info,
        empty_title: "Глобальных списков нет",
        empty_text: "Добавьте .srs-файлы в resources\\rulesets или нажмите «Обновить глобальные списки».",
    },
    Group {
        category: "imported",
        title: "Импортированные",
        sub: "Ваши файлы .srs и .json",
        badge: "импорт",
        tone: Tone::Outline,
        empty_title: "Импортированных списков нет",
        empty_text: "Нажмите «Импортировать файл» и выберите .srs или .json — список появится здесь, его можно включать и удалять.",
    },
];

pub fn show(app: &mut App, ui: &mut Ui, pal: &Palette) {
    let snap = app.snapshot.clone();
    let settings = app.settings();
    let ctx = ui.ctx().clone();
    let mode = settings.mode;
    let importing = app.is_busy(&BusyKey::ImportFile);
    let updating_forkop = app.is_busy(&BusyKey::UpdateForkop);

    ScrollArea::vertical().id_salt("page-rules").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if mode == shelbythrone_lib::models::RouteMode::Full {
            ui.add_space(16.0);
            widgets::card(ui, pal, |ui| {
                let inner_w = ui.available_width();
                widgets::callout(ui, pal, Tone::Warn, Some(Icon::AlertTriangle), |ui| {
                    widgets::wrapped(
                        ui,
                        "Сейчас включён режим «Весь трафик в VPN». Списки, домены и приложения в нём не действуют — весь трафик и так идёт через VPN. Чтобы управлять правилами, переключитесь на «Только выбранное — в VPN» на главной.",
                        Face::Regular, 12.5, pal.text, inner_w - 70.0, Align::LEFT,
                    );
                });
                ui.add_space(8.0);
                let _ = inner_w;
                if button(ui, pal, "На главную", BtnKind::Secondary, Some(Icon::Home), BtnSize::Md, true).clicked() {
                    app.page = Page::Home;
                }
            });
            return;
        }
        // Вступление
        widgets::card(ui, pal, |ui| {
            let avail = ui.available_width();
            let btn_w = widgets::button_width(ui, "Импортировать файл", Some(Icon::Upload), BtnSize::Md);
            let update_w = widgets::button_width(
                ui,
                if updating_forkop { "Обновляем…" } else { "Обновить глобальные списки" },
                Some(Icon::Refresh),
                BtnSize::Md,
            );
            ui.horizontal(|ui| {
                let left_w = (avail - btn_w - update_w - 150.0).max(180.0);
                let (tile, _) = ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                ui.painter().rect(tile, CornerRadius::same(13), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
                crate::ui::icons::paint_centered(ui.painter(), tile.center(), 21.0, Icon::ListChecks, pal.accent_ink, 1.9);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.horizontal_wrapped(|ui| {
                        text(ui, "Как работают списки", Face::SemiBold, 14.0, pal.text);
                        pill(ui, pal, &format!("режим: {}", mode_name(mode)), Tone::Outline, true);
                    });
                    let help = match mode {
                        shelbythrone_lib::models::RouteMode::Selected => "Включённый список отправляет свой трафик через VPN. Всё, что не входит в списки, домены и приложения, идёт напрямую.",
                        shelbythrone_lib::models::RouteMode::Full => "Сейчас включён режим «Весь трафик в VPN» — списки не действуют. Вернитесь на главную и выберите «Только выбранное — в VPN».",
                        shelbythrone_lib::models::RouteMode::Direct => "Сейчас выбран режим «Всё напрямую» — списки не действуют, но их можно включить заранее. Правила заработают, как только вы смените режим.",
                    };
                    widgets::wrapped(ui, help, Face::Regular, 12.5, pal.text2, left_w - 4.0, Align::LEFT);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, pal, if importing { "Импортируем…" } else { "Импортировать файл" }, BtnKind::Primary, Some(Icon::Upload), BtnSize::Md, !importing).clicked() {
                        app.import_rule_set_dialog(&ctx);
                    }
                    if button(ui, pal, if updating_forkop { "Обновляем…" } else { "Обновить глобальные списки" }, BtnKind::Secondary, Some(Icon::Refresh), BtnSize::Md, !updating_forkop)
                        .on_hover_text("Скачать свежие глобальные списки (forkop-lists и allow-domains) из последних релизов GitHub и заменить встроенные. Работает через интернет.")
                        .clicked()
                    {
                        app.update_forkop_lists(&ctx);
                    }
                });
            });
        });

        // Поиск — сразу над списками, без лишней карточки и кнопки перед полем.
        ui.add_space(8.0);
        let mut search = app.rules_ui.search.clone();
        ui.horizontal(|ui| {
            let (icon_rect, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
            crate::ui::icons::paint_centered(ui.painter(), icon_rect.center(), 16.0, Icon::Search, pal.muted, 1.9);
            let tw = ui.available_width().max(160.0);
            widgets::text_input(
                ui,
                pal,
                "rules-search",
                &mut search,
                "Поиск по названию, описанию или файлу…",
                tw,
                true,
                false,
                false,
            );
        });
        app.rules_ui.search = search;

        if app.rules_ui.creating {
            let busy = app.is_busy(&BusyKey::LocalList);
            let mut name = app.rules_ui.name.clone();
            let mut entries = app.rules_ui.entries.clone();
            let error = app.rules_ui.error.clone();
            let mut create = false;
            let mut cancel = false;
            ui.add_space(14.0);
            widgets::card(ui, pal, |ui| {
                let inner_w = ui.available_width();
                text(ui, "Новый локальный список", Face::SemiBold, 15.0, pal.text);
                widgets::wrapped(
                    ui,
                    "Что вписывать (по одному значению в строке):\n• домены: example.com или sub.example.com — без https:// и пути;\n• IP-адреса: 1.2.3.4;\n• подсети: 10.0.0.0/8.\nСтроки, начинающиеся с #, игнорируются. Список сохранится как .srs и появится в «Моих правилах» с переключателем.",
                    Face::Regular, 12.5, pal.muted, inner_w, Align::LEFT,
                );
                ui.add_space(8.0);
                widgets::text_input(
                    ui,
                    pal,
                    "local-list-name",
                    &mut name,
                    "Название списка, например «Мои банки»",
                    inner_w,
                    true,
                    false,
                    false,
                );
                ui.add_space(6.0);
                widgets::text_area(
                    ui,
                    pal,
                    "local-list-entries",
                    &mut entries,
                    "example.com\n1.2.3.4\n10.0.0.0/8",
                    inner_w,
                    5,
                    error.is_some(),
                );
                if let Some(err) = &error {
                    widgets::field_error(ui, pal, err);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if button(ui, pal, if busy { "Создаём…" } else { "Создать" }, BtnKind::Primary, Some(Icon::Check), BtnSize::Md, !busy && !name.trim().is_empty() && !entries.trim().is_empty()).clicked() {
                        create = true;
                    }
                    if button(ui, pal, "Отмена", BtnKind::Ghost, None, BtnSize::Md, !busy).clicked() {
                        cancel = true;
                    }
                });
            });
            app.rules_ui.name = name;
            app.rules_ui.entries = entries;
            if create {
                app.create_local_list(&ctx);
            }
            if cancel {
                app.rules_ui.creating = false;
                app.rules_ui.error = None;
            }
        }

        let query = app.rules_ui.search.trim().to_lowercase();
        for group in &GROUPS {
            ui.add_space(16.0);
            let items: Vec<_> = snap
                .rule_sets
                .iter()
                .filter(|r| r.category == group.category)
                .filter(|r| {
                    query.is_empty()
                        || format!("{} {} {} {}", r.name, r.description, r.id, r.file_name)
                            .to_lowercase()
                            .contains(&query)
                })
                .cloned()
                .collect();
            widgets::card(ui, pal, |ui| {
                ui.horizontal(|ui| {
                    let header_w = ui.available_width();
                    let btn_w = if group.category == "local" && query.is_empty() {
                        widgets::button_width(ui, "Создать список", Some(Icon::Plus), BtnSize::Sm)
                    } else {
                        0.0
                    };
                    ui.vertical(|ui| {
                        ui.set_width((header_w - btn_w - 16.0).max(160.0));
                        ui.horizontal(|ui| {
                            text(ui, group.title, Face::SemiBold, 16.0, pal.text);
                            pill(ui, pal, &items.len().to_string(), Tone::Neutral, true);
                        });
                        text(ui, group.sub, Face::Regular, 12.5, pal.muted);
                    });
                    if group.category == "local" && query.is_empty() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if button(
                                ui,
                                pal,
                                if app.rules_ui.creating { "Скрыть" } else { "Создать список" },
                                BtnKind::Secondary,
                                Some(Icon::Plus),
                                BtnSize::Sm,
                                true,
                            )
                            .clicked()
                            {
                                app.rules_ui.creating = !app.rules_ui.creating;
                                app.rules_ui.error = None;
                            }
                        });
                    }
                });
                ui.add_space(8.0);
                if items.is_empty() {
                    let empty_title = if query.is_empty() { group.empty_title } else { "Ничего не найдено" };
                    let empty_text = if query.is_empty() { group.empty_text } else { "Попробуйте изменить поисковый запрос." };
                    widgets::quiet_frame(pal).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            widgets::icon_tile(ui, 40.0, pal.surface3, pal.border_subtle, Icon::ListChecks, pal.text2, 19.0);
                            ui.add_space(4.0);
                            text(ui, empty_title, Face::SemiBold, 13.5, pal.text);
                            widgets::wrapped(ui, empty_text, Face::Regular, 12.0, pal.muted, ui.available_width().min(520.0), Align::Center);
                            if query.is_empty() && group.category == "imported" {
                                ui.add_space(6.0);
                                if button(ui, pal, "Импортировать файл", BtnKind::Secondary, Some(Icon::Upload), BtnSize::Sm, !importing).clicked() {
                                    app.import_rule_set_dialog(&ctx);
                                }
                            }
                        });
                    });
                } else {
                    for rs in &items {
                        rule_row(app, ui, pal, rs, mode, &ctx);
                    }
                }
            });
        }

        // Приложения и домены — в том же разделе «Правила», одним блоком.
        ui.add_space(18.0);
        super::apps::section(app, ui, pal);

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(15.0, 16.0), egui::Sense::hover());
            crate::ui::icons::paint_centered(ui.painter(), r.center(), 14.0, Icon::Info, pal.faint, 1.9);
            widgets::wrapped(
                ui,
                "Импортировать можно файлы .srs (готовые наборы sing-box) и .json (исходник правила, который скомпилируется автоматически). Встроенные списки удалить нельзя — их можно только выключить.",
                Face::Regular, 12.0, pal.muted, ui.available_width(), Align::LEFT,
            );
        });
        ui.add_space(20.0);
    });
    let _ = Page::Rules;
}

fn rule_row(app: &mut App, ui: &mut Ui, pal: &Palette, rs: &shelbythrone_lib::models::RuleSetInfo, mode: shelbythrone_lib::models::RouteMode, ctx: &egui::Context) {
    use shelbythrone_lib::models::RouteMode;
    let busy = app.is_busy(&BusyKey::RuleToggle(rs.id.clone()));
    let height = 72.0;
    let card_w = ui.available_width();
    let inner_w = (card_w - 22.0).max(240.0);
    let direction = if !rs.enabled {
        None
    } else {
        match mode {
            RouteMode::Selected => Some(("в VPN", Tone::Accent, Icon::ArrowRight)),
            RouteMode::Full => Some(("напрямую", Tone::Info, Icon::ArrowRight)),
            RouteMode::Direct => Some(("не действует", Tone::Neutral, Icon::Minus)),
        }
    };
    let (_, _) = widgets::row_frame(ui, pal, ("ruleset", &rs.id), height, false, |ui| {
        if widgets::toggle(ui, pal, ("ruleset-toggle", &rs.id), rs.enabled, !busy, busy) {
            app.set_rule_enabled(ctx, rs.id.clone(), !rs.enabled);
        }
        ui.add_space(4.0);
        let text_w = (inner_w - 52.0 - 190.0).max(140.0);
        ui.vertical(|ui| {
            ui.set_width(text_w);
            ui.spacing_mut().item_spacing = egui::vec2(4.0, 3.0);
            ui.horizontal(|ui| {
                let name_color = if rs.enabled { pal.text } else { pal.text2 };
                text_trunc(ui, rs.name.clone(), Face::SemiBold, 13.5, name_color);
                let badge_text = match rs.category.as_str() {
                    "custom" => "Shelby Throne",
                    "forkop" => "глобальный",
                    "imported" => "импорт",
                    _ => "список",
                };
                let tone = match rs.category.as_str() {
                    "custom" => Tone::Accent,
                    "forkop" => Tone::Info,
                    _ => Tone::Outline,
                };
                pill(ui, pal, badge_text, tone, true);
            });
            text_trunc(ui, rs.description.clone(), Face::Regular, 12.0, if rs.enabled { pal.text2 } else { pal.muted });
            let count = match rs.entry_count {
                Some(n) => format!("{} {}", n, plural(n, "правило", "правила", "правил")),
                None => "число правил неизвестно".to_string(),
            };
            text_trunc(ui, format!("{} · {} · {}", fmt_bytes(rs.size_bytes), count, rs.file_name), Face::Regular, 11.0, pal.muted);
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if rs.category == "imported" || rs.category == "local" {
                if crate::ui::widgets::icon_button(ui, pal, Icon::Trash, 30.0, true, true, "Удалить список").clicked() {
                    app.remove_rule_set_dialog(ctx, rs.id.clone(), rs.name.clone());
                }
            }
            if let Some((label, tone, icon)) = direction {
                crate::ui::widgets::pill_with_icon(ui, pal, label, tone, Some(icon));
            } else {
                crate::ui::widgets::pill_with_icon(ui, pal, "выключен", Tone::Neutral, Some(Icon::Minus));
            }
        });
    });
    let _ = soft_rule_name;
    let _ = Modal::None;
}
