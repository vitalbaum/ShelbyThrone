//! Собственные виджеты в стиле ShelbyThrone: карточки, кнопки, пилюли, тумблеры, поля.

use std::hash::Hash;

use eframe::egui::{
    self, pos2, text::{LayoutJob, TextFormat, TextWrapping}, Align, Align2, Color32, CornerRadius,
    CursorIcon, Frame, Label, Layout, Margin, Mesh, Pos2, Rect, Response, RichText, Sense, Shadow,
    Shape, Stroke, StrokeKind, TextEdit, Ui, UiBuilder, Vec2,
};

use super::icons::{self, Icon};
use super::theme::{self, mix, with_alpha, Face, Palette};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Info,
    Success,
    Warn,
    Danger,
    Outline,
    Scan,
    Plain,
}

pub fn tone_colors(pal: &Palette, tone: Tone) -> (Color32, Color32, Color32) {
    match tone {
        Tone::Neutral => (pal.text2, pal.neutral_bg, pal.neutral_border),
        Tone::Accent => (pal.accent_ink, pal.accent_soft, pal.accent_border),
        Tone::Info => (pal.info, pal.info_soft, pal.info_border),
        Tone::Success => (pal.success, pal.success_soft, pal.success_border),
        Tone::Warn => (pal.warning, pal.warning_soft, pal.warning_border),
        Tone::Danger => (pal.danger, pal.danger_soft, pal.danger_border),
        Tone::Outline => (pal.text2, Color32::TRANSPARENT, pal.border_strong),
        Tone::Scan => (pal.scan, pal.scan_soft, pal.info_border),
        Tone::Plain => (pal.text2, pal.surface2, pal.border),
    }
}

// ---------------------------------------------------------------------------
// Текст
// ---------------------------------------------------------------------------

pub fn text(ui: &mut Ui, value: impl Into<String>, face: Face, size: f32, color: Color32) -> Response {
    ui.add(Label::new(RichText::new(value.into()).font(theme::font(face, size)).color(color)))
}

pub fn text_trunc(ui: &mut Ui, value: impl Into<String>, face: Face, size: f32, color: Color32) -> Response {
    ui.add(Label::new(RichText::new(value.into()).font(theme::font(face, size)).color(color)).truncate())
}

/// Многострочный текст с переносом и выравниванием; возвращает Response.
pub fn wrapped(ui: &mut Ui, value: &str, face: Face, size: f32, color: Color32, width: f32, align: Align) -> Response {
    let mut job = LayoutJob::default();
    job.halign = align;
    job.wrap = TextWrapping { max_width: width.max(20.0), ..Default::default() };
    job.append(
        value,
        0.0,
        TextFormat { font_id: theme::font(face, size), color, ..Default::default() },
    );
    let galley = ui.ctx().fonts_mut(|f| f.layout_job(job));
    let height = galley.size().y;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    // halign в LayoutJob отсчитывается от x = 0, поэтому для Center якорь — середина rect.
    let anchor = if align == Align::Center { pos2(rect.center().x, rect.top()) } else { rect.left_top() };
    ui.painter().galley(anchor, galley, color);
    response
}

pub fn measure(ui: &Ui, value: &str, face: Face, size: f32) -> f32 {
    ui.ctx()
        .fonts_mut(|f| f.layout_no_wrap(value.to_string(), theme::font(face, size), Color32::WHITE))
        .size()
        .x
}

/// Высота многострочного текста при заданной ширине.
pub fn measure_wrapped(ui: &Ui, value: &str, face: Face, size: f32, width: f32) -> f32 {
    let mut job = LayoutJob::default();
    job.wrap = TextWrapping { max_width: width.max(20.0), ..Default::default() };
    job.append(value, 0.0, TextFormat { font_id: theme::font(face, size), color: Color32::WHITE, ..Default::default() });
    ui.ctx().fonts_mut(|f| f.layout_job(job)).size().y
}

/// Радиальное свечение (треугольный веер с прозрачным краем).
pub fn radial_glow(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32, center_alpha: u8) {
    let n = 48u32;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, with_alpha(color, center_alpha));
    for i in 0..n {
        let a = (i as f32 / n as f32) * std::f32::consts::TAU;
        mesh.colored_vertex(pos2(center.x + radius * a.cos(), center.y + radius * a.sin()), with_alpha(color, 0));
    }
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + ((i + 1) % n));
    }
    painter.add(Shape::mesh(mesh));
}

pub fn ellipsize(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Человеческая подпись раздела.
pub fn card_sub(ui: &mut Ui, pal: &Palette, value: &str) {
    let w = ui.available_width();
    wrapped(ui, value, Face::Regular, 12.5, pal.muted, w, Align::LEFT);
}

// ---------------------------------------------------------------------------
// Фоны, градиенты, карточки
// ---------------------------------------------------------------------------

pub fn card_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(22, 20))
        .shadow(theme::card_shadow(pal))
}

pub fn card<R>(ui: &mut Ui, pal: &Palette, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame(pal)
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                add(ui)
            })
            .inner
        })
        .inner
}

pub fn quiet_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.surface2)
        .stroke(Stroke::new(1.0, pal.border_subtle))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(14, 12))
}

pub fn gradient_rrect(painter: &egui::Painter, rect: Rect, radius: f32, c0: Color32, c1: Color32) {
    let r = radius.min(rect.width() / 2.0).min(rect.height() / 2.0).max(0.0);
    let steps = 7;
    let corners = [
        (rect.left() + r, rect.top() + r, 180.0_f32, 270.0_f32),
        (rect.right() - r, rect.top() + r, 270.0_f32, 360.0_f32),
        (rect.right() - r, rect.bottom() - r, 0.0_f32, 90.0_f32),
        (rect.left() + r, rect.bottom() - r, 90.0_f32, 180.0_f32),
    ];
    let mut pts: Vec<Pos2> = Vec::with_capacity(4 * (steps + 1));
    for (cx, cy, a0, a1) in corners {
        for i in 0..=steps {
            let a = (a0 + (a1 - a0) * (i as f32 / steps as f32)).to_radians();
            pts.push(pos2(cx + r * a.cos(), cy + r * a.sin()));
        }
    }
    if r <= 0.0 {
        pts = vec![rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom()];
    }
    let t = |p: Pos2| {
        (((p.x - rect.left()) / rect.width().max(1.0)) * 0.45
            + ((p.y - rect.top()) / rect.height().max(1.0)) * 0.55)
            .clamp(0.0, 1.0)
    };
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.center(), mix(c0, c1, t(rect.center())));
    for p in &pts {
        mesh.colored_vertex(*p, mix(c0, c1, t(*p)));
    }
    let n = pts.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + ((i + 1) % n));
    }
    painter.add(Shape::mesh(mesh));
}

pub fn gradient_circle(painter: &egui::Painter, center: Pos2, radius: f32, c0: Color32, c1: Color32, horizontal: bool) {
    let n = 72u32;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, mix(c0, c1, 0.5));
    for i in 0..n {
        let a = (i as f32 / n as f32) * std::f32::consts::TAU;
        let p = pos2(center.x + radius * a.cos(), center.y + radius * a.sin());
        let t = if horizontal { (a.cos() + 1.0) / 2.0 } else { 0.5 + (a.sin() + a.cos()) * 0.24 };
        mesh.colored_vertex(p, mix(c0, c1, t.clamp(0.0, 1.0)));
    }
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + ((i + 1) % n));
    }
    painter.add(Shape::mesh(mesh));
}

pub fn divider(ui: &mut Ui, pal: &Palette) {
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, pal.border_subtle);
    ui.add_space(4.0);
}

// ---------------------------------------------------------------------------
// Пилюли и бейджи
// ---------------------------------------------------------------------------

pub fn pill(ui: &mut Ui, pal: &Palette, value: &str, tone: Tone, small: bool) -> Response {
    let (fg, bg, border) = tone_colors(pal, tone);
    let size = if small { 11.0 } else { 11.5 };
    let face = Face::SemiBold;
    let tw = measure(ui, value, face, size);
    let h = if small { 21.0 } else { 24.0 };
    let w = tw + if small { 14.0 } else { 18.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let r = CornerRadius::same((h / 2.0).round() as u8);
    ui.painter().rect(rect, r, bg, Stroke::new(1.0, border), StrokeKind::Inside);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, value, theme::font(face, size), fg);
    resp
}

pub fn pill_with_icon(ui: &mut Ui, pal: &Palette, value: &str, tone: Tone, icon: Option<Icon>) -> Response {
    let (fg, bg, border) = tone_colors(pal, tone);
    let size = 11.0;
    let face = Face::SemiBold;
    let tw = measure(ui, value, face, size);
    let icon_w = if icon.is_some() { 15.0 } else { 0.0 };
    let h = 23.0;
    let w = tw + icon_w + 16.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let r = CornerRadius::same((h / 2.0).round() as u8);
    ui.painter().rect(rect, r, bg, Stroke::new(1.0, border), StrokeKind::Inside);
    let mut x = rect.left() + 9.0;
    if let Some(ic) = icon {
        icons::paint_centered(ui.painter(), pos2(x + 6.0, rect.center().y), 12.0, ic, fg, 1.9);
        x += icon_w;
    }
    ui.painter().text(pos2(x, rect.center().y), Align2::LEFT_CENTER, value, theme::font(face, size), fg);
    resp
}

// ---------------------------------------------------------------------------
// Кнопки
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
    DangerSolid,
    AccentSoft,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtnSize {
    Sm,
    Md,
    Lg,
}

pub fn button_width(ui: &Ui, value: &str, icon: Option<Icon>, size: BtnSize) -> f32 {
    let (fs, hpad, isz, gap) = match size {
        BtnSize::Sm => (12.5, 12.0, 15.0, 6.0),
        BtnSize::Md => (13.5, 16.0, 16.0, 8.0),
        BtnSize::Lg => (15.0, 22.0, 18.0, 9.0),
    };
    let tw = measure(ui, value, Face::Medium, fs);
    hpad * 2.0 + tw + icon.map(|_| isz + gap).unwrap_or(0.0)
}

pub fn button(
    ui: &mut Ui,
    pal: &Palette,
    value: &str,
    kind: BtnKind,
    icon: Option<Icon>,
    size: BtnSize,
    enabled: bool,
) -> Response {
    let (fs, h, hpad, isz, gap, radius) = match size {
        BtnSize::Sm => (12.5, 32.0, 12.0, 15.0, 6.0, 10.0),
        BtnSize::Md => (13.5, 40.0, 16.0, 16.0, 8.0, 12.0),
        BtnSize::Lg => (15.0, 48.0, 22.0, 18.0, 9.0, 14.0),
    };
    let tw = measure(ui, value, Face::Medium, fs);
    let content_w = tw + icon.map(|_| isz + gap).unwrap_or(0.0);
    let w = content_w + hpad * 2.0;
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(w, h), sense);
    if !enabled {
        let fill = match kind {
            BtnKind::Primary => mix(pal.surface3, pal.surface2, 0.3),
            BtnKind::Secondary => pal.surface2,
            BtnKind::Ghost => Color32::TRANSPARENT,
            BtnKind::Danger => pal.surface2,
            BtnKind::DangerSolid => pal.surface3,
            BtnKind::AccentSoft => pal.surface2,
        };
        let border = if matches!(kind, BtnKind::Ghost) { Color32::TRANSPARENT } else { pal.border_subtle };
        ui.painter().rect(rect, CornerRadius::same(radius as u8), fill, Stroke::new(1.0, border), StrokeKind::Inside);
        let fg = pal.faint;
        paint_button_content(ui.painter(), rect, value, icon, fg, fs, isz, gap, content_w);
        return response;
    }
    let id = response.id;
    let t = ui.ctx().animate_bool_with_time(id.with("hover"), response.hovered(), 0.13);
    let pressed = response.is_pointer_button_down_on();
    let press = if pressed { 0.12 } else { 0.0 };
    let r = CornerRadius::same(radius as u8);
    let mut fg = pal.text;
    match kind {
        BtnKind::Primary => {
            let c0 = mix(mix(pal.accent_a, Color32::WHITE, t * 0.12), Color32::BLACK, press);
            let c1 = mix(mix(pal.accent_b, Color32::WHITE, t * 0.12), Color32::BLACK, press);
            gradient_rrect(ui.painter(), rect, radius, c0, c1);
            ui.painter().rect_stroke(rect, r, Stroke::new(1.0, with_alpha(Color32::WHITE, 36)), StrokeKind::Inside);
            fg = pal.on_accent;
        }
        BtnKind::Secondary => {
            let fill = mix(pal.surface2, pal.surface3, t);
            let border = mix(pal.border, pal.border_strong, t);
            let fill = mix(fill, Color32::BLACK, press * 0.5);
            ui.painter().rect(rect, r, fill, Stroke::new(1.0, border), StrokeKind::Inside);
            fg = pal.text;
        }
        BtnKind::Ghost => {
            let fill = with_alpha(pal.surface_hover, (t * 255.0) as u8);
            ui.painter().rect_filled(rect, r, fill);
            fg = mix(pal.text2, pal.text, t);
        }
        BtnKind::Danger => {
            let fill = mix(pal.danger_soft, pal.danger, t);
            let border = mix(pal.danger_border, pal.danger, t);
            let fill = mix(fill, Color32::BLACK, press * 0.5);
            ui.painter().rect(rect, r, fill, Stroke::new(1.0, border), StrokeKind::Inside);
            fg = mix(pal.danger, Color32::WHITE, t);
        }
        BtnKind::DangerSolid => {
            let fill = mix(mix(pal.danger_solid, Color32::WHITE, t * 0.1), Color32::BLACK, press);
            ui.painter().rect_filled(rect, r, fill);
            fg = Color32::WHITE;
        }
        BtnKind::AccentSoft => {
            let fill = mix(pal.accent_soft, pal.accent_border, t);
            ui.painter().rect(rect, r, fill, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
            fg = pal.accent_ink;
        }
    }
    if response.has_focus() {
        ui.painter().rect_stroke(rect.expand(2.0), CornerRadius::same((radius + 2.0) as u8), Stroke::new(1.5, pal.accent_ink2), StrokeKind::Outside);
    }
    let draw_rect = if pressed { rect.translate(Vec2::new(0.0, 1.0)) } else { rect };
    paint_button_content(ui.painter(), draw_rect, value, icon, fg, fs, isz, gap, content_w);
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_button_content(
    painter: &egui::Painter,
    rect: Rect,
    value: &str,
    icon: Option<Icon>,
    fg: Color32,
    fs: f32,
    isz: f32,
    gap: f32,
    content_w: f32,
) {
    let x0 = rect.center().x - content_w / 2.0;
    let cy = rect.center().y;
    let mut text_x = x0;
    if let Some(ic) = icon {
        icons::paint_centered(painter, pos2(x0 + isz / 2.0, cy), isz, ic, fg, 1.9);
        text_x += isz + gap;
    }
    painter.text(pos2(text_x, cy), Align2::LEFT_CENTER, value, theme::font(Face::Medium, fs), fg);
}

#[derive(Clone, Copy)]
pub struct BtnSpec<'a> {
    pub text: &'a str,
    pub kind: BtnKind,
    pub icon: Option<Icon>,
    pub size: BtnSize,
    pub enabled: bool,
}

impl<'a> BtnSpec<'a> {
    pub fn new(text: &'a str, kind: BtnKind) -> Self {
        Self { text, kind, icon: None, size: BtnSize::Md, enabled: true }
    }
    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }
    pub fn size(mut self, size: BtnSize) -> Self {
        self.size = size;
        self
    }
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Ряд кнопок; при center=true центрируется по ширине.
pub fn button_row(ui: &mut Ui, pal: &Palette, specs: &[BtnSpec<'_>], center: bool) -> Vec<Response> {
    let widths: Vec<f32> = specs.iter().map(|s| button_width(ui, s.text, s.icon, s.size)).collect();
    let total: f32 = widths.iter().sum::<f32>() + 10.0 * (specs.len().saturating_sub(1) as f32);
    let avail = ui.available_width();
    let mut out = Vec::with_capacity(specs.len());
    ui.horizontal(|ui| {
        if center && avail > total {
            ui.add_space((avail - total) / 2.0);
        }
        for (i, spec) in specs.iter().enumerate() {
            out.push(button(ui, pal, spec.text, spec.kind, spec.icon, spec.size, spec.enabled));
            if i + 1 < specs.len() {
                ui.add_space(2.0);
            }
        }
    });
    out
}

/// Ряд кнопок с переносом на следующую строку, если не хватает ширины.
pub fn button_row_wrapped(ui: &mut Ui, pal: &Palette, specs: &[BtnSpec<'_>]) -> Vec<Response> {
    let mut out = Vec::with_capacity(specs.len());
    ui.horizontal_wrapped(|ui| {
        for (i, spec) in specs.iter().enumerate() {
            out.push(button(ui, pal, spec.text, spec.kind, spec.icon, spec.size, spec.enabled));
            if i + 1 < specs.len() {
                ui.add_space(2.0);
            }
        }
    });
    out
}

/// Ограниченная по высоте строка с содержимым, прижатым вправо.
/// Нужна в модалках и карточках, где доступная высота родителя может быть большой:
/// обычный `with_layout(right_to_left(Center))` центрировал бы кнопки по всей высоте.
pub fn right_row<R>(ui: &mut Ui, height: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let w = ui.available_width().max(40.0);
    ui.allocate_ui_with_layout(Vec2::new(w, height), Layout::right_to_left(Align::Center), add).inner
}

pub fn icon_button(ui: &mut Ui, pal: &Palette, icon: Icon, size: f32, enabled: bool, danger: bool, tooltip: &str) -> Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), sense);
    let id = response.id;
    let t = ui.ctx().animate_bool_with_time(id.with("hover"), enabled && response.hovered(), 0.12);
    let hover_color = if danger { pal.danger_soft } else { pal.surface_hover };
    let fill = with_alpha(hover_color, (t * 255.0) as u8);
    ui.painter().rect_filled(rect, CornerRadius::same(10), fill);
    let base = if danger { pal.text2 } else { pal.text2 };
    let fg = if !enabled {
        pal.faint
    } else if danger {
        mix(base, pal.danger, t)
    } else {
        mix(base, pal.text, t)
    };
    icons::paint_centered(ui.painter(), rect.center(), size * 0.52, icon, fg, 1.9);
    if response.has_focus() {
        ui.painter().rect_stroke(rect.expand(1.0), CornerRadius::same(11), Stroke::new(1.5, pal.accent_ink2), StrokeKind::Outside);
    }
    let resp = if enabled { response.on_hover_cursor(CursorIcon::PointingHand) } else { response };
    if !tooltip.is_empty() {
        resp.on_hover_text(tooltip)
    } else {
        resp
    }
}

// ---------------------------------------------------------------------------
// Переключатель и сегменты
// ---------------------------------------------------------------------------

/// Тумблер; возвращает true, если значение изменилось.
pub fn toggle(ui: &mut Ui, pal: &Palette, id_salt: impl Hash + std::fmt::Debug, value: bool, enabled: bool, busy: bool) -> bool {
    let (w, h) = (44.0, 26.0);
    let sense = if enabled && !busy { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(w, h), sense);
    let id = ui.id().with(id_salt);
    let t = ui.ctx().animate_bool_with_time(id.with("on"), value, 0.16);
    let r = CornerRadius::same((h / 2.0) as u8);
    let dim = if !enabled || busy { 0.55 } else { 1.0 };
    let off = mix(pal.track_off, pal.surface, 1.0 - dim);
    let on = mix(pal.accent_a, pal.accent_b, 0.45);
    let track = mix(off, on, t);
    ui.painter().rect(rect, r, track, Stroke::new(1.0, mix(pal.border_strong, Color32::TRANSPARENT, t)), StrokeKind::Inside);
    let knob = 18.0;
    let x = rect.left() + 4.0 + t * (w - 4.0 - knob - 4.0);
    let c = pos2(x + knob / 2.0, rect.center().y);
    ui.painter().circle_filled(c + Vec2::new(0.0, 1.0), knob / 2.0, with_alpha(Color32::BLACK, 50));
    ui.painter().circle_filled(c, knob / 2.0, Color32::WHITE);
    if busy {
        ui.painter().circle_stroke(c, 10.0, Stroke::new(1.5, pal.accent_ink));
    }
    if enabled && !busy && response.clicked() {
        return true;
    }
    if enabled && !busy {
        let _ = response.on_hover_cursor(CursorIcon::PointingHand);
    }
    false
}

/// Сегментированный переключатель; возвращает Some(новый индекс) при клике.
pub fn segmented(ui: &mut Ui, pal: &Palette, id_salt: &str, options: &[&str], selected: usize, full_width: bool, enabled: bool) -> Option<usize> {
    let tw: Vec<f32> = options.iter().map(|o| measure(ui, o, Face::Medium, 12.5)).collect();
    let pad = 16.0;
    let total_avail = ui.available_width();
    let (total_w, each_w) = if full_width {
        let total = total_avail.max(120.0);
        let each = ((total - 10.0) / options.len() as f32).max(30.0);
        ((each * options.len() as f32) + 10.0, each)
    } else {
        let widths: Vec<f32> = tw.iter().map(|t| t + pad * 2.0).collect();
        let total: f32 = widths.iter().sum::<f32>() + 8.0 + 2.0 * options.len().saturating_sub(1) as f32;
        (total, 0.0)
    };
    let height = 38.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, height), Sense::hover());
    ui.painter().rect(rect, CornerRadius::same(12), pal.surface2, Stroke::new(1.0, pal.border), StrokeKind::Inside);
    let base_id = ui.id().with(id_salt);
    let mut clicked = None;
    let gap_total = 4.0;
    let inner_left = rect.left() + 4.0;
    let inner_w = rect.width() - 8.0;
    let mut x = inner_left;
    let widths: Vec<f32> = if full_width {
        // распределяем остаток равномерно
        let each = (inner_w - 2.0 * (options.len().saturating_sub(1) as f32)) / options.len() as f32;
        options.iter().map(|_| each).collect()
    } else {
        options.iter().enumerate().map(|(i, _)| {
            let w = tw[i] + pad * 2.0;
            w
        }).collect()
    };
    let _ = each_w;
    let _ = gap_total;
    for (i, option) in options.iter().enumerate() {
        let w = widths[i];
        let seg = egui::Rect::from_min_size(pos2(x, rect.top() + 4.0), Vec2::new(w, height - 8.0));
        let id = base_id.with(i);
        let resp = ui.interact(seg, id, if enabled { Sense::click() } else { Sense::hover() });
        let active = i == selected;
        let hov = ui.ctx().animate_bool_with_time(id.with("hov"), enabled && resp.hovered() && !active, 0.12);
        if active {
            ui.painter().rect(seg, CornerRadius::same(9), pal.surface, Stroke::new(1.0, pal.border_subtle), StrokeKind::Inside);
            ui.painter().rect_filled(seg.shrink(1.0), CornerRadius::same(9), with_alpha(Color32::WHITE, if pal.dark { 8 } else { 0 }));
        } else if hov > 0.0 {
            ui.painter().rect_filled(seg, CornerRadius::same(9), with_alpha(pal.surface3, (hov * 255.0) as u8));
        }
        let color = if !enabled {
            pal.faint
        } else if active {
            pal.text
        } else {
            mix(pal.muted, pal.text, hov)
        };
        ui.painter().text(seg.center(), Align2::CENTER_CENTER, *option, theme::font(if active { Face::SemiBold } else { Face::Medium }, 12.5), color);
        if enabled {
            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
            if resp.clicked() {
                clicked = Some(i);
            }
        }
        x += w + 2.0;
    }
    clicked
}

// ---------------------------------------------------------------------------
// Поля ввода
// ---------------------------------------------------------------------------

pub fn text_input(
    ui: &mut Ui,
    pal: &Palette,
    id_salt: &str,
    value: &mut String,
    hint: &str,
    width: f32,
    enabled: bool,
    invalid: bool,
    mono: bool,
) -> Response {
    let inner_w = (width - 26.0).max(40.0);
    let border = if invalid { pal.danger } else { mix(pal.border_strong, pal.accent_ink2, 0.0) };
    let frame = Frame::new()
        .fill(pal.input_bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 8));
    let (face, fsize) = if mono { (Face::Mono, 12.5) } else { (Face::Regular, 13.5) };
    let out = frame.show(ui, |ui| {
        ui.set_width(inner_w);
        let edit = TextEdit::singleline(value)
            .id(ui.id().with(id_salt))
            .frame(Frame::NONE)
            .font(theme::font(face, fsize))
            .text_color(if enabled { pal.text } else { pal.muted })
            .hint_text(RichText::new(hint).font(theme::font(face, fsize)).color(pal.faint))
            .desired_width(inner_w)
            .margin(Margin::ZERO);
        ui.add_enabled(enabled, edit)
    });
    let resp = out.inner;
    let focus = resp.has_focus();
    if focus {
        ui.painter().rect_stroke(out.response.rect.expand(1.5), CornerRadius::same(13), Stroke::new(1.5, with_alpha(if invalid { pal.danger } else { pal.accent_ink2 }, 170)), StrokeKind::Outside);
    }
    resp
}

pub fn text_area(
    ui: &mut Ui,
    pal: &Palette,
    id_salt: &str,
    value: &mut String,
    hint: &str,
    width: f32,
    rows: usize,
    invalid: bool,
) -> Response {
    let inner_w = (width - 26.0).max(60.0);
    let border = if invalid { pal.danger } else { pal.border_strong };
    let frame = Frame::new()
        .fill(pal.input_bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 10));
    let out = frame.show(ui, |ui| {
        ui.set_width(inner_w);
        let edit = TextEdit::multiline(value)
            .id(ui.id().with(id_salt))
            .frame(Frame::NONE)
            .font(theme::font(Face::Mono, 12.5))
            .text_color(pal.text)
            .hint_text(RichText::new(hint).font(theme::font(Face::Mono, 12.5)).color(pal.faint))
            .desired_width(inner_w)
            .desired_rows(rows)
            .margin(Margin::ZERO);
        ui.add(edit)
    });
    let resp = out.inner;
    if resp.has_focus() {
        ui.painter().rect_stroke(out.response.rect.expand(1.5), CornerRadius::same(13), Stroke::new(1.5, with_alpha(if invalid { pal.danger } else { pal.accent_ink2 }, 170)), StrokeKind::Outside);
    }
    resp
}

// ---------------------------------------------------------------------------
// Плашки, пустые состояния, прогресс
// ---------------------------------------------------------------------------

pub fn callout<R>(ui: &mut Ui, pal: &Palette, tone: Tone, icon: Option<Icon>, add: impl FnOnce(&mut Ui) -> R) -> R {
    let (fg, bg, border) = tone_colors(pal, tone);
    let frame = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, if matches!(tone, Tone::Plain) { pal.border } else { border }))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 10));
    frame
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    if let Some(ic) = icon {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                        icons::paint_centered(ui.painter(), r.center() + Vec2::new(0.0, 2.0), 15.0, ic, if matches!(tone, Tone::Plain) { pal.muted } else { fg }, 1.9);
                    }
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width());
                        add(ui)
                    })
                    .inner
                })
                .inner
            })
            .inner
        })
        .inner
}

pub fn empty_state<R>(ui: &mut Ui, pal: &Palette, icon: Icon, title: &str, text_value: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(pal.surface2)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::symmetric(22, 24))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                ui.with_layout(Layout::top_down(Align::Center), |ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(52.0), Sense::hover());
                    let r = r.shrink(2.0);
                    ui.painter().rect(r, CornerRadius::same(15), pal.accent_soft, Stroke::new(1.0, pal.accent_border), StrokeKind::Inside);
                    icons::paint_centered(ui.painter(), r.center(), 24.0, icon, pal.accent_ink, 1.9);
                    ui.add_space(6.0);
                    text(ui, title, Face::SemiBold, 15.0, pal.text);
                    ui.add_space(2.0);
                    let w = ui.available_width().min(440.0);
                    wrapped(ui, text_value, Face::Regular, 12.5, pal.muted, w, Align::Center);
                    ui.add_space(8.0);
                    add(ui)
                })
                .inner
            })
            .inner
        })
        .inner
}

pub fn spinner(ui: &mut Ui, pal: &Palette, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let time = ui.input(|i| i.time) as f32;
    let start = (time * 280.0) % 360.0;
    let r = size * 0.36;
    let pts: Vec<Pos2> = (0..=18)
        .map(|i| {
            let a = (start + 240.0 * (i as f32 / 18.0)).to_radians();
            pos2(rect.center().x + r * a.cos(), rect.center().y + r * a.sin())
        })
        .collect();
    ui.painter().add(Shape::line(pts, Stroke::new((size * 0.11).max(1.5), color)));
    let _ = pal;
    resp
}

/// Нарисовать спиннер в заданной точке (без выделения места).
pub fn spinner_at(ui: &mut Ui, _pal: &Palette, center: Pos2, size: f32, color: Color32) {
    let time = ui.input(|i| i.time) as f32;
    let start = (time * 280.0) % 360.0;
    let r = size * 0.36;
    let pts: Vec<Pos2> = (0..=18)
        .map(|i| {
            let a = (start + 240.0 * (i as f32 / 18.0)).to_radians();
            pos2(center.x + r * a.cos(), center.y + r * a.sin())
        })
        .collect();
    ui.painter().add(Shape::line(pts, Stroke::new((size * 0.11).max(1.5), color)));
}

pub fn mix_color(a: Color32, b: Color32, t: f32) -> Color32 {
    mix(a, b, t)
}

/// Строка-«карточка» с hover-подсветкой; inner получает UI внутри строки.
pub fn row_frame<R>(
    ui: &mut Ui,
    pal: &Palette,
    id_salt: impl Hash + std::fmt::Debug,
    height: f32,
    selected: bool,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Response, R) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let id = ui.id().with(id_salt);
    let response = ui.interact(rect, id, Sense::click());
    let hover = ui.ctx().animate_bool_with_time(id.with("hov"), response.hovered(), 0.12);
    let bg = if selected { pal.accent_soft } else { mix(Color32::TRANSPARENT, pal.surface2, hover) };
    let border = if selected { pal.accent_border } else { mix(Color32::TRANSPARENT, pal.border_subtle, hover) };
    ui.painter().rect(rect, CornerRadius::same(12), bg, Stroke::new(1.0, border), StrokeKind::Inside);
    let inner_rect = rect.shrink2(Vec2::new(10.0, 5.0));
    let inner = ui
        .scope_builder(UiBuilder::new().max_rect(inner_rect).layout(Layout::left_to_right(Align::Center)), add)
        .inner;
    (response, inner)
}

/// Простой скелетон-блок (пульсирующая плашка).
pub fn skeleton(ui: &mut Ui, pal: &Palette, width: f32, height: f32, radius: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let time = ui.input(|i| i.time) as f32;
    let t = (time * 1.4).sin() * 0.5 + 0.5;
    let c = mix(pal.skeleton_a, pal.skeleton_b, t);
    ui.painter().rect_filled(rect, CornerRadius::same(radius.round() as u8), c);
    resp
}

/// Невидимый разделитель по вертикали с отступом.
pub fn hspace(ui: &mut Ui, px: f32) {
    ui.add_space(px);
}

pub fn icon_label(ui: &mut Ui, pal: &Palette, icon: Icon, color: Color32, value: &str, face: Face, size: f32, text_color: Color32) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(size + 3.0), Sense::hover());
        icons::paint_centered(ui.painter(), r.center(), size, icon, color, 1.9);
        let _ = pal;
        text(ui, value, face, size + 0.5, text_color);
    });
}

/// Плашка-подсказка под полем ввода.
pub fn field_error(ui: &mut Ui, pal: &Palette, message: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::new(15.0, 16.0), Sense::hover());
        icons::paint_centered(ui.painter(), r.center(), 13.0, Icon::AlertTriangle, pal.danger, 2.0);
        ui.add(Label::new(RichText::new(message).font(theme::font(Face::Regular, 12.0)).color(pal.danger)).wrap());
    });
}

pub fn hint(ui: &mut Ui, pal: &Palette, message: &str) {
    let w = ui.available_width();
    wrapped(ui, message, Face::Regular, 12.0, pal.muted, w, Align::LEFT);
}

/// Иконка в квадратной «плитке» (для строк и шапок).
pub fn icon_tile(ui: &mut Ui, size: f32, fill: Color32, border: Color32, icon: Icon, color: Color32, icon_size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect(rect, CornerRadius::same((size * 0.3).round() as u8), fill, Stroke::new(1.0, border), StrokeKind::Inside);
    icons::paint_centered(ui.painter(), rect.center(), icon_size, icon, color, 1.9);
    resp
}

/// Круглая цветная иконка (для тостов и статусов).
pub fn icon_tile_color(ui: &mut Ui, size: f32, color: Color32, icon: Icon, alpha: u8) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().circle_filled(rect.center(), size * 0.5, with_alpha(color, ((alpha as f32) * 0.16) as u8));
    icons::paint_centered(ui.painter(), rect.center(), size * 0.6, icon, with_alpha(color, alpha), 1.9);
    resp
}

pub fn shadow_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border_strong))
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(24, 22))
        .shadow(Shadow { offset: [0, 24], blur: 60, spread: 0, color: match pal.dark { true => with_alpha(Color32::BLACK, 180), false => with_alpha(Color32::from_rgb(16, 32, 43), 70) } })
}
