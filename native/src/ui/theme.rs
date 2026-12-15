//! Палитра, шрифты и стиль egui. Тёмная и светлая темы — самостоятельные палитры.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin,
    Shadow, Stroke, TextStyle, ThemePreference, Visuals,
};

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub sidebar_top: Color32,
    pub sidebar_bottom: Color32,
    pub surface: Color32,
    pub surface2: Color32,
    pub surface3: Color32,
    pub surface_hover: Color32,
    pub surface_inset: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub border_subtle: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent_a: Color32,
    pub accent_b: Color32,
    pub accent_ink: Color32,
    pub accent_ink2: Color32,
    pub accent_soft: Color32,
    pub accent_border: Color32,
    pub success: Color32,
    pub success_soft: Color32,
    pub success_border: Color32,
    pub warning: Color32,
    pub warning_soft: Color32,
    pub warning_border: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub danger_border: Color32,
    pub info: Color32,
    pub info_soft: Color32,
    pub info_border: Color32,
    pub scan: Color32,
    pub scan_soft: Color32,
    pub overlay: Color32,
    pub input_bg: Color32,
    pub on_accent: Color32,
    pub track_off: Color32,
    pub shadow: Color32,
    pub shadow_soft: Color32,
    pub toast_bg: Color32,
    pub skeleton_a: Color32,
    pub skeleton_b: Color32,
    pub neutral_bg: Color32,
    pub neutral_border: Color32,
    pub danger_solid: Color32,
}

pub fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(r, g, b, a)
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_premultiplied(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()), f(a.a(), b.a()))
}

pub fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            dark: true,
            bg: Color32::from_rgb(0x0c, 0x11, 0x17),
            sidebar_top: Color32::from_rgb(0x10, 0x17, 0x20),
            sidebar_bottom: Color32::from_rgb(0x0a, 0x0f, 0x14),
            surface: Color32::from_rgb(0x11, 0x18, 0x21),
            surface2: Color32::from_rgb(0x17, 0x21, 0x2c),
            surface3: Color32::from_rgb(0x1e, 0x2a, 0x37),
            surface_hover: Color32::from_rgb(0x1a, 0x25, 0x31),
            surface_inset: Color32::from_rgb(0x0d, 0x14, 0x1c),
            border: rgba(158, 190, 220, 30),
            border_strong: rgba(158, 190, 220, 56),
            border_subtle: rgba(158, 190, 220, 18),
            text: Color32::from_rgb(0xe9, 0xf1, 0xf8),
            text2: Color32::from_rgb(0xa9, 0xba, 0xcb),
            muted: Color32::from_rgb(0x7d, 0x91, 0xa5),
            faint: Color32::from_rgb(0x5d, 0x71, 0x85),
            accent_a: Color32::from_rgb(0x36, 0xe6, 0xb0),
            accent_b: Color32::from_rgb(0x25, 0xb8, 0xff),
            accent_ink: Color32::from_rgb(0x4f, 0xe7, 0xc1),
            accent_ink2: Color32::from_rgb(0x58, 0xc7, 0xff),
            accent_soft: rgba(54, 230, 176, 32),
            accent_border: rgba(54, 230, 176, 72),
            success: Color32::from_rgb(0x3f, 0xe0, 0xab),
            success_soft: rgba(63, 224, 171, 31),
            success_border: rgba(63, 224, 171, 76),
            warning: Color32::from_rgb(0xf2, 0xb7, 0x57),
            warning_soft: rgba(242, 183, 87, 31),
            warning_border: rgba(242, 183, 87, 76),
            danger: Color32::from_rgb(0xff, 0x83, 0x83),
            danger_soft: rgba(255, 110, 110, 34),
            danger_border: rgba(255, 110, 110, 84),
            info: Color32::from_rgb(0x5a, 0xc8, 0xff),
            info_soft: rgba(90, 200, 255, 28),
            info_border: rgba(90, 200, 255, 70),
            scan: Color32::from_rgb(0x58, 0xc7, 0xff),
            scan_soft: rgba(90, 200, 255, 26),
            overlay: rgba(4, 8, 12, 170),
            input_bg: Color32::from_rgb(0x0d, 0x14, 0x1c),
            on_accent: Color32::from_rgb(0x04, 0x21, 0x1b),
            track_off: Color32::from_rgb(0x25, 0x32, 0x40),
            shadow: rgba(0, 0, 0, 130),
            shadow_soft: rgba(0, 0, 0, 70),
            toast_bg: rgba(20, 29, 39, 248),
            skeleton_a: Color32::from_rgb(0x17, 0x21, 0x2c),
            skeleton_b: Color32::from_rgb(0x21, 0x2e, 0x3c),
            neutral_bg: Color32::from_rgb(0x1e, 0x2a, 0x37),
            neutral_border: rgba(158, 190, 220, 22),
            danger_solid: Color32::from_rgb(0xd9, 0x4b, 0x46),
        }
    } else {
        Palette {
            dark: false,
            bg: Color32::from_rgb(0xee, 0xf3, 0xf6),
            sidebar_top: Color32::from_rgb(0xf8, 0xfb, 0xfc),
            sidebar_bottom: Color32::from_rgb(0xee, 0xf3, 0xf6),
            surface: Color32::from_rgb(0xff, 0xff, 0xff),
            surface2: Color32::from_rgb(0xf3, 0xf7, 0xfa),
            surface3: Color32::from_rgb(0xe8, 0xef, 0xf4),
            surface_hover: Color32::from_rgb(0xef, 0xf5, 0xf9),
            surface_inset: Color32::from_rgb(0xf7, 0xfa, 0xfc),
            border: rgba(16, 32, 43, 28),
            border_strong: rgba(16, 32, 43, 50),
            border_subtle: rgba(16, 32, 43, 15),
            text: Color32::from_rgb(0x10, 0x20, 0x2b),
            text2: Color32::from_rgb(0x3f, 0x56, 0x68),
            muted: Color32::from_rgb(0x5f, 0x76, 0x88),
            faint: Color32::from_rgb(0x84, 0x96, 0xa5),
            accent_a: Color32::from_rgb(0x36, 0xe6, 0xb0),
            accent_b: Color32::from_rgb(0x25, 0xb8, 0xff),
            accent_ink: Color32::from_rgb(0x0a, 0x8a, 0x70),
            accent_ink2: Color32::from_rgb(0x0b, 0x76, 0xad),
            accent_soft: rgba(10, 163, 122, 28),
            accent_border: rgba(10, 163, 122, 70),
            success: Color32::from_rgb(0x0a, 0x8a, 0x67),
            success_soft: rgba(10, 163, 122, 26),
            success_border: rgba(10, 163, 122, 66),
            warning: Color32::from_rgb(0x98, 0x61, 0x06),
            warning_soft: rgba(214, 146, 30, 38),
            warning_border: rgba(196, 137, 28, 86),
            danger: Color32::from_rgb(0xbc, 0x3a, 0x2d),
            danger_soft: rgba(214, 72, 58, 24),
            danger_border: rgba(214, 72, 58, 70),
            info: Color32::from_rgb(0x0b, 0x76, 0xad),
            info_soft: rgba(37, 150, 220, 26),
            info_border: rgba(37, 150, 220, 68),
            scan: Color32::from_rgb(0x0b, 0x76, 0xad),
            scan_soft: rgba(37, 150, 220, 24),
            overlay: rgba(16, 32, 43, 96),
            input_bg: Color32::from_rgb(0xff, 0xff, 0xff),
            on_accent: Color32::from_rgb(0x04, 0x21, 0x1b),
            track_off: Color32::from_rgb(0xcf, 0xdb, 0xe4),
            shadow: rgba(16, 32, 43, 52),
            shadow_soft: rgba(16, 32, 43, 26),
            toast_bg: rgba(255, 255, 255, 252),
            skeleton_a: Color32::from_rgb(0xe5, 0xed, 0xf2),
            skeleton_b: Color32::from_rgb(0xf4, 0xf8, 0xfa),
            neutral_bg: Color32::from_rgb(0xe8, 0xef, 0xf4),
            neutral_border: rgba(16, 32, 43, 20),
            danger_solid: Color32::from_rgb(0xc0, 0x42, 0x36),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Face {
    Regular,
    Medium,
    SemiBold,
    Bold,
    Mono,
    MonoMedium,
    MonoSemiBold,
    MonoBold,
}

impl Face {
    pub fn name(self) -> &'static str {
        match self {
            Face::Regular => "Inter",
            Face::Medium => "Inter Medium",
            Face::SemiBold => "Inter SemiBold",
            Face::Bold => "Inter Bold",
            Face::Mono => "JetBrains Mono",
            Face::MonoMedium => "JetBrains Mono Medium",
            Face::MonoSemiBold => "JetBrains Mono SemiBold",
            Face::MonoBold => "JetBrains Mono Bold",
        }
    }
    pub fn font_id(self, size: f32) -> FontId {
        match self {
            Face::Regular | Face::Medium | Face::SemiBold | Face::Bold => {
                FontId::new(size, FontFamily::Name(Arc::from(self.name())))
            }
            _ => FontId::new(size, FontFamily::Name(Arc::from(self.name()))),
        }
    }
}

pub fn font(face: Face, size: f32) -> FontId {
    face.font_id(size)
}

pub fn setup_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let files: [(&str, &'static [u8]); 8] = [
        ("Inter", include_bytes!("../../assets/fonts/Inter-Regular.ttf")),
        ("Inter Medium", include_bytes!("../../assets/fonts/Inter-Medium.ttf")),
        ("Inter SemiBold", include_bytes!("../../assets/fonts/Inter-SemiBold.ttf")),
        ("Inter Bold", include_bytes!("../../assets/fonts/Inter-Bold.ttf")),
        ("JetBrains Mono", include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf")),
        ("JetBrains Mono Medium", include_bytes!("../../assets/fonts/JetBrainsMono-Medium.ttf")),
        ("JetBrains Mono SemiBold", include_bytes!("../../assets/fonts/JetBrainsMono-SemiBold.ttf")),
        ("JetBrains Mono Bold", include_bytes!("../../assets/fonts/JetBrainsMono-Bold.ttf")),
    ];
    for (name, bytes) in files {
        fonts.font_data.insert(name.to_string(), Arc::new(FontData::from_static(bytes)));
    }
    let prop_fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mono_fallback = fonts.families.get(&FontFamily::Monospace).cloned().unwrap_or_default();
    fonts.families.insert(
        FontFamily::Proportional,
        vec!["Inter".to_string(), "Inter Medium".to_string()]
            .into_iter()
            .chain(prop_fallback.clone())
            .collect(),
    );
    fonts.families.insert(
        FontFamily::Monospace,
        vec!["JetBrains Mono".to_string(), "JetBrains Mono Medium".to_string()]
            .into_iter()
            .chain(mono_fallback.clone())
            .collect(),
    );
    let named = [
        ("Inter", "Inter", &prop_fallback),
        ("Inter Medium", "Inter Medium", &prop_fallback),
        ("Inter SemiBold", "Inter SemiBold", &prop_fallback),
        ("Inter Bold", "Inter Bold", &prop_fallback),
        ("JetBrains Mono", "JetBrains Mono", &mono_fallback),
        ("JetBrains Mono Medium", "JetBrains Mono Medium", &mono_fallback),
        ("JetBrains Mono SemiBold", "JetBrains Mono SemiBold", &mono_fallback),
        ("JetBrains Mono Bold", "JetBrains Mono Bold", &mono_fallback),
    ];
    for (family, primary, fallback) in named {
        let mut list = vec![primary.to_string()];
        list.extend(fallback.iter().cloned());
        fonts.families.insert(FontFamily::Name(Arc::from(family)), list);
    }
    ctx.set_fonts(fonts);
}

fn text_styles() -> std::collections::BTreeMap<TextStyle, FontId> {
    [
        (TextStyle::Body, font(Face::Regular, 14.0)),
        (TextStyle::Button, font(Face::Medium, 13.5)),
        (TextStyle::Small, font(Face::Regular, 12.0)),
        (TextStyle::Monospace, font(Face::Mono, 12.0)),
        (TextStyle::Heading, font(Face::SemiBold, 18.0)),
        (TextStyle::Name("Title".into()), font(Face::SemiBold, 19.0)),
    ]
    .into_iter()
    .collect()
}

fn make_visuals(pal: &Palette) -> Visuals {
    let mut v = if pal.dark { Visuals::dark() } else { Visuals::light() };
    v.panel_fill = pal.bg;
    v.window_fill = pal.surface;
    v.window_stroke = Stroke::new(1.0, pal.border_strong);
    v.window_corner_radius = CornerRadius::same(20);
    v.window_shadow = Shadow { offset: [0, 18], blur: 50, spread: 0, color: pal.shadow };
    v.popup_shadow = Shadow { offset: [0, 10], blur: 28, spread: 0, color: pal.shadow };
    v.menu_corner_radius = CornerRadius::same(12);
    v.extreme_bg_color = pal.input_bg;
    v.faint_bg_color = pal.surface2;
    v.hyperlink_color = pal.accent_ink;
    v.warn_fg_color = pal.warning;
    v.error_fg_color = pal.danger;
    v.selection.bg_fill = pal.accent_soft;
    v.selection.stroke = Stroke::new(1.0, pal.accent_ink);
    v.window_highlight_topmost = false;
    v.widgets.noninteractive.bg_fill = pal.surface;
    v.widgets.noninteractive.weak_bg_fill = pal.surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, pal.text);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(12);
    v.widgets.inactive.bg_fill = pal.surface2;
    v.widgets.inactive.weak_bg_fill = pal.surface2;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, pal.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, pal.text2);
    v.widgets.inactive.corner_radius = CornerRadius::same(10);
    v.widgets.inactive.expansion = 0.0;
    v.widgets.hovered.bg_fill = pal.surface3;
    v.widgets.hovered.weak_bg_fill = pal.surface3;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, pal.border_strong);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, pal.text);
    v.widgets.hovered.corner_radius = CornerRadius::same(10);
    v.widgets.hovered.expansion = 0.0;
    v.widgets.active.bg_fill = pal.surface3;
    v.widgets.active.weak_bg_fill = pal.surface3;
    v.widgets.active.bg_stroke = Stroke::new(1.0, pal.accent_border);
    v.widgets.active.fg_stroke = Stroke::new(1.0, pal.text);
    v.widgets.active.corner_radius = CornerRadius::same(10);
    v.widgets.active.expansion = 0.0;
    v.widgets.open.bg_fill = pal.surface3;
    v.widgets.open.weak_bg_fill = pal.surface3;
    v.widgets.open.bg_stroke = Stroke::new(1.0, pal.border_strong);
    v.widgets.open.fg_stroke = Stroke::new(1.0, pal.text);
    v.widgets.open.corner_radius = CornerRadius::same(10);
    v
}

pub fn apply_style(ctx: &Context, dark: bool) {
    let pal = palette(dark);
    ctx.set_theme(if dark { ThemePreference::Dark } else { ThemePreference::Light });
    ctx.all_styles_mut(|style| {
        style.visuals = make_visuals(&pal);
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size = egui::vec2(40.0, 36.0);
        style.spacing.window_margin = Margin::same(0);
        style.spacing.menu_margin = Margin::same(6);
        style.animation_time = 0.16;
        style.text_styles = text_styles();
        style.wrap_mode = Some(egui::TextWrapMode::Wrap);
    });
}

/// Тёмная ли тема оформления Windows (AppsUseLightTheme = 0).
pub fn read_system_dark() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize")
        {
            if let Ok(value) = key.get_value::<u32, _>("AppsUseLightTheme") {
                return value == 0;
            }
        }
    }
    false
}

pub fn card_radius() -> CornerRadius {
    CornerRadius::same(16)
}

pub fn card_shadow(pal: &Palette) -> Shadow {
    Shadow {
        offset: [0, if pal.dark { 12 } else { 8 }],
        blur: if pal.dark { 30 } else { 26 },
        spread: 0,
        color: pal.shadow,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn emoji_font_is_available() {
        let fonts = eframe::egui::FontDefinitions::default();
        assert!(
            fonts.font_data.contains_key("NotoEmoji-Regular"),
            "NotoEmoji missing: enable egui/monochrome_emoji_fonts"
        );
    }
}
