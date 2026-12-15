//! Аккуратные векторные иконки, нарисованные Painter'ом (сетка 24×24, без шрифтовых глифов).

use eframe::egui::{Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Power,
    Home,
    ListChecks,
    AppWindow,
    Radar,
    Wrench,
    Settings,
    Globe,
    Shield,
    Link,
    Plus,
    X,
    Check,
    ChevronDown,
    ChevronRight,
    Refresh,
    Trash,
    Search,
    Folder,
    Info,
    AlertTriangle,
    Play,
    Clock,
    Gauge,
    Rss,
    Sliders,
    Terminal,
    Sun,
    Moon,
    Monitor,
    Filter,
    ArrowRight,
    Server,
    Lock,
    Sparkles,
    CircleX,
    CircleCheck,
    CircleDashed,
    Minus,
    Download,
    Upload,
    Exit,
    Wave,
    ArrowDown,
    ArrowUp,
}

fn poly(painter: &Painter, p: &impl Fn(f32, f32) -> Pos2, pts: &[(f32, f32)], stroke: Stroke) {
    painter.add(Shape::line(pts.iter().map(|&(x, y)| p(x, y)).collect::<Vec<_>>(), stroke));
}

fn arc(cx: f32, cy: f32, r: f32, a0: f32, a1: f32, n: usize) -> Vec<(f32, f32)> {
    (0..=n)
        .map(|i| {
            let t = i as f32 / n as f32;
            let a = (a0 + (a1 - a0) * t).to_radians();
            (cx + r * a.cos(), cy + r * a.sin())
        })
        .collect()
}

fn ellipse(cx: f32, cy: f32, rx: f32, ry: f32, n: usize) -> Vec<(f32, f32)> {
    (0..=n)
        .map(|i| {
            let a = (i as f32 / n as f32) * std::f32::consts::TAU;
            (cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32, width: f32) {
    let size = rect.width().min(rect.height());
    if size <= 1.0 {
        return;
    }
    let s = size / 24.0;
    let origin = rect.center() - Vec2::splat(12.0 * s);
    let p = |x: f32, y: f32| Pos2::new(origin.x + x * s, origin.y + y * s);
    let st = Stroke::new((width * s).max(1.0), color);
    let rr = |r: f32| CornerRadius::same((r * s).round().clamp(1.0, 255.0) as u8);
    let rrect = |x0: f32, y0: f32, x1: f32, y1: f32, r: f32| {
        painter.rect_stroke(
            Rect::from_two_pos(p(x0, y0), p(x1, y1)),
            rr(r),
            st,
            StrokeKind::Inside,
        );
    };
    let dot = |x: f32, y: f32, r: f32| {
        painter.circle_filled(p(x, y), r * s, color);
    };
    let circle = |cx: f32, cy: f32, r: f32| {
        painter.circle_stroke(p(cx, cy), r * s, st);
    };

    match icon {
        Icon::Power => {
            poly(painter, &p, &arc(12.0, 12.6, 7.2, -52.0, 232.0, 26), st);
            poly(painter, &p, &[(12.0, 3.2), (12.0, 10.6)], st);
        }
        Icon::Home => {
            poly(painter, &p, &[(3.0, 11.2), (12.0, 3.2), (21.0, 11.2)], st);
            poly(painter, &p, &[(5.6, 9.6), (5.6, 20.5), (18.4, 20.5), (18.4, 9.6)], st);
            poly(painter, &p, &[(10.0, 20.5), (10.0, 14.6), (14.0, 14.6), (14.0, 20.5)], st);
        }
        Icon::ListChecks => {
            poly(painter, &p, &[(9.0, 6.2), (20.0, 6.2)], st);
            poly(painter, &p, &[(9.0, 12.0), (20.0, 12.0)], st);
            poly(painter, &p, &[(9.0, 17.8), (20.0, 17.8)], st);
            poly(painter, &p, &[(3.0, 6.1), (4.5, 7.6), (7.0, 4.6)], st);
            poly(painter, &p, &[(3.0, 11.9), (4.5, 13.4), (7.0, 10.4)], st);
            poly(painter, &p, &[(3.0, 17.7), (4.5, 19.2), (7.0, 16.2)], st);
        }
        Icon::AppWindow => {
            rrect(3.0, 4.2, 21.0, 19.8, 2.6);
            poly(painter, &p, &[(3.0, 9.2), (21.0, 9.2)], st);
            dot(6.2, 6.7, 0.75);
            dot(8.6, 6.7, 0.75);
        }
        Icon::Radar => {
            circle(12.0, 12.0, 8.3);
            circle(12.0, 12.0, 4.2);
            poly(painter, &p, &[(12.0, 12.0), (19.2, 5.4)], st);
            dot(19.2, 5.4, 1.35);
        }
        Icon::Wrench => {
            poly(painter, &p, &[(4.4, 19.6), (13.4, 10.6)], st);
            poly(painter, &p, &[(14.2, 5.2), (18.8, 9.8), (19.8, 5.4), (18.6, 4.2), (14.2, 5.2)], st);
            circle(16.6, 7.4, 4.0);
        }
        Icon::Settings => {
            circle(12.0, 12.0, 3.1);
            circle(12.0, 12.0, 6.3);
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let (c, sn) = (a.cos(), a.sin());
                poly(painter, &p, &[(12.0 + 7.6 * c, 12.0 + 7.6 * sn), (12.0 + 9.6 * c, 12.0 + 9.6 * sn)], st);
            }
        }
        Icon::Globe => {
            circle(12.0, 12.0, 8.6);
            poly(painter, &p, &[(3.4, 12.0), (20.6, 12.0)], st);
            poly(painter, &p, &ellipse(12.0, 12.0, 4.1, 8.6, 28), st);
            poly(painter, &p, &[(7.0, 7.4), (17.0, 7.4)], st);
            poly(painter, &p, &[(7.0, 16.6), (17.0, 16.6)], st);
        }
        Icon::Shield => {
            poly(
                painter,
                &p,
                &[
                    (12.0, 3.2),
                    (19.4, 6.0),
                    (19.4, 11.4),
                    (17.2, 16.0),
                    (12.0, 20.8),
                    (6.8, 16.0),
                    (4.6, 11.4),
                    (4.6, 6.0),
                    (12.0, 3.2),
                ],
                st,
            );
            poly(painter, &p, &[(8.6, 12.0), (11.2, 14.6), (15.6, 9.6)], st);
        }
        Icon::Link => {
            poly(painter, &p, &arc(7.2, 16.8, 4.2, -15.0, 195.0, 18), st);
            poly(painter, &p, &arc(16.8, 7.2, 4.2, 165.0, 375.0, 18), st);
            poly(painter, &p, &[(9.2, 14.8), (14.8, 9.2)], st);
        }
        Icon::Plus => {
            poly(painter, &p, &[(12.0, 5.0), (12.0, 19.0)], st);
            poly(painter, &p, &[(5.0, 12.0), (19.0, 12.0)], st);
        }
        Icon::X => {
            poly(painter, &p, &[(6.0, 6.0), (18.0, 18.0)], st);
            poly(painter, &p, &[(18.0, 6.0), (6.0, 18.0)], st);
        }
        Icon::Check => {
            poly(painter, &p, &[(4.5, 12.5), (9.5, 17.5), (19.5, 6.5)], st);
        }
        Icon::ChevronDown => {
            poly(painter, &p, &[(6.0, 9.0), (12.0, 15.0), (18.0, 9.0)], st);
        }
        Icon::ChevronRight => {
            poly(painter, &p, &[(9.0, 6.0), (15.0, 12.0), (9.0, 18.0)], st);
        }
        Icon::Refresh => {
            poly(painter, &p, &arc(12.0, 12.0, 7.0, 200.0, 340.0, 14), st);
            poly(painter, &p, &[(18.6, 9.6), (19.3, 5.2), (14.9, 6.3)], st);
            poly(painter, &p, &arc(12.0, 12.0, 7.0, 20.0, 160.0, 14), st);
            poly(painter, &p, &[(5.4, 14.4), (4.7, 18.8), (9.1, 17.7)], st);
        }
        Icon::Trash => {
            poly(painter, &p, &[(4.0, 7.0), (20.0, 7.0)], st);
            poly(painter, &p, &[(9.0, 7.0), (9.5, 4.4), (14.5, 4.4), (15.0, 7.0)], st);
            poly(painter, &p, &[(6.2, 7.0), (7.1, 20.0), (16.9, 20.0), (17.8, 7.0)], st);
            poly(painter, &p, &[(10.2, 10.6), (10.2, 16.8)], st);
            poly(painter, &p, &[(13.8, 10.6), (13.8, 16.8)], st);
        }
        Icon::Search => {
            circle(10.5, 10.5, 6.0);
            poly(painter, &p, &[(15.0, 15.0), (20.0, 20.0)], st);
        }
        Icon::Folder => {
            poly(
                painter,
                &p,
                &[
                    (3.0, 7.4),
                    (9.4, 7.4),
                    (11.4, 9.6),
                    (21.0, 9.6),
                    (21.0, 19.2),
                    (3.0, 19.2),
                    (3.0, 7.4),
                ],
                st,
            );
        }
        Icon::Info => {
            circle(12.0, 12.0, 8.5);
            poly(painter, &p, &[(12.0, 11.0), (12.0, 16.6)], st);
            dot(12.0, 7.8, 1.1);
        }
        Icon::AlertTriangle => {
            poly(painter, &p, &[(12.0, 3.6), (21.2, 19.6), (2.8, 19.6), (12.0, 3.6)], st);
            poly(painter, &p, &[(12.0, 9.4), (12.0, 14.4)], st);
            dot(12.0, 17.2, 1.0);
        }
        Icon::Play => {
            painter.add(Shape::convex_polygon(vec![p(8.0, 5.2), p(19.0, 12.0), p(8.0, 18.8)], color, Stroke::NONE));
        }
        Icon::Clock => {
            circle(12.0, 12.0, 8.6);
            poly(painter, &p, &[(12.0, 6.8), (12.0, 12.0), (16.0, 14.0)], st);
        }
        Icon::Gauge => {
            poly(painter, &p, &arc(12.0, 15.0, 8.2, 200.0, 340.0, 16), st);
            poly(painter, &p, &[(12.0, 15.0), (16.5, 8.5)], st);
            dot(12.0, 15.0, 1.3);
        }
        Icon::Rss => {
            dot(5.5, 18.5, 1.5);
            poly(painter, &p, &arc(5.5, 18.5, 5.5, -90.0, 0.0, 8), st);
            poly(painter, &p, &arc(5.5, 18.5, 9.5, -90.0, 0.0, 12), st);
            poly(painter, &p, &arc(5.5, 18.5, 13.5, -90.0, 0.0, 16), st);
        }
        Icon::Sliders => {
            for (y, kx) in [(6.0, 8.0), (12.0, 16.0), (18.0, 10.0)] {
                poly(painter, &p, &[(3.0, y), (21.0, y)], st);
                painter.circle_filled(p(kx, y), 2.1 * s, color);
            }
        }
        Icon::Terminal => {
            rrect(3.0, 5.0, 21.0, 19.0, 2.6);
            poly(painter, &p, &[(7.0, 9.5), (10.5, 12.5), (7.0, 15.5)], st);
            poly(painter, &p, &[(12.5, 15.5), (17.0, 15.5)], st);
        }
        Icon::Sun => {
            circle(12.0, 12.0, 4.1);
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let (c, sn) = (a.cos(), a.sin());
                poly(painter, &p, &[(12.0 + 6.4 * c, 12.0 + 6.4 * sn), (12.0 + 9.4 * c, 12.0 + 9.4 * sn)], st);
            }
        }
        Icon::Moon => {
            let mut pts = arc(12.0, 12.0, 8.4, 55.0, 305.0, 22);
            pts.extend(arc(15.6, 9.0, 7.6, 290.0, 70.0, 20));
            poly(painter, &p, &pts, st);
        }
        Icon::Monitor => {
            rrect(3.0, 5.0, 21.0, 16.2, 2.2);
            poly(painter, &p, &[(12.0, 16.2), (12.0, 19.4)], st);
            poly(painter, &p, &[(8.0, 19.4), (16.0, 19.4)], st);
        }
        Icon::Filter => {
            poly(painter, &p, &[(4.0, 6.0), (20.0, 6.0)], st);
            poly(painter, &p, &[(7.0, 12.0), (17.0, 12.0)], st);
            poly(painter, &p, &[(10.0, 18.0), (14.0, 18.0)], st);
        }
        Icon::ArrowRight => {
            poly(painter, &p, &[(4.0, 12.0), (19.0, 12.0)], st);
            poly(painter, &p, &[(14.0, 7.0), (19.0, 12.0), (14.0, 17.0)], st);
        }
        Icon::Server => {
            rrect(4.0, 4.4, 20.0, 10.0, 2.0);
            rrect(4.0, 14.0, 20.0, 19.6, 2.0);
            dot(7.6, 7.2, 0.8);
            dot(7.6, 16.8, 0.8);
        }
        Icon::Lock => {
            rrect(5.0, 11.0, 19.0, 20.0, 2.2);
            poly(painter, &p, &arc(12.0, 11.0, 4.2, 180.0, 360.0, 14), st);
            dot(12.0, 15.6, 1.2);
        }
        Icon::Sparkles => {
            painter.add(Shape::convex_polygon(
                vec![p(11.5, 3.0), p(13.1, 9.2), p(19.3, 10.8), p(13.1, 12.4), p(11.5, 18.6), p(9.9, 12.4), p(3.7, 10.8), p(9.9, 9.2)],
                color,
                Stroke::NONE,
            ));
            painter.add(Shape::convex_polygon(
                vec![p(19.0, 15.4), p(19.7, 17.3), p(21.6, 18.0), p(19.7, 18.7), p(19.0, 20.6), p(18.3, 18.7), p(16.4, 18.0), p(18.3, 17.3)],
                color,
                Stroke::NONE,
            ));
        }
        Icon::CircleX => {
            circle(12.0, 12.0, 8.5);
            poly(painter, &p, &[(9.0, 9.0), (15.0, 15.0)], st);
            poly(painter, &p, &[(15.0, 9.0), (9.0, 15.0)], st);
        }
        Icon::CircleCheck => {
            circle(12.0, 12.0, 8.5);
            poly(painter, &p, &[(8.0, 12.2), (11.0, 15.2), (16.2, 9.2)], st);
        }
        Icon::CircleDashed => {
            circle(12.0, 12.0, 8.5);
        }
        Icon::Minus => {
            poly(painter, &p, &[(6.0, 12.0), (18.0, 12.0)], st);
        }
        Icon::Download => {
            poly(painter, &p, &[(12.0, 4.0), (12.0, 15.0)], st);
            poly(painter, &p, &[(7.5, 10.6), (12.0, 15.2), (16.5, 10.6)], st);
            poly(painter, &p, &[(5.0, 19.4), (19.0, 19.4)], st);
        }
        Icon::Upload => {
            poly(painter, &p, &[(12.0, 15.4), (12.0, 4.4)], st);
            poly(painter, &p, &[(7.5, 8.8), (12.0, 4.2), (16.5, 8.8)], st);
            poly(painter, &p, &[(5.0, 19.4), (19.0, 19.4)], st);
        }
        Icon::Exit => {
            poly(painter, &p, &[(10.0, 4.0), (5.0, 4.0), (5.0, 20.0), (10.0, 20.0)], st);
            poly(painter, &p, &[(10.0, 12.0), (20.0, 12.0)], st);
            poly(painter, &p, &[(16.0, 8.0), (20.0, 12.0), (16.0, 16.0)], st);
        }
        Icon::Wave => {
            poly(painter, &p, &[(2.5, 12.0), (6.5, 12.0), (9.0, 5.5), (12.5, 18.5), (15.0, 9.5), (17.0, 12.0), (21.5, 12.0)], st);
        }
        Icon::ArrowDown => {
            poly(painter, &p, &[(12.0, 4.0), (12.0, 19.0)], st);
            poly(painter, &p, &[(6.5, 13.5), (12.0, 19.0), (17.5, 13.5)], st);
        }
        Icon::ArrowUp => {
            poly(painter, &p, &[(12.0, 20.0), (12.0, 5.0)], st);
            poly(painter, &p, &[(6.5, 10.5), (12.0, 5.0), (17.5, 10.5)], st);
        }
    }
}

/// Нарисовать иконку по центру прямоугольника (размер квадратный).
pub fn paint_centered(painter: &Painter, center: Pos2, size: f32, icon: Icon, color: Color32, width: f32) {
    let rect = Rect::from_center_size(center, Vec2::splat(size));
    paint(painter, rect, icon, color, width);
}
