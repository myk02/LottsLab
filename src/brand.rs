//! Lotts Labs' compact shield-and-signal identity.

use eframe::egui::{self, Color32, Pos2, Rect, Shape, Stroke, Vec2};

const INK: Color32 = Color32::from_rgb(12, 20, 31);
const CYAN: Color32 = Color32::from_rgb(55, 219, 222);
const MINT: Color32 = Color32::from_rgb(110, 244, 195);

/// Paint the brand mark as a crisp, scalable egui vector.
pub fn paint_mark(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    paint_mark_at(ui.painter(), rect);
}

pub fn paint_mark_at(painter: &egui::Painter, rect: Rect) {
    let side = rect.width().min(rect.height());
    let square = Rect::from_center_size(rect.center(), Vec2::splat(side));
    let radius = side * 0.23;
    painter.rect_filled(square, radius, INK);
    painter.rect_stroke(
        square,
        radius,
        Stroke::new((side * 0.018).max(0.7), Color32::from_rgb(42, 64, 78)),
    );

    let p = |x: f32, y: f32| Pos2::new(square.left() + side * x, square.top() + side * y);
    let shield = vec![
        p(0.50, 0.14),
        p(0.79, 0.25),
        p(0.75, 0.57),
        p(0.64, 0.73),
        p(0.50, 0.84),
        p(0.36, 0.73),
        p(0.25, 0.57),
        p(0.21, 0.25),
    ];
    painter.add(Shape::convex_polygon(
        shield.clone(),
        Color32::from_rgb(19, 44, 55),
        Stroke::new((side * 0.045).max(1.2), CYAN),
    ));

    // A clean pulse trace doubles as an S: a readable security signal even at
    // small taskbar sizes, with a mint live-point at the right edge.
    let pulse = vec![
        p(0.32, 0.52),
        p(0.42, 0.52),
        p(0.48, 0.41),
        p(0.55, 0.62),
        p(0.62, 0.47),
        p(0.69, 0.47),
    ];
    painter.add(Shape::line(
        pulse,
        Stroke::new((side * 0.052).max(1.5), Color32::from_rgb(226, 250, 249)),
    ));
    painter.circle_filled(p(0.69, 0.47), (side * 0.045).max(1.25), MINT);
}

/// Supersampled RGBA app icon for the native Windows title bar and taskbar.
pub fn icon_data() -> egui::IconData {
    const N: usize = 64;
    const S: usize = 4;
    let mut rgba = vec![0_u8; N * N * 4];
    let bg = [12_u32, 20, 31];
    let shield_edge = [55_u32, 219, 222];
    let shield_fill = [19_u32, 44, 55];
    let white = [226_u32, 250, 249];
    let mint = [110_u32, 244, 195];

    let segment_distance = |x: f32, y: f32, a: (f32, f32), b: (f32, f32)| {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let t =
            (((x - a.0) * dx + (y - a.1) * dy) / (dx * dx + dy * dy).max(0.0001)).clamp(0.0, 1.0);
        ((x - (a.0 + t * dx)).powi(2) + (y - (a.1 + t * dy)).powi(2)).sqrt()
    };
    let shield = [
        (0.50, 0.14),
        (0.79, 0.25),
        (0.75, 0.57),
        (0.64, 0.73),
        (0.50, 0.84),
        (0.36, 0.73),
        (0.25, 0.57),
        (0.21, 0.25),
    ];
    let pulse = [
        (0.32, 0.52),
        (0.42, 0.52),
        (0.48, 0.41),
        (0.55, 0.62),
        (0.62, 0.47),
        (0.69, 0.47),
    ];

    for y in 0..N {
        for x in 0..N {
            let mut sums = [0_u32; 4];
            for sy in 0..S {
                for sx in 0..S {
                    let fx = (x as f32 + (sx as f32 + 0.5) / S as f32) / N as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) / S as f32) / N as f32;
                    let (cx, cy) = (fx - 0.5, fy - 0.5);
                    let ax = cx.abs();
                    let ay = cy.abs();
                    let qx = ax - (0.5 - 0.23);
                    let qy = ay - (0.5 - 0.23);
                    let round_dist =
                        (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0);
                    let mut color = if round_dist <= 0.0 {
                        [bg[0], bg[1], bg[2], 255]
                    } else {
                        [0, 0, 0, 0]
                    };

                    let inside = point_in_polygon((fx, fy), &shield);
                    let edge_dist = (0..shield.len())
                        .map(|i| {
                            segment_distance(fx, fy, shield[i], shield[(i + 1) % shield.len()])
                        })
                        .fold(f32::INFINITY, f32::min);
                    if inside {
                        color = [shield_fill[0], shield_fill[1], shield_fill[2], 255];
                    }
                    if edge_dist < 0.027 {
                        color = [shield_edge[0], shield_edge[1], shield_edge[2], 255];
                    }
                    for i in 0..pulse.len() - 1 {
                        if segment_distance(fx, fy, pulse[i], pulse[i + 1]) < 0.026 {
                            color = [white[0], white[1], white[2], 255];
                        }
                    }
                    if ((fx - 0.69).powi(2) + (fy - 0.47).powi(2)).sqrt() < 0.045 {
                        color = [mint[0], mint[1], mint[2], 255];
                    }
                    for c in 0..4 {
                        sums[c] += color[c];
                    }
                }
            }
            let idx = (y * N + x) * 4;
            for c in 0..4 {
                rgba[idx + c] = (sums[c] / (S * S) as u32) as u8;
            }
        }
    }
    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}

fn point_in_polygon(point: (f32, f32), polygon: &[(f32, f32)]) -> bool {
    let (x, y) = point;
    let mut inside = false;
    let mut j = polygon.len() - 1;
    for i in 0..polygon.len() {
        let (xi, yi) = polygon[i];
        let (xj, yj) = polygon[j];
        if (yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}
