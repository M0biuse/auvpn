//! Headless UI snapshots + pixel-level alignment checks.
//!
//! Why this module exists: in Slint, `alignment` moves the items of a layout
//! along its MAIN axis only, and the second axis is controlled by
//! `cross-axis-alignment` / `cross-axis-self-alignment`. An item with a
//! fixed height (the 16px status ring) is pinned to the TOP of the row
//! unless it asks for `cross-axis-self-alignment: center` — that is what
//! drew the "Проба TCP/443" ring ~17px above its label.
//!
//! These tests render the real windows off-screen (software renderer) and
//! measure the pixels, so such a defect cannot silently come back.
//!
//! Run: `cargo test --features live snapshots -- --ignored --nocapture`

use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, VecModel};

mod windows;

/// Axis-aligned pixel bounds (inclusive).
#[derive(Clone, Copy, Debug)]
struct Rect {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
}

impl Rect {
    /// Centre of the box, in continuous pixel coordinates.
    fn cx(&self) -> f32 {
        (self.x0 as f32 + self.x1 as f32 + 1.0) / 2.0
    }
    fn cy(&self) -> f32 {
        (self.y0 as f32 + self.y1 as f32 + 1.0) / 2.0
    }
    fn height(&self) -> u32 {
        self.y1 - self.y0 + 1
    }
}

type Img = slint::SharedPixelBuffer<slint::Rgba8Pixel>;

/// Bounding box of the pixels matching `pred` inside `region`
/// (x0, y0, x1, y1 — all inclusive).
fn bounds(
    img: &Img,
    region: (u32, u32, u32, u32),
    pred: impl Fn(u8, u8, u8) -> bool,
) -> Option<Rect> {
    let (rx0, ry0, rx1, ry1) = region;
    let mut out: Option<Rect> = None;
    for y in ry0..=ry1.min(img.height().saturating_sub(1)) {
        for x in rx0..=rx1.min(img.width().saturating_sub(1)) {
            let p = img.as_slice()[y as usize * img.width() as usize + x as usize];
            if p.a < 8 || !pred(p.r, p.g, p.b) {
                continue;
            }
            out = Some(match out {
                None => Rect { x0: x, y0: y, x1: x, y1: y },
                Some(r) => Rect {
                    x0: r.x0.min(x),
                    y0: r.y0.min(y),
                    x1: r.x1.max(x),
                    y1: r.y1.max(y),
                },
            });
        }
    }
    out
}

// ---- colour classes of the island palette (dark theme) --------------------

/// The island surface (#1a1a20).
fn is_surface(r: u8, g: u8, b: u8) -> bool {
    r < 45 && g < 45 && b < 55
}

/// The running-ring track (white/18 over the surface) — a symmetric annulus,
/// so its bounding box is centred exactly on the icon's centre.
///
/// The threshold is tight on purpose: the pill's own 1px border (white/13)
/// is dimmer (56 vs 67) and its rounded corners would otherwise be mistaken
/// for the ring.
fn is_track(r: u8, g: u8, b: u8) -> bool {
    r > 60 && r < 88 && g > 60 && g < 88 && b > 62 && b < 98 && b as i32 - r as i32 <= 12
}

/// The dim green disc of the "done" state (accent/18 over the surface).
fn is_done_disc(r: u8, g: u8, b: u8) -> bool {
    g > 42 && g < 80 && g as i32 - r as i32 > 12 && g as i32 - b as i32 > 8
}

/// Bright text (the strong label #f4f4f5 or the dimmed detail #ffffff80).
fn is_text(r: u8, g: u8, b: u8) -> bool {
    r > 120 && g > 120 && b > 120
}

/// The accent arc of the running ring.
fn is_accent(r: u8, g: u8, b: u8) -> bool {
    g > 90 && g as i32 - r as i32 > 25 && g as i32 - b as i32 > 10
}

/// Install the off-screen software renderer for the CURRENT thread.
///
/// The Slint platform is bound per THREAD: a test that runs on a second
/// thread would otherwise fall back to the winit/FemtoVG backend, whose
/// `take_snapshot` is not supported (and the window would flash on screen).
/// The tests are serialised as well: two off-screen windows created at the
/// same time can end up on different renderers.
fn testing_backend() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    thread_local! {
        static INSTALLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    INSTALLED.with(|done| {
        if !done.get() {
            let res = slint::platform::set_platform(Box::new(
                i_slint_backend_testing::TestingBackend::new(
                    i_slint_backend_testing::TestingBackendOptions {
                        renderer_name: Some("software".into()),
                        ..Default::default()
                    },
                ),
            ));
            println!("platform installed (thread): {:?}", res.is_ok());
            done.set(true);
        }
    });
    guard
}

/// Save a snapshot next to the other harness output.
fn save(img: &Img, name: &str) {
    let path = format!("D:/AUVPN/run/{name}");
    let rgba: Vec<u8> = img
        .as_slice()
        .iter()
        .flat_map(|p| [p.r, p.g, p.b, p.a])
        .collect();
    let out = image::RgbaImage::from_raw(img.width(), img.height(), rgba).unwrap();
    out.save_with_format(&path, image::ImageFormat::Png).unwrap();
    println!("snapshot {}x{} -> {}", img.width(), img.height(), path);
}

/// The horizontal extent of the island surface on one row (the pill band).
fn pill_span(img: &Img, row: u32) -> Option<(u32, u32)> {
    let mut x0 = None;
    let mut x1 = None;
    for x in 0..img.width() {
        let p = img.as_slice()[row as usize * img.width() as usize + x as usize];
        if p.a >= 8 && is_surface(p.r, p.g, p.b) {
            x0 = Some(x0.map_or(x, |v: u32| v.min(x)));
            x1 = Some(x1.map_or(x, |v: u32| v.max(x)));
        }
    }
    Some((x0?, x1?))
}

/// The island pill: the ring, the label and the percentage must share one
/// horizontal line, and the ring must sit in the middle of the pill.
#[test]
#[ignore = "renders the island to run/island-snap-*.png"]
fn island_pill_ring_is_centred() {
    let _serial = testing_backend();
    use crate::island::build_steps;
    use crate::profiler_steps::StepStatus;

    let mut s = crate::profiler_steps::new_steps();
    crate::profiler_steps::set_step(&mut s, 0, StepStatus::Done, "недоступен", None);
    crate::profiler_steps::set_step(&mut s, 1, StepStatus::Done, "-480 мс", None);
    crate::profiler_steps::set_step(&mut s, 2, StepStatus::Done, "заблокирован", None);
    crate::profiler_steps::set_step(&mut s, 3, StepStatus::Running, "", Some(0.33));
    let island = crate::IslandWindow::new().unwrap();
    island.set_steps(ModelRc::from(Rc::new(VecModel::from(build_steps(&s)))));
    island.set_current(3);
    island.set_percent_text("33%".into());
    island.show().unwrap();
    let snap = island.window().take_snapshot().unwrap();
    save(&snap, "island-snap-pill.png");

    // the collapsed pill is 40px tall and starts at the window's top edge
    let (px0, px1) = pill_span(&snap, 20).expect("pill surface");
    let region = (px0 + 3, 2, px1 - 3, 38);

    // The accent arc is a quarter circle (12 -> 3 o'clock) of radius
    // 10/24*16 = 6.67px, so its box yields the circle's centre: the stroke
    // width cancels out and the antialiasing bias is symmetric.
    let arc = bounds(&snap, region, is_accent).expect("accent arc");
    let (cx, cy) = arc_centre(arc);
    // the track is a full annulus around the same centre
    let ring = bounds(
        &snap,
        ((cx - 9.0) as u32, 1, (cx + 9.0) as u32, 39),
        is_track,
    )
    .expect("ring track");
    let text = bounds(&snap, region, is_text).expect("label");

    println!(
        "pill x {px0}..{px1} | arc {:?} -> centre ({cx:.1}, {cy:.1}) | track y {}..{} (cy {:.1}) | text y {}..{} (cy {:.1})",
        arc,
        ring.y0,
        ring.y1,
        ring.cy(),
        text.y0,
        text.y1,
        text.cy()
    );

    // the ring is centred in the pill (the pill spans y 0..40)
    assert!(
        (cy - 20.0).abs() <= 1.5,
        "ring is not centred in the pill: cy {cy:.1}"
    );
    // the track ring is a 16px circle centred on the same point
    assert!(
        (ring.cy() - cy).abs() <= 1.5,
        "track cy {:.1} vs arc cy {cy:.1}",
        ring.cy()
    );
    assert!(
        ring.height() >= 11 && ring.height() <= 18,
        "ring size {}",
        ring.height()
    );
    // the ring and the label share one line (the text sits ~1.5px lower
    // because of the font's ascent/descent)
    assert!(
        (cy - text.cy()).abs() <= 3.0,
        "ring {cy:.1} is not on the text's line {:.1}",
        text.cy()
    );
    // the ring is the first item of the row, 16px after the pill's padding
    assert!(
        (cx - (px0 as f32 + 16.0 + 8.0)).abs() <= 2.0,
        "ring x {cx:.1} is not where the icon belongs"
    );
}

/// The centre of the circle the accent arc belongs to.
///
/// The arc runs from 12 to 3 o'clock with a radius of 10/24 of the icon
/// (16px) = 6.67px: the stroke width cancels out of the box, so the centre
/// is (left + right - r) / 2 and (top + bottom + r) / 2.
fn arc_centre(arc: Rect) -> (f32, f32) {
    const R: f32 = 10.0 / 24.0 * 16.0;
    let left = arc.x0 as f32;
    let right = arc.x1 as f32 + 1.0;
    let top = arc.y0 as f32;
    let bottom = arc.y1 as f32 + 1.0;
    ((left + right - R) / 2.0, (top + bottom + R) / 2.0)
}

/// The expanded card: every row's icon must sit in the middle of its row,
/// on the same line as the row's label.
#[test]
#[ignore = "renders the island card to run/island-snap-card.png"]
fn island_card_rows_are_centred() {
    let _serial = testing_backend();
    use crate::island::build_steps;
    use crate::profiler_steps::StepStatus;

    let mut s = crate::profiler_steps::new_steps();
    for (i, d) in ["недоступен", "-480 мс", "заблокирован", "420 мс", "", "сохранён"]
        .iter()
        .enumerate()
    {
        crate::profiler_steps::set_step(&mut s, i, StepStatus::Done, d, None);
    }
    let island = crate::IslandWindow::new().unwrap();
    island.set_steps(ModelRc::from(Rc::new(VecModel::from(build_steps(&s)))));
    island.set_current(5);
    island.set_finished(true);
    island.set_force_expanded(true);
    island.show().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(120));
    let snap = island.window().take_snapshot().unwrap();
    save(&snap, "island-snap-card.png");

    // the card is 320px wide, centred in the 380px window
    let card_x0 = (380 - 320) / 2;
    let rows = s.len();
    for i in 0..rows {
        // row i: 20px tall, 14px apart, the card's padding-top is 14px
        let top = 14 + i as u32 * 34;
        let centre = top as f32 + 10.0;
        // the icon is the first item of the row (16px wide, after 16px padding)
        let region = (card_x0 + 16, top, card_x0 + 32, top + 19);
        let icon = bounds(&snap, region, |r, g, b| is_done_disc(r, g, b) || is_accent(r, g, b))
            .unwrap_or_else(|| panic!("row {i}: no icon"));
        // the label of the row: everything to the right of the icon
        let text = bounds(&snap, (card_x0 + 42, top, card_x0 + 250, top + 19), is_text)
            .unwrap_or_else(|| panic!("row {i}: no label"));
        println!(
            "row {i}: icon x {}..{} y {}..{} (cy {:.1}) | text y {}..{} (cy {:.1}) | expected cy {centre:.1}",
            icon.x0,
            icon.x1,
            icon.y0,
            icon.y1,
            icon.cy(),
            text.y0,
            text.y1,
            text.cy()
        );
        // the icon is the first item of the row, right after the 16px padding
        assert!(
            (icon.cx() - (card_x0 as f32 + 16.0 + 8.0)).abs() <= 2.0,
            "row {i}: icon x {:.1} is not at the row's left padding",
            icon.cx()
        );
        assert!(
            (icon.cy() - centre).abs() <= 1.5,
            "row {i}: icon cy {:.1} is not centred (expected {centre:.1})",
            icon.cy()
        );
        assert!(
            (icon.cy() - text.cy()).abs() <= 3.0,
            "row {i}: icon {:.1} is not on the label's line {:.1}",
            icon.cy(),
            text.cy()
        );
    }
}
