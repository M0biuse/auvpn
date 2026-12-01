//! Win32 behaviour for the Status Island window: tool-window style plus
//! click-through outside the interactive band.
//!
//! The island is a fixed 380x300 logical overlay anchored to the TOP of the
//! work area (a "notch" at the top edge). Its visible content is a pill that
//! morphs into a card growing DOWNWARD, so the interactive band is the region
//! from the top edge down to the current content height. Everything outside is
//! cut out of the window via SetWindowRgn, so clicks there fall straight
//! through to whatever is beneath — across processes, which WM_NCHITTEST /
//! HTTRANSPARENT alone does not guarantee (see `win.rs` docs).

use crate::win::{make_tool_window, Hwnd, Rect};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

/// Logical canvas of the island window (see ui/island.slint).
const CANVAS_W: f32 = 380.0;
/// Height of the collapsed pill band (pill is 40px, anchored at y=0).
const PILL_H: f32 = 40.0;
/// Max card height: 28px padding + 6 steps * 20px + 5 gaps * 14px.
const CARD_H: f32 = 28.0 + 6.0 * 20.0 + 5.0 * 14.0;
/// Card width when expanded.
const CARD_W: f32 = 320.0;
/// Pill width cap (see IslandPill: `Math.min(348px, h.preferred-width)`).
const PILL_W_MAX: f32 = 348.0;

static ISLAND_HWND: AtomicIsize = AtomicIsize::new(0);
static EXPANDED: AtomicBool = AtomicBool::new(false);

/// Interactive band in logical window coords for the current island state.
/// `expanded` selects the card band (top-anchored, grows down); otherwise the
/// pill band at the very top.
pub fn band(expanded: bool) -> (f32, f32, f32, f32) {
    let half = if expanded { CARD_W / 2.0 } else { PILL_W_MAX / 2.0 };
    let bottom = if expanded { CARD_H } else { PILL_H };
    (CANVAS_W / 2.0 - half, 0.0, CANVAS_W / 2.0 + half, bottom)
}

/// Whether the island is currently expanded (card shown, growing downward).
pub fn is_expanded() -> bool {
    EXPANDED.load(Ordering::Relaxed)
}

/// Record the hover state and re-cut the window region so the island only
/// captures clicks over its visible content.
pub fn set_expanded(expanded: bool) {
    if EXPANDED.swap(expanded, Ordering::Relaxed) == expanded {
        return;
    }
    let hwnd = ISLAND_HWND.load(Ordering::Relaxed);
    if hwnd == 0 {
        return;
    }
    let scale = window_scale(hwnd);
    let (l, t, r, b) = band(expanded);
    crate::win::set_region(hwnd, l as i32, t as i32, r as i32, b as i32, scale);
}

/// Window scale from the actual width vs the fixed 380 logical width, so no
/// shared dock state is touched.
fn window_scale(hwnd: Hwnd) -> f32 {
    let mut wr = Rect::default();
    unsafe { GetWindowRect(hwnd, &mut wr) };
    ((wr.right - wr.left) as f32 / CANVAS_W).max(0.5)
}

#[link(name = "user32")]
extern "system" {
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn SetWindowSubclass(hwnd: Hwnd, proc: usize, id: usize, data: usize) -> i32;
    fn DefSubclassProc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
}

/// Island overlay: frameless + transparent margins. Clicks that land outside
/// the island band fall straight through to the desktop (HTTRANSPARENT);
/// the window refuses activation so HTTRANSPARENT stays effective.
extern "system" fn island_subclass(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _id: usize,
    _data: usize,
) -> isize {
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_MOUSEACTIVATE: u32 = 0x0021;
    const SC_MINIMIZE: usize = 0xF020;
    const HTTRANSPARENT: isize = -1;
    const MA_NOACTIVATE: isize = 3;
    if msg == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_MINIMIZE {
        return 0;
    }
    if msg == WM_MOUSEACTIVATE {
        return MA_NOACTIVATE;
    }
    if msg == WM_NCHITTEST {
        let sx = (lparam as i16) as i32;
        let sy = ((lparam >> 16) as i16) as i32;
        let mut wr = Rect::default();
        unsafe { GetWindowRect(hwnd, &mut wr) };
        let scale = window_scale(hwnd);
        let x = (sx - wr.left) as f32 / scale;
        let y = (sy - wr.top) as f32 / scale;
        // interactive band = the island content region (top-anchored)
        let (l, t, r, b) = band(is_expanded());
        if x < l || x > r || y < t || y > b {
            return HTTRANSPARENT;
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

/// Apply tool-window style + island click-through subclass once the HWND exists.
pub fn install_island(hwnd: Hwnd) {
    if hwnd == 0 {
        return;
    }
    ISLAND_HWND.store(hwnd, Ordering::Relaxed);
    make_tool_window(hwnd);
    unsafe {
        SetWindowSubclass(hwnd, island_subclass as *const () as usize, 3, 0);
    }
    // start with the collapsed pill band
    EXPANDED.store(false, Ordering::Relaxed);
    let scale = window_scale(hwnd);
    let (l, t, r, b) = band(false);
    crate::win::set_region(hwnd, l as i32, t as i32, r as i32, b as i32, scale);
}
