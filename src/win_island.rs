//! Win32 behaviour for the Status Island window: tool-window style plus
//! click-through outside the interactive band.
//!
//! The island window is a fixed 380x300 logical overlay whose visible content
//! (pill / card) lives in a bottom band. Clicks outside that band must fall
//! through to whatever is underneath, and the window must never take focus
//! (Win32 ignores HTTRANSPARENT for the foreground window — see `win.rs` docs).

use crate::win::{make_tool_window, Hwnd, Rect};

#[link(name = "user32")]
extern "system" {
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn SetWindowSubclass(hwnd: Hwnd, proc: usize, id: usize, data: usize) -> i32;
    fn DefSubclassProc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
}

/// Island overlay: frameless + transparent margins. Clicks that land outside
/// the bottom card band fall straight through to the desktop (HTTRANSPARENT);
/// the window refuses activation so HTTRANSPARENT stays effective. Scale is
/// derived from the actual window width vs the fixed 380 logical width, so no
/// shared dock state is touched.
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
        let scale = ((wr.right - wr.left) as f32 / 380.0).max(0.5);
        let x = (sx - wr.left) as f32 / scale;
        let y = (sy - wr.top) as f32 / scale;
        // interactive band = the island card region (logical ~320x233, bottom)
        if x < 30.0 || x > 350.0 || y < 52.0 || y > 285.0 {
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
    make_tool_window(hwnd);
    unsafe {
        SetWindowSubclass(hwnd, island_subclass as *const () as usize, 3, 0);
    }
}
