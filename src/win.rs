//! Win32 helpers: monitor geometry, click-through outside the dock
//! (WM_NCHITTEST -> HTTRANSPARENT) so the transparent window margins never
//! block the desktop or the taskbar, and a kill-on-close job so child
//! sing-box cores never outlive the app.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU32, Ordering};

#[path = "dock_order.rs"]
mod dock_order;

pub type Hwnd = isize;

/// Child-process flag: sing-box is a console app; without this it allocates
/// a fresh console on Win11 (a Windows Terminal window pops up and steals
/// foreground every time the core starts).
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub static HWND: AtomicIsize = AtomicIsize::new(0);
static MODE: AtomicI32 = AtomicI32::new(0);
static SCALE_BITS: AtomicU32 = AtomicU32::new(0);
static HOVER: AtomicBool = AtomicBool::new(false);
// embedded bar height in logical px (f32 bits); 48.0 == 0x4240_0000
static BAR_H_BITS: AtomicU32 = AtomicU32::new(0x4240_0000);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
struct MonitorInfo {
    cb_size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}

#[link(name = "user32")]
extern "system" {
    fn MonitorFromWindow(hwnd: Hwnd, flags: u32) -> isize;
    fn GetMonitorInfoW(hmon: isize, info: *mut MonitorInfo) -> i32;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
    fn SetWindowLongW(hwnd: Hwnd, index: i32, value: i32) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn GetWindow(hwnd: Hwnd, cmd: u32) -> Hwnd;
    fn SetWindowRgn(hwnd: Hwnd, rgn: isize, redraw: i32) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateRectRgn(l: i32, t: i32, r: i32, b: i32) -> isize;
    fn DeleteObject(obj: isize) -> i32;
}

const GWL_EXSTYLE: i32 = -20;
const WS_EX_TOOLWINDOW: i32 = 0x0000_0080;
const WS_EX_APPWINDOW: i32 = 0x0004_0000;
const WS_EX_NOACTIVATE: i32 = 0x0800_0000;
const HWND_TOPMOST: Hwnd = -1;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;

/// Hide the taskbar button and Alt+Tab entry. Shell visibility and z-order
/// still need the separate dock guard; TOOLWINDOW alone is not a guarantee.
pub fn make_tool_window(hwnd: Hwnd) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE);
        let new = (ex & !WS_EX_APPWINDOW) | WS_EX_TOOLWINDOW;
        if new != ex {
            SetWindowLongW(hwnd, GWL_EXSTYLE, new);
            // force the shell to re-evaluate the taskbar button
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

/// Put the dock back at the top of the topmost z-band. Clicking the taskbar
/// (or another app) lets Explorer raise its own topmost window above us,
/// which hides an embedded dock — this re-asserts our place above it.
/// No-op when nothing is above us, so it is cheap to call often.
pub fn reassert_topmost(hwnd: Hwnd) {
    if hwnd == 0 {
        return;
    }
    unsafe {
        if GetWindow(hwnd, 3 /* GW_HWNDPREV */) != 0 {
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

/// Repair dock visibility/z-order without activation, respecting hidden
/// taskbars and foreground fullscreen windows on the dock's monitor.
pub fn ensure_visible(hwnd: Hwnd) {
    if hwnd == 0 {
        return;
    }
    dock_order::maintain(hwnd);
}

/// Current taskbar rect — used to ride along when the taskbar auto-hides.
pub fn taskbar_rect() -> Option<Rect> {
    dock_order::taskbar(HWND.load(Ordering::Relaxed)).map(|(_, rect, _)| rect)
}

pub fn mode() -> i32 {
    MODE.load(Ordering::Relaxed)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

pub fn cursor_pos() -> (i32, i32) {
    let mut p = Point::default();
    unsafe { GetCursorPos(&mut p) };
    (p.x, p.y)
}

#[link(name = "comctl32")]
extern "system" {
    fn SetWindowSubclass(hwnd: Hwnd, proc: usize, id: usize, data: usize) -> i32;
    fn DefSubclassProc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
}

pub struct MonitorRects {
    pub monitor: Rect,
    pub work: Rect,
}

pub fn monitor_rects(hwnd: Hwnd) -> Option<MonitorRects> {
    if hwnd == 0 {
        return None;
    }
    unsafe {
        let mon = MonitorFromWindow(hwnd, 2 /* MONITOR_DEFAULTTONEAREST */);
        if mon == 0 {
            return None;
        }
        let mut info = MonitorInfo {
            cb_size: std::mem::size_of::<MonitorInfo>() as u32,
            ..std::mem::zeroed()
        };
        if GetMonitorInfoW(mon, &mut info) == 0 {
            return None;
        }
        Some(MonitorRects {
            monitor: info.monitor,
            work: info.work,
        })
    }
}

pub fn set_hit_mode(mode: i32, scale: f32) {
    MODE.store(mode, Ordering::Relaxed);
    SCALE_BITS.store(scale.to_bits(), Ordering::Relaxed);
    apply_region(HWND.load(Ordering::Relaxed), mode, scale);
}

/// Hover state from the Slint TouchArea: expand the region while hovered so
/// magnified icons and tooltips fit, shrink it back to the bar at rest.
pub fn set_hover(hovered: bool) {
    if HOVER.swap(hovered, Ordering::Relaxed) == hovered {
        return;
    }
    apply_region(
        HWND.load(Ordering::Relaxed),
        MODE.load(Ordering::Relaxed),
        f32::from_bits(SCALE_BITS.load(Ordering::Relaxed)),
    );
}

/// Actual taskbar height (logical px) for the embedded rest region.
pub fn set_bar_height(h: f32) {
    BAR_H_BITS.store(h.to_bits(), Ordering::Relaxed);
    apply_region(
        HWND.load(Ordering::Relaxed),
        MODE.load(Ordering::Relaxed),
        f32::from_bits(SCALE_BITS.load(Ordering::Relaxed)),
    );
}

// Interactive region in logical window coords (640x220 canvas). At rest it
// is TIGHT around the visible bar/icon strip (dock at rest: 408px wide,
// x=116..524), so the invisible magnification/tooltip headroom never blocks
// clicks on the desktop or taskbar. While hovered it expands to the bar plus
// full magnification extent, tooltips and the error-text strip. Everything
// outside is cut out of the window via SetWindowRgn, so clicks there fall
// straight through to whatever is beneath — across processes, which
// WM_NCHITTEST/HTTRANSPARENT alone does not guarantee.
fn region_rect(mode: i32, hovered: bool) -> (i32, i32, i32, i32) {
    if hovered {
        return match mode {
            1 => (30, 100, 610, 220), // embedded: bar flush bottom, tooltips above
            2 => (30, 0, 610, 126),   // notch: bar flush top, tooltips/error below
            _ => (30, 64, 610, 200),  // floating: bar + magnification + tooltips
        };
    }
    let bar_h = f32::from_bits(BAR_H_BITS.load(Ordering::Relaxed)).max(24.0) as i32;
    match mode {
        1 => (116, 220 - bar_h, 524, 220), // embedded: icon strip only
        2 => (116, 0, 524, 52),            // notch: bar only
        _ => (116, 128, 524, 192),         // floating: the pill only
    }
}

fn apply_region(hwnd: Hwnd, mode: i32, scale: f32) {
    if hwnd == 0 {
        return;
    }
    let s = scale.max(0.5);
    let (l, t, r, b) = region_rect(mode, HOVER.load(Ordering::Relaxed));
    set_region(hwnd, l, t, r, b, s);
}

/// Cut the window down to a logical-pixel rectangle. Everything outside the
/// region is removed from the window, so clicks there fall straight through
/// to whatever is beneath — across processes. Shared by the dock and the
/// Status Island (which tracks its own expanded state).
pub fn set_region(hwnd: Hwnd, l: i32, t: i32, r: i32, b: i32, scale: f32) {
    if hwnd == 0 {
        return;
    }
    let s = scale.max(0.5);
    unsafe {
        let rgn = CreateRectRgn(
            (l as f32 * s) as i32,
            (t as f32 * s) as i32,
            (r as f32 * s) as i32,
            (b as f32 * s) as i32,
        );
        if rgn == 0 {
            return;
        }
        // on success the system owns the region; only delete on failure
        if SetWindowRgn(hwnd, rgn, 1) == 0 {
            DeleteObject(rgn);
        }
    }
}

// Hit rectangle in logical window coords (640x220 canvas), per dock mode.
// Covers the bar plus full magnification extent; everything else is
// click-through.
fn hit_rect(mode: i32) -> (f32, f32, f32, f32) {
    match mode {
        1 => (30.0, 136.0, 610.0, 220.0), // bottom: bar flush with window bottom
        2 => (30.0, 0.0, 610.0, 96.0),    // top notch: bar + magnification below
        _ => (30.0, 108.0, 610.0, 196.0), // floating
    }
}

extern "system" fn hit_test_subclass(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _id: usize,
    _data: usize,
) -> isize {
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_ACTIVATEAPP: u32 = 0x001C;
    const WM_MOUSEACTIVATE: u32 = 0x0021;
    const WM_WINDOWPOSCHANGING: u32 = 0x0046;
    const SC_MINIMIZE: usize = 0xF020;
    const HTTRANSPARENT: isize = -1;
    const MA_NOACTIVATE: isize = 3;
    // the dock has no taskbar button to restore it — never allow minimize
    if msg == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_MINIMIZE {
        return 0;
    }
    // The dock must NEVER become the foreground window: Win32 ignores
    // HTTRANSPARENT for the foreground window, so an activated dock would
    // block clicks across its whole rect — including the transparent
    // margins. Refuse activation on click (message is still delivered)...
    if msg == WM_MOUSEACTIVATE {
        return MA_NOACTIVATE;
    }
    if msg == dock_order::UPDATE {
        ensure_visible(hwnd);
        return 0;
    }
    if msg == 0x0082 { dock_order::uninstall(); } // WM_NCDESTROY
    // Keep backend show/position paths non-activating on either pointer width.
    if msg == WM_WINDOWPOSCHANGING && lparam != 0 {
        unsafe {
            (*(lparam as *mut dock_order::WindowPos)).flags |= SWP_NOACTIVATE;
        }
    }
    // This message alone cannot track foreign activation of a NOACTIVATE dock.
    if msg == WM_ACTIVATEAPP && wparam == 0 {
        ensure_visible(hwnd);
    }
    if msg == WM_NCHITTEST {
        let sx = (lparam as i16) as i32;
        let sy = ((lparam >> 16) as i16) as i32;
        let mut wr = Rect::default();
        unsafe { GetWindowRect(hwnd, &mut wr) };
        let scale = f32::from_bits(SCALE_BITS.load(Ordering::Relaxed)).max(0.5);
        let x = (sx - wr.left) as f32 / scale;
        let y = (sy - wr.top) as f32 / scale;
        let (l, t, r, b) = hit_rect(MODE.load(Ordering::Relaxed));
        if x < l || x > r || y < t || y > b {
            return HTTRANSPARENT;
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

/// Popup windows (servers/status/home): solid, no click-through, but also
/// must not minimize into a taskbar button they don't have.
extern "system" fn popup_subclass(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    _id: usize,
    _data: usize,
) -> isize {
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_ACTIVATEAPP: u32 = 0x001C;
    const SC_MINIMIZE: usize = 0xF020;
    if msg == WM_SYSCOMMAND && (wparam & 0xFFF0) == SC_MINIMIZE {
        return 0;
    }
    if msg == WM_ACTIVATEAPP && wparam == 0 {
        reassert_topmost(hwnd);
    }
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

pub fn install(hwnd: Hwnd, scale: f32) {
    HWND.store(hwnd, Ordering::Relaxed);
    set_hit_mode(MODE.load(Ordering::Relaxed), scale);
    make_tool_window(hwnd);
    unsafe {
        // never-activate style: clicks on the dock keep focus on whatever
        // app the user was working in (and keep HTTRANSPARENT effective)
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE);
        if ex & WS_EX_NOACTIVATE == 0 {
            SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE);
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
        SetWindowSubclass(hwnd, hit_test_subclass as *const () as usize, 1, 0);
    }
    dock_order::install();
    ensure_visible(hwnd);
}

/// Apply tool-window style + minimize guard to a popup once its HWND exists.
pub fn install_popup(hwnd: Hwnd) {
    if hwnd == 0 {
        return;
    }
    make_tool_window(hwnd);
    unsafe {
        SetWindowSubclass(hwnd, popup_subclass as *const () as usize, 2, 0);
    }
}

// --- kill-on-close job: child cores die with the app, even on force-kill ---

#[repr(C)]
#[derive(Default)]
struct JobBasicLimit {
    per_process_user_time: i64,
    per_job_user_time: i64,
    limit_flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_ops: u64,
    write_ops: u64,
    other_ops: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobExtendedLimit {
    basic: JobBasicLimit,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attrs: *const std::ffi::c_void, name: *const u16) -> isize;
    fn SetInformationJobObject(job: isize, class: u32, info: *const std::ffi::c_void, len: u32) -> i32;
    fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
    fn CloseHandle(h: isize) -> i32;
}

static JOB: std::sync::OnceLock<isize> = std::sync::OnceLock::new();

/// Put a child process into a job with KILL_ON_JOB_CLOSE: when this app
/// exits for any reason (including Task Manager kill), the OS closes the
/// job handle and terminates the child — no orphaned sing-box holding ports.
pub fn kill_on_close(pid: u32) {
    let job = *JOB.get_or_init(|| unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if h == 0 {
            return 0;
        }
        let mut info = JobExtendedLimit::default();
        info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if SetInformationJobObject(
            h,
            9, // JobObjectExtendedLimitInformation
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JobExtendedLimit>() as u32,
        ) == 0
        {
            CloseHandle(h);
            return 0;
        }
        h
    });
    if job == 0 {
        return;
    }
    unsafe {
        // PROCESS_SET_QUOTA | PROCESS_TERMINATE
        let hp = OpenProcess(0x0101, 0, pid);
        if hp != 0 {
            AssignProcessToJobObject(job, hp);
            CloseHandle(hp);
        }
    }
}
