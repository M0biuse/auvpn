//! Non-activating dock z-order policy. WinEvents only post to the UI thread.
use super::{monitor_rects, Hwnd, Rect, HWND};
use std::sync::atomic::{AtomicIsize, Ordering};

#[repr(C)]
pub(super) struct WindowPos {
    hwnd: Hwnd,
    after: Hwnd,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    pub flags: u32,
}

pub(super) const UPDATE: u32 = 0x8000 + 73;
const FLAGS: u32 = 0x0001 | 0x0002 | 0x0010 | 0x0200; // no size/move/activate/owner reorder
static HOOK: AtomicIsize = AtomicIsize::new(0);

#[link(name = "user32")]
extern "system" {
    fn SetWinEventHook(first: u32, last: u32, module: isize, callback: usize,
        process: u32, thread: u32, flags: u32) -> isize;
    fn UnhookWinEvent(hook: isize) -> i32;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wp: usize, lp: isize) -> i32;
    fn GetForegroundWindow() -> Hwnd;
    fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
    fn GetWindowRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn IsWindowVisible(hwnd: Hwnd) -> i32;
    fn IsIconic(hwnd: Hwnd) -> i32;
    fn GetWindow(hwnd: Hwnd, cmd: u32) -> Hwnd;
    fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
    fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd;
    fn FindWindowExW(parent: Hwnd, after: Hwnd, class: *const u16, title: *const u16) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
}

fn intersects(a: Rect, b: Rect) -> bool {
    a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
}
fn covers(a: Rect, b: Rect) -> bool {
    a.left <= b.left && a.top <= b.top && a.right >= b.right && a.bottom >= b.bottom
}
fn policy(embedded: bool, taskbar_visible: bool, fullscreen: bool) -> bool {
    taskbar_visible || (!embedded && !fullscreen)
}

// Resolve the taskbar on the dock's monitor, including secondary taskbars.
pub(super) fn taskbar(hwnd: Hwnd) -> Option<(Hwnd, Rect, bool)> {
    let monitor = monitor_rects(hwnd)?.monitor;
    let mut result = None;
    for class in ["Shell_TrayWnd", "Shell_SecondaryTrayWnd"] {
        let class: Vec<u16> = class.encode_utf16().chain(Some(0)).collect();
        let mut tb = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
        while tb != 0 {
            let mut r = Rect::default();
            if unsafe { GetWindowRect(tb, &mut r) } != 0 && intersects(r, monitor) {
                // An auto-hidden taskbar can leave a 1-2px reveal strip.
                let width = r.right.min(monitor.right) - r.left.max(monitor.left);
                let height = r.bottom.min(monitor.bottom) - r.top.max(monitor.top);
                let visible = unsafe { IsWindowVisible(tb) } != 0 && width > 2 && height > 2;
                result = Some((tb, r, visible));
                break;
            }
            tb = unsafe { FindWindowExW(0, tb, class.as_ptr(), std::ptr::null()) };
        }
        if result.is_some() { break; }
    }
    result
}

pub(super) fn maintain(hwnd: Hwnd) {
    if hwnd == 0 { return; }
    let Some(monitor) = monitor_rects(hwnd).map(|r| r.monitor) else { return };
    let taskbar_visible = taskbar(hwnd).is_some_and(|(_, _, visible)| visible);
    unsafe {
        let foreground = GetForegroundWindow();
        let mut foreground_pid = 0;
        let mut dock_pid = 0;
        GetWindowThreadProcessId(foreground, &mut foreground_pid);
        GetWindowThreadProcessId(hwnd, &mut dock_pid);
        let mut rect = Rect::default();
        let fullscreen = foreground != 0 && foreground_pid != dock_pid
            && IsWindowVisible(foreground) != 0 && IsIconic(foreground) == 0
            && GetWindowRect(foreground, &mut rect) != 0 && covers(rect, monitor);
        if !policy(super::mode() == 1, taskbar_visible, fullscreen) {
            if IsWindowVisible(hwnd) != 0 { ShowWindow(hwnd, 0); }
            return;
        }
        if IsIconic(hwnd) != 0 || IsWindowVisible(hwnd) == 0 { ShowWindow(hwnd, 4); }
        // Do not leapfrog our own fixed popups. Only repair when a foreign
        // visible window is above the dock, or the topmost style was lost.
        let mut above = GetWindow(hwnd, 3);
        let mut popups = Vec::new();
        let mut foreign_above = false;
        while above != 0 {
            let mut pid = 0;
            GetWindowThreadProcessId(above, &mut pid);
            if pid != dock_pid && IsWindowVisible(above) != 0 {
                foreign_above = true;
            } else if pid == dock_pid && IsWindowVisible(above) != 0 {
                popups.push(above);
            }
            above = GetWindow(above, 3);
        }
        if foreign_above || GetWindowLongW(hwnd, -20) & 8 == 0 {
            SetWindowPos(hwnd, -1, 0, 0, 0, 0, FLAGS);
            // Restore the original own-popup order above the repaired dock.
            for popup in popups.into_iter().rev() {
                SetWindowPos(popup, -1, 0, 0, 0, 0, FLAGS);
            }
        }
    }
}

extern "system" fn event(_hook: isize, event: u32, hwnd: Hwnd,
    object: i32, _child: i32, _thread: u32, _time: u32) {
    // FOREGROUND, SHOW/HIDE, REORDER, LOCATIONCHANGE. Ignore child objects.
    if event == 3 || (object == 0 && hwnd != 0
        && matches!(event, 0x8002 | 0x8003 | 0x8004 | 0x800B)) {
        let dock = HWND.load(Ordering::Relaxed);
        if dock != 0 { unsafe { PostMessageW(dock, UPDATE, 0, 0); } }
    }
}

pub(super) fn install() {
    // OUTOFCONTEXT | SKIPOWNPROCESS: no injection and no self-feedback loop.
    let hook = unsafe { SetWinEventHook(3, 0x800B, 0, event as *const () as usize, 0, 0, 2) };
    let previous = HOOK.swap(hook, Ordering::Relaxed);
    if previous != 0 { unsafe { UnhookWinEvent(previous); } }
}
pub(super) fn uninstall() {
    let hook = HOOK.swap(0, Ordering::Relaxed);
    if hook != 0 { unsafe { UnhookWinEvent(hook); } }
    HWND.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visibility_policy() {
        for embedded in [false, true] {
            for fullscreen in [false, true] {
                assert!(policy(embedded, true, fullscreen));
                assert_eq!(policy(embedded, false, fullscreen), !embedded && !fullscreen);
            }
        }
    }
    #[test]
    fn monitor_geometry() {
        let monitor = Rect { left: -1920, top: 0, right: 0, bottom: 1080 };
        assert!(covers(monitor, monitor));
        assert!(!covers(Rect { bottom: 1040, ..monitor }, monitor));
        assert!(!intersects(Rect { top: 1080, bottom: 1128, ..monitor }, monitor));
        assert!(intersects(Rect { top: 1078, bottom: 1126, ..monitor }, monitor));
    }
    #[test]
    fn windowpos_abi() {
        assert_eq!(std::mem::offset_of!(WindowPos, flags), 2 * std::mem::size_of::<Hwnd>() + 16);
        assert_eq!(FLAGS & 0x0010, 0x0010);
        assert_eq!(FLAGS & 0x0040, 0); // no SHOWWINDOW in z-order repairs
    }
}
