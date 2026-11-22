//! Win32 dock behavior: drag with magnetic snap (taskbar embed / top notch),
//! hover-driven hit region, subclass install, and a visibility guard that keeps
//! the dock on top whenever the taskbar is visible. Extracted from main.rs.

use crate::{win, MainWindow};
use raw_window_handle::HasWindowHandle;
use slint::ComponentHandle;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Wire all dock drag/hover/guard callbacks. `follow` repositions open popups.
pub fn wire<F: Fn() + Clone + 'static>(ui: &MainWindow, follow: F) {
    let weak = ui.as_weak();
    let last_cur = std::rc::Rc::new(std::cell::Cell::new((0i32, 0i32)));
    let dragging = std::rc::Rc::new(std::cell::Cell::new(false));
    let start_weak = weak.clone();
    let start_cur = last_cur.clone();
    let start_flag = dragging.clone();
    ui.on_drag_started(move || {
        if start_weak.upgrade().is_some() {
            start_cur.set(win::cursor_pos());
            start_flag.set(false);
        }
    });
    let move_weak = weak.clone();
    let move_cur = last_cur.clone();
    let move_follow = follow.clone();
    let move_flag = dragging.clone();
    ui.on_drag_moved(move || {
        if let Some(ui) = move_weak.upgrade() {
            move_flag.set(true);
            let cur = win::cursor_pos();
            let (lx, ly) = move_cur.get();
            let win = ui.window();
            let pos = win.position();
            win.set_position(slint::PhysicalPosition::new(pos.x + cur.0 - lx, pos.y + cur.1 - ly));
            move_cur.set(cur);
            move_follow();
        }
    });

    // magnetic snap on drop: embed into the taskbar at drop x, or top notch
    let drop_weak = weak.clone();
    let drop_follow = follow;
    let drop_flag = dragging.clone();
    ui.on_drag_ended(move || {
        drop_flag.set(false);
        if let Some(ui) = drop_weak.upgrade() {
            let win = ui.window();
            let scale = win.scale_factor();
            let pos = win.position();
            let hwnd = win::HWND.load(Ordering::Relaxed);
            let w = (640.0 * scale) as i32;
            let h = (220.0 * scale) as i32;
            let thr = (48.0 * scale) as i32;
            let mut mode = 0;
            let mut nx = pos.x;
            let mut ny = pos.y;
            if let Some(r) = win::monitor_rects(hwnd) {
                let tb_h = (r.monitor.bottom - r.work.bottom).max(48);
                if pos.y + h >= r.work.bottom - (12.0 * scale) as i32 {
                    // embed INTO the taskbar at the dropped horizontal position
                    mode = 1;
                    ny = r.monitor.bottom - h;
                    let dw = (ui.get_dock_width() * scale) as i32;
                    let dock_x = (w - dw) / 2;
                    nx = pos.x.clamp(r.monitor.left - dock_x, r.monitor.right - dock_x - dw);
                    ui.set_taskbar_height(tb_h as f32 / scale);
                    win::set_bar_height(tb_h as f32 / scale);
                } else if pos.y <= r.monitor.top + thr {
                    mode = 2;
                    nx = r.monitor.left + (r.monitor.right - r.monitor.left - w) / 2;
                    ny = r.monitor.top;
                }
            }
            win.set_position(slint::PhysicalPosition::new(nx, ny));
            win::set_hit_mode(mode, scale);
            ui.set_dock_mode(mode);
            drop_follow();
        }
    });

    // dynamic hit region: expand on hover, shrink back ~150ms after hover
    // ends so icons finishing their shrink animation aren't briefly clipped
    // Retain the guard for the component lifetime, not just this wire() call.
    let guard_timer = std::rc::Rc::new(slint::Timer::default());
    let hover_guard = guard_timer.clone();
    let hover_state = std::rc::Rc::new(std::cell::Cell::new(false));
    let hover_flag = hover_state.clone();
    ui.on_hover_changed(move |h| {
        let _keep_guard = &hover_guard;
        hover_flag.set(h);
        if h {
            win::set_hover(true);
        } else {
            let flag = hover_flag.clone();
            slint::Timer::single_shot(Duration::from_millis(150), move || {
                if !flag.get() {
                    win::set_hover(false);
                }
            });
        }
    });

    // install Win32 subclass + initial floating position once the HWND exists
    let install_weak = weak.clone();
    slint::Timer::single_shot(Duration::from_millis(200), move || {
        if let Some(ui) = install_weak.upgrade() {
            let win = ui.window();
            let scale = win.scale_factor();
            if let Ok(handle) = win.window_handle().window_handle() {
                if let raw_window_handle::RawWindowHandle::Win32(w) = handle.as_raw() {
                    let hwnd = w.hwnd.get();
                    win::install(hwnd, scale);
                    if let Some(r) = win::monitor_rects(hwnd) {
                        let wpx = (640.0 * scale) as i32;
                        let hpx = (220.0 * scale) as i32;
                        let x = r.work.left + (r.work.right - r.work.left - wpx) / 2;
                        let y = r.work.bottom - hpx;
                        win.set_position(slint::PhysicalPosition::new(x, y));
                    }
                }
            }
        }
    });

    // keep the dock visible whenever the taskbar is visible:
    // - re-assert topmost (clicking the taskbar/another app raises Explorer
    //   above us in the topmost band, burying an embedded dock)
    // - in embedded mode ride along with the taskbar: when it auto-hides,
    //   slide off-screen with it; when it returns, come back.
    let guard_weak = weak.clone();
    let guard_drag = dragging;
    guard_timer.start(slint::TimerMode::Repeated, Duration::from_millis(300), move || {
        let hwnd = win::HWND.load(Ordering::Relaxed);
        win::ensure_visible(hwnd);
        if win::mode() != 1 || guard_drag.get() {
            return;
        }
        let Some(ui) = guard_weak.upgrade() else { return };
        let (Some(r), Some(tb)) = (win::monitor_rects(hwnd), win::taskbar_rect()) else { return };
        let tb_h = tb.bottom - tb.top;
        // only follow a bottom taskbar spanning this monitor
        if tb_h <= 0
            || tb.left > r.monitor.left
            || tb.right < r.monitor.right
            || tb.bottom < r.monitor.bottom
            || tb.bottom > r.monitor.bottom + tb_h
        {
            return;
        }
        let scale = ui.window().scale_factor();
        let dock_h = (220.0 * scale) as i32;
        let slide = (tb.top - (r.monitor.bottom - tb_h)).clamp(0, tb_h);
        let target_y = r.monitor.bottom - dock_h + slide;
        let win = ui.window();
        let pos = win.position();
        if pos.y != target_y {
            win.set_position(slint::PhysicalPosition::new(pos.x, target_y));
        }
    });
}
