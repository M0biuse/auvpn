//! The four dock popups: servers, status, home and settings.
//!
//! The popups never overlap: opening one hides the others. The toggles live
//! here so that `main.rs` stays a thin entry point.

use crate::settings_ui;
use crate::{elevate, panel, scenarios, settings, status, win};
use crate::{HomeWindow, MainWindow, ServerWindow, SettingsWindow, StatusWindow};
use raw_window_handle::HasWindowHandle;
use slint::ComponentHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Extract the Win32 HWND from a Slint window (None before it is shown).
pub fn hwnd_of(window: &slint::Window) -> Option<win::Hwnd> {
    let window_handle = window.window_handle();
    let handle = window_handle.window_handle().ok()?;
    match handle.as_raw() {
        raw_window_handle::RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
        _ => None,
    }
}

/// Visibility flags of the four popups. Shared with the pollers and timers.
#[derive(Clone, Default)]
pub struct Open {
    pub panel: Arc<AtomicBool>,
    pub status: Arc<AtomicBool>,
    pub home: Arc<AtomicBool>,
    pub settings: Arc<AtomicBool>,
}

/// The toggles of the four popups: a dock icon opens its popup, the same icon
/// closes it again, and opening one popup closes the others.
pub struct Toggles {
    pub panel: Box<dyn Fn()>,
    pub status: Box<dyn Fn()>,
    pub home: Box<dyn Fn()>,
    pub settings: Box<dyn Fn()>,
}

/// Build the four toggles over the given windows.
pub fn build(
    mw: slint::Weak<MainWindow>,
    pw: slint::Weak<ServerWindow>,
    sw: slint::Weak<StatusWindow>,
    hw: slint::Weak<HomeWindow>,
    stw: slint::Weak<SettingsWindow>,
    open: Open,
) -> Toggles {
    let toggle_panel = {
        let pw = pw.clone();
        let mw = mw.clone();
        let panel_flag = open.panel.clone();
        let sw = sw.clone();
        let sopen = open.status.clone();
        let hw = hw.clone();
        let hopen = open.home.clone();
        let setw = stw.clone();
        let setopen = open.settings.clone();
        move || {
            if panel_flag.load(Ordering::Relaxed) {
                if let Some(p) = pw.upgrade() {
                    let _ = p.hide();
                }
                panel_flag.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(p)) = (mw.upgrade(), pw.upgrade()) {
                // the popups never overlap
                if sopen.load(Ordering::Relaxed) {
                    if let Some(s) = sw.upgrade() {
                        let _ = s.hide();
                    }
                    sopen.store(false, Ordering::Relaxed);
                }
                if hopen.load(Ordering::Relaxed) {
                    if let Some(h) = hw.upgrade() {
                        let _ = h.hide();
                    }
                    hopen.store(false, Ordering::Relaxed);
                }
                if setopen.load(Ordering::Relaxed) {
                    if let Some(st) = setw.upgrade() {
                        let _ = st.hide();
                    }
                    setopen.store(false, Ordering::Relaxed);
                }
                panel::place(&m, &p);
                let _ = p.show();
                if let Some(h) = hwnd_of(p.window()) { win::install_popup(h); }
                panel_flag.store(true, Ordering::Relaxed);
            }
        }
    };
    let toggle_status = {
        let sw = sw.clone();
        let mw = mw.clone();
        let sopen = open.status.clone();
        let pw = pw.clone();
        let open_panel = open.panel.clone();
        let hw = hw.clone();
        let hopen = open.home.clone();
        let setw = stw.clone();
        let setopen = open.settings.clone();
        move || {
            if sopen.load(Ordering::Relaxed) {
                if let Some(s) = sw.upgrade() {
                    let _ = s.hide();
                }
                sopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(s)) = (mw.upgrade(), sw.upgrade()) {
                if open_panel.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open_panel.store(false, Ordering::Relaxed);
                }
                if hopen.load(Ordering::Relaxed) {
                    if let Some(h) = hw.upgrade() {
                        let _ = h.hide();
                    }
                    hopen.store(false, Ordering::Relaxed);
                }
                if setopen.load(Ordering::Relaxed) {
                    if let Some(st) = setw.upgrade() {
                        let _ = st.hide();
                    }
                    setopen.store(false, Ordering::Relaxed);
                }
                status::place(&m, &s);
                let _ = s.show();
                if let Some(h) = hwnd_of(s.window()) { win::install_popup(h); }
                sopen.store(true, Ordering::Relaxed);
            }
        }
    };
    let toggle_home = {
        let hw = hw.clone();
        let mw = mw.clone();
        let hopen = open.home.clone();
        let pw = pw.clone();
        let open_panel = open.panel.clone();
        let sw = sw.clone();
        let sopen = open.status.clone();
        let setw = stw.clone();
        let setopen = open.settings.clone();
        move || {
            if hopen.load(Ordering::Relaxed) {
                if let Some(h) = hw.upgrade() {
                    let _ = h.hide();
                }
                hopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(h)) = (mw.upgrade(), hw.upgrade()) {
                if open_panel.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open_panel.store(false, Ordering::Relaxed);
                }
                if sopen.load(Ordering::Relaxed) {
                    if let Some(s) = sw.upgrade() {
                        let _ = s.hide();
                    }
                    sopen.store(false, Ordering::Relaxed);
                }
                if setopen.load(Ordering::Relaxed) {
                    if let Some(st) = setw.upgrade() {
                        let _ = st.hide();
                    }
                    setopen.store(false, Ordering::Relaxed);
                }
                scenarios::place(&m, &h);
                let _ = h.show();
                if let Some(hh) = hwnd_of(h.window()) { win::install_popup(hh); }
                hopen.store(true, Ordering::Relaxed);
            }
        }
    };
    let toggle_settings = {
        let stw = stw.clone();
        let mw = mw.clone();
        let stopen = open.settings.clone();
        let pw = pw.clone();
        let open_panel = open.panel.clone();
        let sw = sw.clone();
        let sopen = open.status.clone();
        let hw = hw.clone();
        let hopen = open.home.clone();
        move || {
            if stopen.load(Ordering::Relaxed) {
                if let Some(st) = stw.upgrade() {
                    let _ = st.hide();
                }
                stopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(st)) = (mw.upgrade(), stw.upgrade()) {
                if open_panel.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open_panel.store(false, Ordering::Relaxed);
                }
                if sopen.load(Ordering::Relaxed) {
                    if let Some(s) = sw.upgrade() {
                        let _ = s.hide();
                    }
                    sopen.store(false, Ordering::Relaxed);
                }
                if hopen.load(Ordering::Relaxed) {
                    if let Some(h) = hw.upgrade() {
                        let _ = h.hide();
                    }
                    hopen.store(false, Ordering::Relaxed);
                }
                // refresh from the store each open so edits elsewhere are visible
                settings_ui::to_ui(&st, &settings::get());
                st.set_elevated(elevate::is_elevated());
                st.set_connected(m.get_connected());
                settings::place(&m, &st);
                let _ = st.show();
                if let Some(h) = hwnd_of(st.window()) { win::install_popup(h); }
                stopen.store(true, Ordering::Relaxed);
            }
        }
    };
    Toggles {
        panel: Box::new(toggle_panel),
        status: Box::new(toggle_status),
        home: Box::new(toggle_home),
        settings: Box::new(toggle_settings),
    }
}
