//! Status-Island gate for the launch-time environment scan.
//!
//! On every launch `main` calls [`gate_startup_scan`] instead of showing the
//! dock. It spawns the profiler (full scan without a cached profile, quick
//! re-validation with one), shows a frameless always-on-top `IslandWindow`
//! near the bottom of the work area, mirrors the profiler's step model into
//! it, and only once the scan finishes (or the 90s safety timeout fires, or
//! the user opens/skips) does it reveal the dock.
//!
//! The pure helpers (`overall_percent`, `pill_current`, `decide`, `build_steps`)
//! are extracted for unit tests; the window/timer plumbing lives here so
//! `main.rs` stays a small branch.

use crate::profiler::Step;
use crate::{dock, panel, profiler, settings, theme, win, IslandStep, IslandWindow, MainWindow};
use slint::{ComponentHandle, ModelRc, VecModel, Weak};
use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Overall progress as an integer percent from the profiler counters.
pub fn overall_percent(done: usize, total: usize) -> i32 {
    if total == 0 {
        0
    } else {
        ((done.saturating_mul(100)) / total).min(100) as i32
    }
}

/// Pill step index: the last non-waiting step, or -1 while all are waiting.
pub fn pill_current(steps: &[Step]) -> i32 {
    crate::profiler_steps::current_step(steps).map(|i| i as i32).unwrap_or(-1)
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum IslandAction {
    Wait,
    Proceed,
}

/// Finish decision: proceed after the scan has been complete for 2.5s
/// (auto-dismiss / `dismissAfter`), or unconditionally past the 90s safety
/// timeout even if the profiler thread died.
pub fn decide(running: bool, complete_ms: u64, elapsed_ms: u64) -> IslandAction {
    if elapsed_ms >= 90_000 {
        return IslandAction::Proceed;
    }
    if running {
        IslandAction::Wait
    } else if complete_ms >= 2_500 {
        IslandAction::Proceed
    } else {
        IslandAction::Wait
    }
}

/// Map the profiler step model into the Slint `IslandStep` rows.
pub fn build_steps(steps: &[Step]) -> Vec<IslandStep> {
    steps
        .iter()
        .map(|s| IslandStep {
            label: s.label.clone().into(),
            detail: s.detail.clone().into(),
            status: s.status.to_int(),
            progress: s.progress.unwrap_or(-1.0),
        })
        .collect()
}

/// Windows "показывать анимации" (SPI_GETCLIENTAREAANIMATION). When the OS
/// disables animations, the island uses its reduced (static) rendering.
/// Slint 1.19 has no motion-preference API, so we read the registry-backed
/// system parameter directly.
fn system_animations_disabled() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETCLIENTAREAANIMATION,
    };
    let mut enabled: i32 = 0;
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            &mut enabled as *mut i32 as *mut core::ffi::c_void,
            0,
        )
    };
    // TRUE (non-zero) result = animations enabled; API failure keeps full motion
    ok != 0 && enabled == 0
}

/// Extract the Win32 HWND from a Slint window (None before it is shown).
fn hwnd_of(w: &slint::Window) -> Option<win::Hwnd> {
    use raw_window_handle::HasWindowHandle;
    let wh = w.window_handle();
    let handle = wh.window_handle().ok()?;
    match handle.as_raw() {
        raw_window_handle::RawWindowHandle::Win32(win) => Some(win.hwnd.get()),
        _ => None,
    }
}

/// Center the island horizontally and anchor it to the TOP of the work area
/// (a "челка" / notch). The island's content grows DOWNWARD from that edge.
/// Uses the island's own monitor when its HWND exists, else the dock's
/// cached monitor.
pub fn place_island(win: &IslandWindow) {
    let w = win.window();
    let scale = w.scale_factor();
    let ww = (380.0 * scale) as i32;
    let rects = hwnd_of(w)
        .and_then(win::monitor_rects)
        .or_else(|| win::monitor_rects(win::HWND.load(Ordering::Relaxed)));
    if let Some(r) = rects {
        let work = r.work;
        let x = work.left + (work.right - work.left - ww) / 2;
        // flush with the top edge of the work area
        let y = work.top;
        w.set_position(slint::PhysicalPosition::new(x, y));
    }
}

/// Take over startup: spawn the scan, show the island, reveal the dock later.
/// `quick` selects the cached-profile re-validation instead of a full scan.
/// Returns the profiler join handle so `main` can still wait for it on exit.
pub fn gate_startup_scan(
    ui: &MainWindow,
    _weak: &Weak<MainWindow>,
    tests: &panel::Tests,
    follow: impl Fn() + Clone + 'static,
    quick: bool,
) -> std::thread::JoinHandle<()> {
    let handle = profiler::spawn(tests, quick);

    let island = IslandWindow::new().expect("island window");
    // paint the chosen theme/accent into the island's Theme global
    let s = settings::get();
    let dark = theme::resolve_dark(&s.interface.theme, theme::system_prefers_dark());
    let accent = theme::accent_color(&s.interface.accent);
    let g = island.global::<crate::Theme>();
    g.set_dark(dark);
    g.set_accent(accent);
    island.set_reduced(system_animations_disabled());
    // one line about the anti-DPI module: it is part of what the app sets up
    island.set_antidpi_line(crate::antidpi::summary_line(s.antidpi.enabled).into());

    let _ = island.show();
    // The window handle does not exist yet right after show(); poll for it
    // before placing the island and installing the Win32 subclass, otherwise
    // the island stays at the default position and never gets its region.
    {
        let iw = island.as_weak();
        let placed = Rc::new(Cell::new(false));
        let try_place = {
            let iw = iw.clone();
            let placed = placed.clone();
            move || {
                let Some(isl) = iw.upgrade() else { return; };
                let Some(h) = hwnd_of(isl.window()) else { return; };
                place_island(&isl);
                crate::win_island::install_island(h);
                placed.set(true);
            }
        };
        // The window region must follow the hover state: collapsed it is the
        // pill band, expanded the taller card band (the island grows down).
        island.on_expanded_changed(|expanded| {
            crate::win_island::set_expanded(expanded);
        });
        // keep the timer alive for the process lifetime
        let place_timer = Rc::new(std::cell::RefCell::new(slint::Timer::default()));
        let place_timer2 = place_timer.clone();
        let place_timer3 = place_timer.clone();
        place_timer2.borrow_mut().start(
            slint::TimerMode::Repeated,
            Duration::from_millis(50),
            move || {
                if placed.get() {
                    place_timer3.borrow_mut().stop();
                    return;
                }
                try_place();
            },
        );
        Box::leak(Box::new(place_timer));
    }
    // slint::Timer is not Clone in 1.19 — share it through Rc<RefCell<_>>
    let poll = Rc::new(std::cell::RefCell::new(slint::Timer::default()));
    let start = Instant::now();
    let complete_at: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));
    let guard = Rc::new(Cell::new(false));

    // one-shot reveal of the dock after the exit animation
    let proceed: Rc<dyn Fn()> = {
        let iw = island.as_weak();
        let uiw = ui.as_weak();
        let poll = poll.clone();
        let guard = guard.clone();
        let follow = follow.clone();
        Rc::new(move || {
            if guard.get() {
                return;
            }
            guard.set(true);
            poll.borrow_mut().stop();
            if let Some(isl) = iw.upgrade() {
                isl.set_exiting(true);
            }
            let iw2 = iw.clone();
            let uiw2 = uiw.clone();
            let follow2 = follow.clone();
            // IMPORTANT ORDER: show the dock BEFORE hiding the island.
            // Slint's winit backend quits the event loop when no windows exist;
            // hiding the island first transiently drops the window count to 0
            // and the process exits cleanly (observed in live testing).
            slint::Timer::single_shot(Duration::from_millis(220), move || {
                if let Some(m) = uiw2.upgrade() {
                    dock::wire(&m, follow2.clone());
                    let _ = m.show();
                }
                if let Some(isl) = iw2.upgrade() {
                    let _ = isl.hide();
                }
            });
        })
    };

    {
        let iw = island.as_weak();
        let complete_at = complete_at.clone();
        let guard = guard.clone();
        let proceed = proceed.clone();
        poll.borrow_mut().start(slint::TimerMode::Repeated, Duration::from_millis(120), move || {
            let snap = profiler::snapshot();
            if guard.get() {
                return;
            }
            if let Some(isl) = iw.upgrade() {
                let steps = build_steps(&snap.steps);
                isl.set_steps(ModelRc::from(Rc::new(VecModel::from(steps))));
                isl.set_current(pill_current(&snap.steps));
                isl.set_finished(!snap.running);
                isl.set_percent_text(
                    if snap.running {
                        format!("{}%", overall_percent(snap.done, snap.total))
                    } else {
                        String::new()
                    }
                    .into(),
                );
            }
            if snap.running {
                complete_at.set(None);
            } else if complete_at.get().is_none() {
                complete_at.set(Some(Instant::now()));
            }
            let complete_ms =
                complete_at.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(0);
            let elapsed_ms = start.elapsed().as_millis() as u64;
            if decide(snap.running, complete_ms, elapsed_ms) == IslandAction::Proceed {
                proceed();
            }
        });
    }

    island.on_open_requested({
        let proceed = proceed.clone();
        move || proceed()
    });
    island.on_skip_requested(|| {
        profiler::cancel();
    });

    // keep the island + poll timer alive for the process lifetime (leaked:
    // Slint windows are not Send, so a static holder is impossible)
    struct Alive {
        _island: IslandWindow,
        _poll: Rc<std::cell::RefCell<slint::Timer>>,
    }
    Box::leak(Box::new(Alive { _island: island, _poll: poll }));

    handle
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiler_steps::{self as steps, StepStatus};

    #[test]
    fn percent_clamps_and_guards_zero_total() {
        assert_eq!(overall_percent(0, 0), 0);
        assert_eq!(overall_percent(3, 12), 25);
        assert_eq!(overall_percent(12, 12), 100);
        assert_eq!(overall_percent(20, 12), 100); // never over 100
    }

    #[test]
    fn pill_current_tracks_last_started() {
        let s = steps::new_steps();
        assert_eq!(pill_current(&s), -1);
        let mut s2 = steps::new_steps();
        steps::set_step(&mut s2, 0, StepStatus::Done, "", None);
        steps::set_step(&mut s2, 1, StepStatus::Running, "", Some(0.5));
        assert_eq!(pill_current(&s2), 1);
    }

    #[test]
    fn decide_waits_until_complete_then_auto_proceeds() {
        // still running -> wait (even well past 2.5s of "not complete")
        assert_eq!(decide(true, 0, 30_000), IslandAction::Wait);
        // complete but under 2.5s -> wait
        assert_eq!(decide(false, 2_000, 30_000), IslandAction::Wait);
        // complete for >= 2.5s -> proceed
        assert_eq!(decide(false, 2_500, 30_000), IslandAction::Proceed);
    }

    #[test]
    fn decide_safety_timeout_overrides_running() {
        // a dead/never-finishing profiler must not wedge the island
        assert_eq!(decide(true, 0, 90_000), IslandAction::Proceed);
        assert_eq!(decide(true, 0, 89_999), IslandAction::Wait);
    }

    #[test]
    fn build_steps_maps_every_field() {
        let mut s = steps::new_steps();
        steps::set_step(&mut s, 2, StepStatus::Running, "работает", Some(0.5));
        let rows = build_steps(&s);
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[2].status, 1); // Running -> 1
        assert_eq!(rows[2].progress, 0.5);
        assert_eq!(rows[0].status, 0); // Waiting -> 0
        assert_eq!(rows[2].detail, "работает");
    }
}
