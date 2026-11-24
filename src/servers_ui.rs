//! Servers popup wiring: test buttons, live snapshot drain (with an instant
//! selection override), and manual-pin / auto-mode handlers. Extracted from
//! main.rs so the entry point stays thin (<= 500 lines rule).

use crate::{panel, worker, ServerRow, ServerWindow};
use slint::{ComponentHandle, Model};
use std::sync::mpsc;
use std::time::Duration;

/// Wire the servers popup. Returns the drain timer (keep it alive in the caller).
pub fn wire(
    win: &ServerWindow,
    rx: mpsc::Receiver<panel::Snapshot>,
    tx_test: mpsc::Sender<panel::TestCmd>,
    tx_cmd: mpsc::Sender<worker::Command>,
) -> slint::Timer {
    win.on_ping_all({
        let tx = tx_test.clone();
        move || { crate::profiler::invalidate(); let _ = tx.send(panel::TestCmd::PingAll); }
    });
    win.on_speed_all({
        let tx = tx_test.clone();
        move || { crate::profiler::invalidate(); let _ = tx.send(panel::TestCmd::SpeedAll); }
    });
    win.on_ping_one({
        let tx = tx_test.clone();
        move |tag| { crate::profiler::invalidate(); let _ = tx.send(panel::TestCmd::PingOne(tag.to_string())); }
    });
    win.on_speed_one({
        let tx = tx_test.clone();
        move |tag| { crate::profiler::invalidate(); let _ = tx.send(panel::TestCmd::SpeedOne(tag.to_string())); }
    });

    let sel_override: std::rc::Rc<std::cell::RefCell<Option<(Option<String>, std::time::Instant)>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let rows_weak = win.as_weak();
    let rows_timer = slint::Timer::default();
    let drain_override = sel_override.clone();
    rows_timer.start(slint::TimerMode::Repeated, Duration::from_millis(200), move || {
        let mut last = None;
        while let Ok(rows) = rx.try_recv() {
            last = Some(rows);
        }
        if let Some(snap) = last {
            if let Some(p) = rows_weak.upgrade() {
                let ov = drain_override.borrow().clone();
                let fresh = ov
                    .as_ref()
                    .map_or(false, |(_, t)| t.elapsed() < Duration::from_millis(1500));
                let (auto_mode, pinned_tag) = match (&ov, fresh) {
                    (Some((pin, _)), true) => (pin.is_none(), pin.clone().unwrap_or_default()),
                    _ => {
                        *drain_override.borrow_mut() = None;
                        (snap.auto_mode, snap.pinned_tag.clone())
                    }
                };
                let rows = snap.rows;
                // live effective choice from the core (urltest in auto, pin in manual)
                let auto_tag = rows
                    .iter()
                    .find(|r| r.active)
                    .map(|r| r.tag.clone())
                    .unwrap_or_default();
                // mirror the Slint selected-tag rule: manual pin wins
                let selected_tag = if pinned_tag.is_empty() { auto_tag.clone() } else { pinned_tag.clone() };
                let any_testing = rows.iter().any(|r| r.testing_ping || r.testing_speed);
                let active_name = rows
                    .iter()
                    .find(|r| r.tag == selected_tag)
                    .map(|r| r.name.clone())
                    .unwrap_or_default();
                let slint_rows: Vec<ServerRow> = rows
                    .into_iter()
                    .map(|r| ServerRow {
                        tag: r.tag.into(),
                        address: r.address.into(),
                        name: r.name.into(),
                        ping: if r.ping_ms < 0 { "—".into() } else { format!("{} ms", r.ping_ms).into() },
                        ping_ms: r.ping_ms as i32,
                        speed: if r.speed_bps > 0 {
                            panel::fmt_speed(r.speed_bps)
                        } else {
                            panel::fmt_speed(r.test_speed_bps)
                        }.into(),
                        traffic: panel::fmt_bytes(r.traffic_b).into(),
                        active: r.active,
                        testing_ping: r.testing_ping,
                        testing_speed: r.testing_speed,
                    })
                    .collect();
                p.set_rows(slint::ModelRc::new(slint::VecModel::from(slint_rows)));
                p.set_any_testing(any_testing);
                p.set_active_name(active_name.into());
                p.set_auto_mode(auto_mode);
                p.set_pinned_tag(pinned_tag.into());
                p.set_auto_tag(auto_tag.into());
                p.set_progress_kind(snap.progress.0 as i32);
                p.set_progress_done(snap.progress.1 as i32);
                p.set_progress_total(snap.progress.2 as i32);
            }
        }
    });

    win.on_select_server({
        let tx = tx_cmd.clone();
        let pw = win.as_weak();
        let ov = sel_override.clone();
        move |tag| {
            crate::profiler::invalidate();
            let t = tag.to_string();
            *ov.borrow_mut() = Some((Some(t.clone()), std::time::Instant::now()));
            if let Some(p) = pw.upgrade() {
                p.set_pinned_tag(tag.clone());
                p.set_auto_mode(false);
                if let Some(r) = p.get_rows().iter().find(|r| r.tag == tag) {
                    p.set_active_name(r.name.clone());
                }
            }
            let _ = tx.send(worker::Command::Select(Some(t)));
        }
    });
    win.on_toggle_auto({
        let tx = tx_cmd.clone();
        let pw = win.as_weak();
        let ov = sel_override.clone();
        move || {
            crate::profiler::invalidate();
            let Some(p) = pw.upgrade() else { return };
            if p.get_auto_mode() {
                // auto -> manual: freeze the currently effective server as the pin
                if let Some(r) = p.get_rows().iter().find(|r| r.active) {
                    let tag = r.tag.to_string();
                    *ov.borrow_mut() = Some((Some(tag.clone()), std::time::Instant::now()));
                    p.set_pinned_tag(r.tag.clone());
                    p.set_auto_mode(false);
                    let _ = tx.send(worker::Command::Select(Some(tag)));
                }
            } else {
                // manual -> auto
                *ov.borrow_mut() = Some((None, std::time::Instant::now()));
                p.set_pinned_tag("".into());
                p.set_auto_mode(true);
                let _ = tx.send(worker::Command::Select(None));
            }
        }
    });

    rows_timer
}
