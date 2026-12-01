//! Servers popup wiring: test buttons, live snapshot drain (with an instant
//! selection override), manual-pin / auto-mode handlers and the switcher
//! between the two upstream lists (VPN (BL) and Белые списки (WL)).
//! Extracted from main.rs so the entry point stays thin (<= 500 lines rule).

use crate::{panel, worker, ServerRow, ServerWindow};
use slint::{ComponentHandle, Model};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

/// Rows of one list only: the window shows one list at a time.
fn visible(rows: &[panel::RowData], tab: u8) -> Vec<ServerRow> {
    rows.iter()
        .filter(|r| r.source == tab)
        .map(|r| ServerRow {
            tag: r.tag.clone().into(),
            address: r.address.clone().into(),
            name: r.name.clone().into(),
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
        .collect()
}

/// How many servers each list holds (shown next to the tab captions).
fn counts(rows: &[panel::RowData]) -> (i32, i32) {
    let bl = rows.iter().filter(|r| r.source == 0).count();
    let wl = rows.iter().filter(|r| r.source == 1).count();
    (bl as i32, wl as i32)
}

/// Wire the servers popup. Returns the drain timer (keep it alive in the caller).
pub fn wire(
    win: &ServerWindow,
    rx: mpsc::Receiver<panel::Snapshot>,
    tx_test: mpsc::Sender<panel::TestCmd>,
    tx_cmd: mpsc::Sender<worker::Command>,
) -> slint::Timer {
    // open on the list that was in use last time
    win.set_source_tab(crate::config::source().id() as i32);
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

    let sel_override: Rc<RefCell<Option<(Option<String>, std::time::Instant)>>> =
        Rc::new(RefCell::new(None));
    // last full snapshot: the window filters it by the active tab, so the
    // list can be switched without waiting for the next poll
    let rows_cache: Rc<RefCell<Vec<panel::RowData>>> = Rc::new(RefCell::new(Vec::new()));
    let rows_weak = win.as_weak();
    let rows_timer = slint::Timer::default();
    let drain_override = sel_override.clone();
    let drain_cache = rows_cache.clone();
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
                *drain_cache.borrow_mut() = rows.clone();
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
                let tab = p.get_source_tab() as u8;
                eprintln!("DBG drain: snapshot_rows={} tab={}", rows.len(), tab);
                p.set_rows(slint::ModelRc::new(slint::VecModel::from(visible(&rows, tab))));
                let (bl, wl) = counts(&rows);
                p.set_bl_count(bl);
                p.set_wl_count(wl);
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

    // list switcher: show the other list right away, tell the worker after
    win.on_switch_source({
        let tx = tx_cmd.clone();
        let pw = win.as_weak();
        let cache = rows_cache.clone();
        move |tab| {
            let tab = tab as u8;
            if let Some(p) = pw.upgrade() {
                p.set_source_tab(tab as i32);
                let rows = cache.borrow();
                p.set_rows(slint::ModelRc::new(slint::VecModel::from(visible(&rows, tab))));
            }
            let _ = tx.send(worker::Command::SwitchSource(tab));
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
