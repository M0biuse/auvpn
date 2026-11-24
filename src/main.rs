#![windows_subsystem = "windows"]

slint::include_modules!();

mod autostart;
mod config;
mod control;
mod core;
mod security;
mod guard;
mod guard_cli;
mod core_job;
mod settings_transaction;
mod dock;
mod elevate;
mod fetch;
mod island;
mod panel;
mod parse;
mod profile;
mod profile_ui;
mod profiler;
mod profiler_io;
mod profiler_steps;
mod scenarios;
mod settings;
mod settings_ui;
mod servers_ui;
mod status;
mod tester;
mod theme;
mod win;
mod win_island;
mod worker;

use raw_window_handle::HasWindowHandle;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

/// Extract the Win32 HWND from a Slint window (None before it is shown).
fn hwnd_of(win: &slint::Window) -> Option<win::Hwnd> {
    let wh = win.window_handle();
    let handle = wh.window_handle().ok()?;
    match handle.as_raw() {
        raw_window_handle::RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
        _ => None,
    }
}

fn main() -> anyhow::Result<()> {
    // Recovery CLI runs before any window exists and exits afterwards.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(action) = guard_cli::parse(&args).map_err(|e| anyhow::anyhow!(e))? {
        return guard_cli::run(action);
    }
    // Control client: queue a command for the running instance (AUVPN_CONTROL=1).
    if let Some(pos) = args.iter().position(|a| a == "--ctl") {
        let cmd = args.get(pos + 1).ok_or_else(|| anyhow::anyhow!("--ctl requires a command"))?;
        control::queue(cmd)?;
        println!("AUVPN control: queued '{cmd}'");
        return Ok(());
    }
    settings::init();
    let _ = autostart::sync(settings::get().general.autostart);
    config::init();
    let ui = MainWindow::new()?;
    let weak = ui.as_weak();
    let servers_win = ServerWindow::new()?;
    servers_win.set_pinned_tag(config::selection().unwrap_or_default().into());
    let (tx, rx) = mpsc::channel::<panel::Snapshot>();
    let panel_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tests = panel::new_tests();
    let prog = panel::new_progress();
    let test_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (tx_test, rx_test) = mpsc::channel::<panel::TestCmd>();
    tester::spawn_tester(rx_test, tests.clone(), prog.clone(), test_stop.clone());
    panel::spawn_poll(tx, panel_open.clone(), tests.clone(), prog.clone());

    // status popup: logs / connections / graph
    let status_win = StatusWindow::new()?;
    let status_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (tx_status, rx_status) = mpsc::channel::<status::StatusSnapshot>();
    status::spawn_poll(tx_status, status_open.clone());
    let _status_timer = status::wire_timer(&status_win, rx_status);


    // home popup: scenario presets
    let home_win = HomeWindow::new()?;
    let home_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    // settings popup: sectioned editor, explicit Apply
    let settings_win = SettingsWindow::new()?;
    settings_ui::to_ui(&settings_win, &settings::get());
    settings_win.set_elevated(elevate::is_elevated());
    // paint the chosen theme/accent into every window's Theme global
    theme::apply(
        &settings::get(),
        &weak,
        &servers_win.as_weak(),
        &status_win.as_weak(),
        &home_win.as_weak(),
        &settings_win.as_weak(),
    );
    let settings_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    let (tx_cmd, rx_cmd) = mpsc::channel::<worker::Command>();

    let _rows_timer = servers_ui::wire(&servers_win, rx, tx_test.clone(), tx_cmd.clone());

    // Mirror profiler progress into the dock + servers banners (manual rescan).
    // The first-launch scan itself is owned by the island gate below.
    let _profile_timer = profile_ui::wire_timer(&weak, &servers_win.as_weak());
    let worker = worker::spawn(weak.clone(), tests.clone(), rx_cmd);

    let click_tx = tx_cmd.clone();
    let click_weak = weak.clone();
    let click_stop = test_stop.clone();
    let toggle_panel = {
        let pw = servers_win.as_weak();
        let mw = weak.clone();
        let open = panel_open.clone();
        let sw = status_win.as_weak();
        let sopen = status_open.clone();
        let hw = home_win.as_weak();
        let hopen = home_open.clone();
        let setw = settings_win.as_weak();
        let setopen = settings_open.clone();
        move || {
            if open.load(Ordering::Relaxed) {
                if let Some(p) = pw.upgrade() {
                    let _ = p.hide();
                }
                open.store(false, Ordering::Relaxed);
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
                open.store(true, Ordering::Relaxed);
            }
        }
    };
    let toggle_status = {
        let sw = status_win.as_weak();
        let mw = weak.clone();
        let sopen = status_open.clone();
        let pw = servers_win.as_weak();
        let open = panel_open.clone();
        let hw = home_win.as_weak();
        let hopen = home_open.clone();
        let setw = settings_win.as_weak();
        let setopen = settings_open.clone();
        move || {
            if sopen.load(Ordering::Relaxed) {
                if let Some(s) = sw.upgrade() {
                    let _ = s.hide();
                }
                sopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(s)) = (mw.upgrade(), sw.upgrade()) {
                if open.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open.store(false, Ordering::Relaxed);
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
        let hw = home_win.as_weak();
        let mw = weak.clone();
        let hopen = home_open.clone();
        let pw = servers_win.as_weak();
        let open = panel_open.clone();
        let sw = status_win.as_weak();
        let sopen = status_open.clone();
        let setw = settings_win.as_weak();
        let setopen = settings_open.clone();
        move || {
            if hopen.load(Ordering::Relaxed) {
                if let Some(h) = hw.upgrade() {
                    let _ = h.hide();
                }
                hopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(h)) = (mw.upgrade(), hw.upgrade()) {
                if open.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open.store(false, Ordering::Relaxed);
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
        let stw = settings_win.as_weak();
        let mw = weak.clone();
        let stopen = settings_open.clone();
        let pw = servers_win.as_weak();
        let open = panel_open.clone();
        let sw = status_win.as_weak();
        let sopen = status_open.clone();
        let hw = home_win.as_weak();
        let hopen = home_open.clone();
        move || {
            if stopen.load(Ordering::Relaxed) {
                if let Some(st) = stw.upgrade() {
                    let _ = st.hide();
                }
                stopen.store(false, Ordering::Relaxed);
            } else if let (Some(m), Some(st)) = (mw.upgrade(), stw.upgrade()) {
                if open.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        let _ = p.hide();
                    }
                    open.store(false, Ordering::Relaxed);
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
    ui.on_dock_clicked(move |index| {
        if matches!(index, 3 | 6) { profiler::cancel(); }
        if index == 2 { profiler::invalidate(); }
        match index {
            3 => {
                // connecting takes priority over any running manual test
                click_stop.store(true, Ordering::Relaxed);
                if click_tx.send(worker::Command::Toggle).is_err() {
                    if let Some(ui) = click_weak.upgrade() {
                        ui.set_busy(false);
                        ui.set_error_text("Подключение недоступно: worker завершён".into());
                    }
                }
            }
            6 => {
                let _ = click_tx.send(worker::Command::Shutdown);
                let _ = slint::quit_event_loop();
            }
            1 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                toggle_panel();
            }
            5 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                toggle_status();
            }
            2 => {
                if let Some(ui) = click_weak.upgrade() {
                    if ui.get_updating() || ui.get_busy() { return; }
                    ui.set_active_index(index);
                    ui.set_busy(true);
                    ui.set_updating(true);
                    ui.set_update_result(0);
                    ui.set_error_text("".into());
                    click_stop.store(true, Ordering::Relaxed);
                    if click_tx.send(worker::Command::Update).is_err() {
                        ui.set_busy(false);
                        ui.set_updating(false);
                        ui.set_update_result(2);
                        ui.set_error_text("Обновление недоступно: worker завершён".into());
                    }
                }
            }
            0 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                toggle_home();
            }
            4 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                toggle_settings();
            }
            _ => {}
        }
    });

    home_win.on_apply_scenario({
        let tx = tx_cmd.clone();
        let stop = test_stop.clone();
        move |id| {
            profiler::cancel();
            stop.store(true, Ordering::Relaxed);
            let _ = tx.send(worker::Command::Scenario(id));
        }
    });
    home_win.on_reset_scenario({
        let tx = tx_cmd.clone();
        move || { profiler::cancel(); let _ = tx.send(worker::Command::Scenario(-1)); }
    });

    // home popup state: scenario pin + connection, refreshed while open
    let home_timer = slint::Timer::default();
    {
        let hw = home_win.as_weak();
        let mw = weak.clone();
        let hopen = home_open.clone();
        home_timer.start(slint::TimerMode::Repeated, Duration::from_millis(400), move || {
            if !hopen.load(Ordering::Relaxed) {
                return;
            }
            if let (Some(h), Some(m)) = (hw.upgrade(), mw.upgrade()) {
                let sel = config::selection();
                let act = scenarios::active().unwrap_or(-1);
                let name = sel.clone().map(|t| scenarios::server_label(&t)).unwrap_or_default();
                h.set_active_scenario(act);
                h.set_connected(m.get_connected());
                h.set_auto_mode(sel.is_none());
                h.set_server_name(name.into());
            }
        });
    }

    // settings: explicit Apply collects the editor into a model and sends it
    // to the worker, which persists it and restarts the core only if needed.
    settings_win.on_apply_settings({
        let tx = tx_cmd.clone();
        let stw = settings_win.as_weak();
        let mw = weak.clone();
        let pw = servers_win.as_weak();
        let sw = status_win.as_weak();
        let hw = home_win.as_weak();
        move || {
            if let Some(st) = stw.upgrade() {
                profiler::invalidate();
                let s = settings_ui::from_ui(&st);
                // apply theme/accent immediately (AppOnly, no core restart)
                theme::apply(&s, &mw, &pw, &sw, &hw, &stw);
                let _ = tx.send(worker::Command::ApplySettings(s));
            }
        }
    });
    // TUN needs admin: relaunch elevated via UAC and exit this instance
    settings_win.on_restart_elevated(|| {
        elevate::restart_elevated();
    });
    // Diagnostics: manual environment rescan; ignored while one is running.
    settings_win.on_rescan({
        let tests = tests.clone();
        move || {
            if profiler::snapshot().running {
                return;
            }
            let _ = profiler::spawn(&tests);
        }
    });
    let settings_timer = slint::Timer::default();
    {
        let stw = settings_win.as_weak();
        let mw = weak.clone();
        let stopen = settings_open.clone();
        settings_timer.start(slint::TimerMode::Repeated, Duration::from_millis(400), move || {
            if !stopen.load(Ordering::Relaxed) {
                return;
            }
            if let (Some(st), Some(m)) = (stw.upgrade(), mw.upgrade()) {
                st.set_connected(m.get_connected());
                st.set_elevated(elevate::is_elevated());
                settings_ui::refresh_profile(&st);
            }
        });
    }

    // popups follow the bar while dragging
    let follow = {
        let pw = servers_win.as_weak();
        let sw = status_win.as_weak();
        let hw = home_win.as_weak();
        let stw = settings_win.as_weak();
        let mw = weak.clone();
        let open = panel_open.clone();
        let sopen = status_open.clone();
        let hopen = home_open.clone();
        let stopen = settings_open.clone();
        move || {
            if let Some(m) = mw.upgrade() {
                if open.load(Ordering::Relaxed) {
                    if let Some(p) = pw.upgrade() {
                        panel::place(&m, &p);
                    }
                }
                if sopen.load(Ordering::Relaxed) {
                    if let Some(s) = sw.upgrade() {
                        status::place(&m, &s);
                    }
                }
                if hopen.load(Ordering::Relaxed) {
                    if let Some(h) = hw.upgrade() {
                        scenarios::place(&m, &h);
                    }
                }
                if stopen.load(Ordering::Relaxed) {
                    if let Some(st) = stw.upgrade() {
                        settings::place(&m, &st);
                    }
                }
            }
        }
    };

    // First-launch gate: when the machine has never been scanned, show the
    // Status Island and reveal the dock only once the environment scan passes.
    // Otherwise (already scanned) keep the old behaviour: dock immediately.
    let should_scan = settings::get().profile.last_scan.is_none();
    let profiler_handle = if should_scan {
        Some(island::gate_first_scan(&ui, &weak, &tests, follow))
    } else {
        dock::wire(&ui, follow);
        ui.show()?;
        None
    };

    slint::run_event_loop()?;
    profiler::cancel();
    let _ = tx_cmd.send(worker::Command::Shutdown);
    let _ = worker.join();
    if let Some(h) = profiler_handle { let _ = h.join(); }
    Ok(())
}
