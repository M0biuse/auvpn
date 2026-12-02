#![windows_subsystem = "windows"]

slint::include_modules!();

mod autostart;
mod antidpi;
mod antidpi_pipe;
mod antidpi_probe;
mod antidpi_strategies;
mod antidpi_ui;
mod build_info;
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
mod fetch_net;
mod island;
mod panel;
mod parse;
mod profile;
mod profile_ui;
mod popup;
mod profiler;
mod profiler_io;
mod profiler_quick;
mod profiler_steps;
mod scenarios;
mod scan;
mod settings;
mod settings_ui;
mod servers_ui;
mod source;
mod status;
mod tester;
mod tester_speed;
mod theme;
mod win;
mod win_island;
mod whitelist;
mod worker;
#[cfg(test)]
mod snapshots;

use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

fn main() -> anyhow::Result<()> {
    // The product is the release build: a debug binary must not start.
    build_info::refuse_debug_build();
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
    // Visibility flags of the four popups; the toggles share them.
    let popup_open = popup::Open::default();
    let panel_open = popup_open.panel.clone();
    let status_open = popup_open.status.clone();
    let home_open = popup_open.home.clone();
    let settings_open = popup_open.settings.clone();
    let tests = panel::new_tests();
    let prog = panel::new_progress();
    let test_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (tx_test, rx_test) = mpsc::channel::<panel::TestCmd>();
    tester::spawn_tester(rx_test, tests.clone(), prog.clone(), test_stop.clone());
    panel::spawn_poll(tx, panel_open.clone(), tests.clone(), prog.clone());
    // The list that is in use is checked in the background right after the
    // start: the rows of the window fill with the measured pings while the
    // app is already open, and the dead servers leave the list.
    {
        let start_tx = tx_test.clone();
        let source = config::source();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            let _ = start_tx.send(panel::TestCmd::PingList(source));
        });
    }

    // status popup: logs / connections / graph
    let status_win = StatusWindow::new()?;
    let (tx_status, rx_status) = mpsc::channel::<status::StatusSnapshot>();
    status::spawn_poll(tx_status, status_open.clone());
    let _status_timer = status::wire_timer(&status_win, rx_status);


    // home popup: scenario presets
    let home_win = HomeWindow::new()?;

    // settings popup: sectioned editor, explicit Apply
    let settings_win = SettingsWindow::new()?;
    let settings_weak = settings_win.as_weak();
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

    let (tx_cmd, rx_cmd) = mpsc::channel::<worker::Command>();

    let _rows_timer = servers_ui::wire(&servers_win, rx, tx_test.clone(), tx_cmd.clone());

    // Mirror profiler progress into the dock + servers banners (manual rescan).
    // The first-launch scan itself is owned by the island gate below.
    let _profile_timer = profile_ui::wire_timer(&weak, &servers_win.as_weak());
    let worker = worker::spawn(weak.clone(), tests.clone(), rx_cmd);
    // The subscription lists are refreshed in the background while the app
    // starts: the dock spins until the download is applied, so opening the
    // servers window never waits for the network.
    ui.set_updating(true);

    let click_tx = tx_cmd.clone();
    let click_weak = weak.clone();
    let click_stop = test_stop.clone();
    // The four popups of the dock: opening one closes the others.
    let toggles = popup::build(
        weak.clone(),
        servers_win.as_weak(),
        status_win.as_weak(),
        home_win.as_weak(),
        settings_win.as_weak(),
        popup_open.clone(),
    );

    ui.on_dock_clicked(move |index| {
        if matches!(index, 3 | 7) { profiler::cancel(); }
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
            7 => {
                let _ = click_tx.send(worker::Command::Shutdown);
                let _ = slint::quit_event_loop();
            }
            1 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                (toggles.panel)();
            }
            5 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                (toggles.status)();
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
                (toggles.home)();
            }
            4 => {
                if let Some(ui) = click_weak.upgrade() {
                    ui.set_active_index(index);
                }
                (toggles.settings)();
            }
            6 => {
                // the anti-DPI shield opens the settings straight on its tab
                if let Some(st) = settings_weak.upgrade() { antidpi_ui::focus_tab(&st); }
                if let Some(ui) = click_weak.upgrade() { ui.set_active_index(index); }
                (toggles.settings)();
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
            let _ = profiler::spawn(&tests, false);
        }
    });
    // Anti-DPI: a manual re-probe is the only way to replace the chosen
    // strategy. The elevated service owns the probe; the app just asks.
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
                // the anti-DPI state line is only refreshed on its own tab
                if st.get_section() == 10 {
                    settings_ui::refresh_antidpi(&st, st.get_antidpi_enabled());
                }
            }
        });
    }

    // anti-DPI: the dock indicator and the manual re-probe button
    let _antidpi_timer = antidpi_ui::dock_indicator(weak.clone());
    antidpi_ui::wire_settings(&settings_win);
    // The state of the module belongs to the elevated service, and the app
    // only reads it here. A start must never change it: the portable build
    // has its own settings and would switch the module of the installed one
    // off. The user switches the module in the settings, and only then the
    // service is told about it.
    antidpi_ui::watch_service();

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

    // Launch gate: the environment scan runs on EVERY launch — full scan when
    // the machine has never been scanned, quick re-validation otherwise. The
    // dock is revealed only once the scan passes (or is skipped/times out).
    let quick = settings::get().profile.last_scan.is_some();
    let profiler_handle = Some(island::gate_startup_scan(&ui, &weak, &tests, follow, quick));

    slint::run_event_loop()?;
    profiler::cancel();
    let _ = tx_cmd.send(worker::Command::Shutdown);
    let _ = worker.join();
    if let Some(h) = profiler_handle { let _ = h.join(); }
    Ok(())
}
