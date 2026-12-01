//! Anti-DPI UI wiring: the dock indicator, the settings tab state and the
//! manual re-probe button. Split out of main.rs to keep the entry point thin.

use crate::{antidpi, settings};
use slint::ComponentHandle;
use std::time::Duration;

/// Keep the dock indicator in sync with the module state (colour + tooltip).
/// The returned timer must be kept alive by the caller.
pub fn dock_indicator(weak: slint::Weak<crate::MainWindow>) -> slint::Timer {
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(2), move || {
        let Some(ui) = weak.upgrade() else { return };
        let enabled = settings::get().antidpi.enabled;
        let st = antidpi::status(enabled);
        ui.set_antidpi_state(st.phase.indicator());
        ui.set_antidpi_title(format!("Обход DPI · {}", st.phase.label()).into());
    });
    timer
}

/// Watch the service in the background and remember what it reports.
///
/// The pipe is asked outside the UI thread: the app must never wait for the
/// service, not even for a status line. The list of the other capture
/// programs is checked less often: it walks the modules of every process of
/// the machine and must not cost anything on every tick.
pub fn watch_service() {
    std::thread::spawn(|| loop {
        let state = antidpi::service_state();
        antidpi::remember_service_state(state);
        std::thread::sleep(Duration::from_secs(5));
    });
    std::thread::spawn(|| loop {
        let conflicts = antidpi::conflicts();
        antidpi::remember_conflicts(conflicts);
        std::thread::sleep(Duration::from_secs(30));
    });
}

/// The settings tab: a manual re-probe is the only way to replace the chosen
/// strategy. The elevated service owns the probe; the app just asks for it.
/// The request runs in a worker thread — a probe takes minutes and must never
/// freeze the UI.
pub fn wire_settings(win: &crate::SettingsWindow) {
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let weak = win.as_weak();
    win.on_rescan_antidpi(move || {
        let Some(w) = weak.upgrade() else { return };
        if !w.get_antidpi_enabled() || w.get_antidpi_scanning() {
            return;
        }
        w.set_antidpi_scanning(true);
        w.set_antidpi_message("Подбор стратегии…".into());
        antidpi::set_scanning(true);
        let tx = tx.clone();
        std::thread::spawn(move || {
            let answer = match antidpi::request("rescan") {
                Ok(text) => text,
                Err(e) => e.to_string(),
            };
            let _ = tx.send(answer);
        });
    });
    // Installing the service asks the user for administrator rights: the UAC
    // prompt belongs to the desktop, not to the UI thread.
    let (itx, irx) = std::sync::mpsc::channel::<String>();
    let weak = win.as_weak();
    win.on_install_antidpi_service(move || {
        let Some(w) = weak.upgrade() else { return };
        w.set_antidpi_message("Установка службы… подтвердите запрос прав.".into());
        let itx = itx.clone();
        std::thread::spawn(move || {
            let text = match antidpi::install_service() {
                Ok(()) => {
                    // The service is registered: start it right away, the
                    // user asked for a working bypass.
                    let _ = antidpi::start_service();
                    "Служба установлена".to_string()
                }
                Err(e) => e.to_string(),
            };
            let _ = itx.send(text);
        });
    });
    // poll the answer and update the tab
    let weak = win.as_weak();
    let scan_timer = slint::Timer::default();
    scan_timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let Ok(answer) = rx.try_recv() else { return };
        let Some(w) = weak.upgrade() else { return };
        w.set_antidpi_scanning(false);
        antidpi::set_scanning(false);
        // a successful probe replaces the cached selection
        if let Ok(selection) = antidpi::apply_service_answer(&answer) {
            antidpi::clear_error();
            let label = crate::antidpi_strategies::by_id(&selection.strategy)
                .map(|s| s.label)
                .unwrap_or(selection.strategy.as_str());
            w.set_antidpi_message(format!("Стратегия «{}» · {}", label, selection.verdict).into());
            // the service applies the winner right away; it must not block the UI
            let strategy = selection.strategy.clone();
            std::thread::spawn(move || {
                if let Err(e) = antidpi::apply_to_service(&strategy) {
                    antidpi::note_error(&e.to_string());
                }
            });
        } else {
            antidpi::note_error(&answer);
            w.set_antidpi_message(answer.into());
        }
        crate::settings_ui::refresh_antidpi(&w, true);
    });
    // the timer must live as long as the app
    Box::leak(Box::new(scan_timer));
    // The answer of the installation arrives in its own channel
    let weak = win.as_weak();
    let install_timer = slint::Timer::default();
    install_timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let Ok(text) = irx.try_recv() else { return };
        let Some(w) = weak.upgrade() else { return };
        w.set_antidpi_message(text.into());
        crate::settings_ui::refresh_antidpi(&w, w.get_antidpi_enabled());
    });
    // the timer must live as long as the app
    Box::leak(Box::new(install_timer));

    // The protected resolver: the service owns it and the DNS of the adapter.
    // The switch changes the DNS of the whole system, so the request goes to
    // the service in a worker thread and the tab is refreshed when it answers.
    let (dtx, drx) = std::sync::mpsc::channel::<String>();
    let weak = win.as_weak();
    win.on_toggle_antidpi_dns(move || {
        let Some(w) = weak.upgrade() else { return };
        let want = w.get_antidpi_dns_enabled();
        w.set_antidpi_message(
            if want { "Включаю защищённый DNS…".into() } else { "Возвращаю DNS как было…".into() },
        );
        let dtx = dtx.clone();
        std::thread::spawn(move || {
            let text = match antidpi::set_dns_enabled(want) {
                Ok(()) => {
                    if want {
                        "Защищённый DNS включён: адреса берутся по HTTPS".to_string()
                    } else {
                        "DNS возвращён как было".to_string()
                    }
                }
                Err(e) => e.to_string(),
            };
            let _ = dtx.send(text);
        });
    });
    let weak = win.as_weak();
    let dns_timer = slint::Timer::default();
    dns_timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let Ok(text) = drx.try_recv() else { return };
        let Some(w) = weak.upgrade() else { return };
        w.set_antidpi_message(text.into());
        // the switch follows the service: a failed request must not leave the
        // tab in a state the machine is not in
        crate::settings_ui::refresh_antidpi(&w, w.get_antidpi_enabled());
    });
    // the timer must live as long as the app
    Box::leak(Box::new(dns_timer));
}

/// How long a probe can take — shown under the settings tab.
pub fn probe_note() -> String {
    let probe = crate::antidpi_probe::ATTEMPTS;
    let timeout = crate::antidpi_probe::ATTEMPT_TIMEOUT.as_secs();
    let steps = crate::antidpi_probe::plan(true).len();
    let worst = (steps as u64) * (probe as u64) * timeout;
    let stamps = crate::antidpi_strategies::needing_timestamps().count();
    format!(
        "Подбор: {} стратегий × {} попытки по {} с — до {} мин. Стратегий с timestamps: {}.",
        steps,
        probe,
        timeout,
        worst.div_ceil(60),
        stamps
    )
}

/// Open the settings straight on the anti-DPI tab.
pub fn focus_tab(win: &crate::SettingsWindow) {
    win.set_section(10);
}
