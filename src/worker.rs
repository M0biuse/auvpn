//! Core-control worker: owns the sing-box CoreManager and answers UI commands
//! (connect / update / select / scenario / apply-settings) off the UI thread.
//! Extracted from main.rs so the entry point stays thin (<= 500 lines rule).

use crate::core::CoreManager;
use crate::{config, fetch, panel, parse, scenarios, settings, MainWindow};
use std::sync::mpsc;
use std::time::Duration;

fn check_admin(mode: settings::ConnMode, elevated: bool) -> anyhow::Result<()> {
    anyhow::ensure!(!mode.needs_tun() || elevated,
        "Для TUN нужны права администратора. Откройте Настройки → Подключение и нажмите «Перезапустить от администратора». VPN не запущен.");
    Ok(())
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod admin_tests;

/// Pure timer predicate for silent subscription auto-update (0 min = off).
pub fn auto_update_due(auto_update: bool, interval_min: u32, elapsed: Duration) -> bool {
    auto_update && interval_min > 0 && elapsed >= Duration::from_secs(u64::from(interval_min) * 60)
}

/// Commands sent from the UI thread to the core worker.
pub enum Command {
    Toggle,
    Update,
    Select(Option<String>),
    /// Switch the active list: 0 = VPN (BL), 1 = Белые списки (WL).
    SwitchSource(u8),
    Scenario(i32), // 0..4 apply preset, -1 reset to auto
    ApplySettings(settings::Settings),
    Shutdown,
}

/// Marshal a closure onto the Slint UI thread (worker threads cannot touch UI).
fn push(weak: &slint::Weak<MainWindow>, f: impl FnOnce(MainWindow) + Send + 'static) {
    let weak = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = weak.upgrade() {
            f(ui);
        }
    });
}

/// Parse and save the subscription; finish only after any required core apply.
/// When connected, restart the core on the fresh list. Returns connected state.
fn do_update(
    mgr: &mut CoreManager,
    connected: bool,
    weak: &slint::Weak<MainWindow>,
    tests: &panel::Tests,
    fetched: anyhow::Result<fetch::Lists>,
    manual: bool,
) -> bool {
    if !manual { panel::reset_tests(tests); }
    let result = fetched.and_then(|lists| import_and_apply(&lists, |path| {
        if connected {
            check_admin(settings::get().connection.mode, crate::elevate::is_elevated())?;
            mgr.stop_for_restart().map_err(|_| anyhow::anyhow!("Не удалось остановить ядро для обновления"))?;
            if mgr.start(path).and_then(|_| mgr.wait_api(Duration::from_secs(15))).is_err() {
                let cleanup = mgr.stop_for_restart();
                anyhow::bail!("Не удалось применить конфиг: запуск/API ядра; очистка завершена: {}", cleanup.is_ok());
            }
        }
        if let Some(id) = scenarios::active() {
            if let Some(tag) = scenarios::pick(id, tests) {
                config::set_selection(Some(&tag));
            }
        }
        if connected {
            apply_selection(mgr).map_err(|_| anyhow::anyhow!("Не удалось применить выбор сервера"))?;
        }
        Ok(())
    }));
    let required_core = connected;
    let connected = if connected { mgr.is_running() } else { false };
    let (code, message) = match result {
        Ok(_) if required_core && !connected => (2, "Ядро завершилось до окончания обновления".into()),
        Ok(message) => (1, message),
        Err(e) => (2, e.to_string()),
    };
    push(weak, move |ui| {
        if manual {
            ui.set_busy(false);
            ui.set_updating(false);
            ui.set_update_result(code);
        }
        // A queued manual click owns its loading/error state already.
        if manual || !ui.get_updating() {
            ui.set_error_text(message.into());
        }
        ui.set_connected(connected);
        ui.set_au_tip(if connected { "Отключить" } else { "Подключить" }.into());
    });
    connected
}

fn import_and_apply(
    lists: &fetch::Lists,
    apply: impl FnOnce(&std::path::Path) -> anyhow::Result<()>,
) -> anyhow::Result<String> {
    settings::validate(&settings::get())?;
    let (list, stats) = parse::parse_list_with_stats(&lists.blacklist);
    let wl = parse::parse_whitelist(&lists.whitelist);
    let message = format!("Импорт: {} профилей из {}; белые списки: {}; пропущено: {} (неподдерживаемая схема/формат: {}; некорректные или неподдерживаемые параметры: {})",
        list.len(), stats.entries, wl.len(), stats.rejected, stats.unsupported_scheme, stats.rejected - stats.unsupported_scheme);
    anyhow::ensure!(!list.is_empty(), "Нет поддерживаемых записей; {message}; прежний список сохранён");
    let previous = config::servers();
    let previous_wl = config::whitelist();
    config::set_servers(list);
    // a white list that could not be fetched keeps the previous one
    if !lists.whitelist.is_empty() {
        config::set_whitelist(wl);
    }
    let path = match config::write_config() {
        Ok(path) => path,
        Err(_) => {
            config::set_servers(previous);
            config::set_whitelist(previous_wl);
            anyhow::bail!("Не удалось сохранить конфиг; прежний список сохранён");
        }
    };
    apply(&path)?;
    Ok(message)
}

/// Apply the persisted manual pin after the core API is up.
/// A pin whose server vanished from the list resets to auto.
fn apply_selection(mgr: &CoreManager) -> anyhow::Result<()> {
    match config::selection() {
        Some(tag) => match config::source_of(&tag) {
            Some(src) => {
                config::set_source(src);
                mgr.select(&tag)
            }
            None => {
                config::set_selection(None);
                mgr.select(config::auto_group())
            }
        },
        None => mgr.select(config::auto_group()),
    }
}

/// Start the core on the current config and apply the persisted pin.
/// Shared by the Connect button and scenario presets. Returns connected.
fn start_tunnel(mgr: &mut CoreManager, weak: &slint::Weak<MainWindow>) -> bool {
    push(weak, |ui| {
        ui.set_busy(true);
        ui.set_error_text("".into());
        ui.set_au_tip("Запуск…".into());
    });
    let result = settings::validate(&settings::get())
        // The bypass must be applied before the core starts: the provider
        // blocks the connection to the server itself, and without the desync
        // the tunnel never comes up.
        .and_then(|_| crate::antidpi::prepare_tunnel())
        .and_then(|_| config::write_config())
        .and_then(|path| {
            check_admin(settings::get().connection.mode, crate::elevate::is_elevated())?;
            mgr.start(&path)?;
            let version = mgr.wait_api(Duration::from_secs(15))?;
            apply_selection(mgr)?;
            Ok(version)
        });
    match result {
        Ok(_version) => {
            push(weak, |ui| {
                ui.set_busy(false);
                ui.set_connected(true);
                ui.set_error_text(crate::security::warning().into());
                ui.set_au_tip("Отключить".into());
            });
            true
        }
        Err(e) => {
            let cleanup = mgr.stop_for_restart();
            let msg = format!("{e}; cleanup: {cleanup:?}");
            let _ = std::fs::write(crate::config::data_dir().join("last-error.txt"), &msg);
            push(weak, move |ui| {
                ui.set_busy(false);
                ui.set_au_tip("Подключить".into());
                ui.set_connected(false);
                ui.set_error_text(msg.into());
            });
            false
        }
    }
}

/// Apply a freshly downloaded pair of lists. A running core is left alone —
/// the new list is used the next time the tunnel starts.
fn apply_refreshed(
    lists: &fetch::Lists,
    tests: &panel::Tests,
    weak: &slint::Weak<MainWindow>,
) {
    let bl = parse::parse_list(&lists.blacklist);
    if bl.is_empty() {
        eprintln!("Subscription refresh: the new list is empty, keeping the old one");
        push(weak, |ui| {
            ui.set_updating(false);
            ui.set_update_result(2);
        });
        return;
    }
    let wl = parse::parse_whitelist(&lists.whitelist);
    let old_bl = config::blacklist();
    let old_wl = config::whitelist();
    let old_all: Vec<parse::ParsedServer> =
        old_bl.iter().chain(old_wl.iter()).cloned().collect();
    let new_all: Vec<parse::ParsedServer> = bl.iter().chain(wl.iter()).cloned().collect();
    config::set_servers(bl);
    if !lists.whitelist.is_empty() {
        config::set_whitelist(wl);
    }
    // the manual results and the pin follow their server to the new tag
    panel::remap_tests(tests, &old_all, &new_all);
    if let Some(pin) = config::selection() {
        let moved = config::retag(&old_all, &new_all, &pin);
        config::set_selection(moved.as_deref());
    }
    if config::write_config().is_err() {
        config::set_servers(old_bl);
        config::set_whitelist(old_wl);
        push(weak, |ui| {
            ui.set_updating(false);
            ui.set_update_result(2);
        });
        return;
    }
    push(weak, |ui| {
        ui.set_updating(false);
        ui.set_update_result(1);
    });
}

/// Spawn the core worker. Returns its join handle (joined on Shutdown).
pub fn spawn(
    weak: slint::Weak<MainWindow>,
    tests: panel::Tests,
    rx_cmd: mpsc::Receiver<Command>,
) -> std::thread::JoinHandle<()> {
    // The lists are downloaded while the app starts, so the user never waits
    // for the network: the dock spins until the refresh is applied.
    let (tx_lists, rx_lists) = mpsc::channel::<Result<fetch::Lists, String>>();
    std::thread::spawn(move || {
        let res = fetch::fetch_list_cached().map_err(|e| e.to_string());
        let _ = tx_lists.send(res);
    });
    std::thread::spawn(move || {
        let mut mgr = CoreManager::new();
        // Startup assessment uses the cached list. Subscription replacement is
        // explicit, so late downloads cannot overwrite scans or restart a VPN.
        let mut connected = false;
        let mut last_update = std::time::Instant::now();
        loop {
            // a background list refresh may have finished
            while let Ok(res) = rx_lists.try_recv() {
                match res {
                    Ok(lists) => apply_refreshed(&lists, &tests, &weak),
                    Err(e) => {
                        eprintln!("Subscription refresh: {e}");
                        push(&weak, move |ui| {
                            ui.set_updating(false);
                            ui.set_update_result(2);
                        });
                    }
                }
            }
            let cmd = match rx_cmd.recv_timeout(Duration::from_secs(1)) {
                Ok(c) => Some(c),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let state = mgr.running();
                    if connected && !matches!(state, Ok(true)) {
                        connected = false;
                        let message = match state {
                            Ok(_) => "Ядро завершилось неожиданно; guard сохранён, если был установлен".to_string(),
                            Err(e) => format!("Core lifecycle: {e}"),
                        };
                        push(&weak, move |ui| {
                            ui.set_connected(false);
                            ui.set_au_tip("Подключить".into());
                            ui.set_error_text(message.into());
                        });
                    } else if let Err(e) = state {
                        eprintln!("Core lifecycle: {e}");
                    }
                    crate::control::poll();
                    let sub = settings::get().subscription;
                    if auto_update_due(sub.auto_update, sub.interval_min, last_update.elapsed()) {
                        // Silent refresh: never restart the core or touch UI states.
                        if let Err(e) = fetch::fetch_list().and_then(|lists| import_and_apply(&lists, |_| Ok(()))) {
                            eprintln!("Subscription auto-update: {e}");
                        }
                        last_update = std::time::Instant::now();
                    }
                    None
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if let Err(e) = mgr.stop() { eprintln!("Worker cleanup: {e}"); }
                    break;
                }
            };
            let Some(cmd) = cmd else { continue };
            match cmd {
                Command::Toggle => {
                    if connected {
                        if let Err(e) = mgr.stop() {
                            push(&weak, move |ui| ui.set_error_text(format!("Отключение не завершено: {e}").into()));
                            continue;
                        }
                        connected = false;
                        push(&weak, |ui| {
                            ui.set_connected(false);
                            ui.set_au_tip("Подключить".into());
                        });
                    } else {
                        connected = start_tunnel(&mut mgr, &weak);
                    }
                }
                Command::Update => {
                    last_update = std::time::Instant::now();
                    panel::reset_tests(&tests);
                    let fetched = settings::validate(&settings::get()).and_then(|_| fetch::fetch_list());
                    connected = do_update(&mut mgr, connected, &weak, &tests, fetched, true);
                }
                Command::Select(tag) => {
                    // a manual pin overrides any scenario preset
                    scenarios::set_active(None);
                    config::set_selection(tag.as_deref());
                    if connected && mgr.is_running() {
                        // no pin = automatic mode of the active list
                        let target = tag.unwrap_or_else(|| config::auto_group().to_string());
                        if let Err(e) = mgr.select(&target) {
                            push(&weak, move |ui| {
                                ui.set_error_text(format!("выбор сервера: {e}").into());
                            });
                        }
                    }
                }
                Command::SwitchSource(tab) => {
                    let src = crate::source::Source::from_id(tab);
                    config::set_source(src);
                    // a pin from the other list cannot stay: drop it, the new
                    // list falls back to its own automatic group
                    let pin = config::selection().filter(|t| config::source_of(t) == Some(src));
                    config::set_selection(pin.as_deref());
                    if connected && mgr.is_running() {
                        let target = pin.unwrap_or_else(|| config::auto_group().to_string());
                        if let Err(e) = mgr.select(&target) {
                            let list = src.label();
                            push(&weak, move |ui| {
                                ui.set_error_text(format!("выбор списка {list}: {e}").into());
                            });
                        }
                    }
                }
                Command::Scenario(id) => {
                    if id < 0 {
                        scenarios::set_active(None);
                        config::set_selection(None);
                        if connected && mgr.is_running() {
                            let _ = mgr.select(config::auto_group());
                        }
                    } else if let Some(tag) = scenarios::pick(id, &tests) {
                        scenarios::set_active(Some(id));
                        config::set_selection(Some(&tag));
                        if connected && mgr.is_running() {
                            if let Err(e) = mgr.select(&tag) {
                                push(&weak, move |ui| {
                                    ui.set_error_text(format!("выбор сервера: {e}").into());
                                });
                            }
                        } else if !connected {
                            connected = start_tunnel(&mut mgr, &weak);
                        }
                    } else {
                        push(&weak, |ui| {
                            ui.set_error_text("нет живых серверов — обновите конфиг".into());
                        });
                    }
                }
                Command::ApplySettings(new) => {
                    if connected {
                        if let Err(e) = check_admin(new.connection.mode, crate::elevate::is_elevated()) {
                            push(&weak, move |ui| ui.set_error_text(e.to_string().into()));
                            continue;
                        }
                    }
                    let autostart = new.general.autostart;
                    let antidpi_enabled = new.antidpi.enabled;
                    // The state of the module belongs to the service: the app
                    // may only change it when the user switches it here.
                    let antidpi_before = settings::get().antidpi.enabled;
                    let effect = match crate::settings_transaction::apply(&mut mgr, new, connected) {
                        Ok(state) => { connected = state; settings::Effect::AppOnly },
                        Err(e) => {
                            connected = mgr.is_running();
                            let state = connected;
                            push(&weak, move |ui| {
                                ui.set_connected(state);
                                ui.set_error_text(format!("{e}").into());
                            });
                            continue;
                        }
                    };
                    let _ = effect;
                    if connected { let _ = apply_selection(&mgr); }
                    push(&weak, |ui| ui.set_error_text(crate::security::warning().into()));
                    if let Err(e) = crate::autostart::sync(autostart) {
                        push(&weak, move |ui| ui.set_error_text(format!("Автозапуск: {e}").into()));
                    }
                    // the elevated service must follow the switch of the module
                    if antidpi_enabled != antidpi_before {
                        crate::antidpi::sync_service(antidpi_enabled);
                    }
                }
                Command::Shutdown => {
                    if let Err(e) = mgr.stop() { eprintln!("Worker cleanup: {e}"); }
                    break;
                }
            }
        }
    })
}
