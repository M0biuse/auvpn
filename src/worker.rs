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
mod admin_tests {
    use super::*;
    #[test]
    fn selected_lists_save_and_load_isolated() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("auvpn-lists-{}-{}.json", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mut s = settings::Settings::default();
        s.connection.mode = settings::ConnMode::SelectiveApps;
        s.connection.selected_apps = vec![r"C:\Apps\app.exe".into(), r"C:\Программы\tool.exe".into()];
        s.connection.selected_browsers = vec![r"C:\Browsers\chrome.exe".into()];
        std::fs::write(&path, serde_json::to_vec_pretty(&s).unwrap()).unwrap();
        let loaded: settings::Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(loaded, s);
        s.connection.selected_apps.clear();
        std::fs::write(&path, serde_json::to_vec_pretty(&s).unwrap()).unwrap();
        let loaded: settings::Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(loaded.connection.selected_apps.is_empty());
        assert_eq!(loaded.connection.selected_browsers, s.connection.selected_browsers);
    }

    #[test]
    fn update_waits_for_apply_and_propagates_failure() {
        let text = "hy2://test@example.com:443#same\nhy2://test@example.com:443#same";
        let mut applied = false;
        let result = import_and_apply(text, |path| {
            assert!(path.is_file());
            assert_eq!(config::servers().len(), 2);
            applied = true;
            anyhow::bail!("mock apply failed")
        });
        assert!(applied);
        assert_eq!(result.unwrap_err().to_string(), "mock apply failed");
        let result = import_and_apply(text, |_| Ok(())).unwrap();
        assert!(result.contains("2 профилей из 2"));
    }

    #[test]
    fn rejected_import_and_save_failure_do_not_apply() {
        config::set_servers(parse::parse_list("hy2://test@example.com:443"));
        let result = import_and_apply("unknown://hidden", |_| panic!("must not apply"));
        let message = result.unwrap_err().to_string();
        assert!(message.contains("пропущено: 1"));
        assert!(!message.contains("hidden"));
        assert_eq!(config::servers().len(), 1);
        std::fs::create_dir_all(config::data_dir().join("config.json")).unwrap();
        let result = import_and_apply("hy2://test@example.org:443", |_| panic!("must not apply"));
        assert!(result.is_err());
        assert_eq!(config::servers()[0].outbound["server"], "example.com");
    }

    #[test]
    fn auto_update_due_boundaries() {
        assert!(!auto_update_due(false, 60, Duration::from_secs(3600)));
        assert!(!auto_update_due(true, 0, Duration::from_secs(u64::from(u32::MAX) * 60)));
        assert!(!auto_update_due(true, 60, Duration::from_secs(3599)));
        assert!(auto_update_due(true, 60, Duration::from_secs(3600)));
        assert!(auto_update_due(true, 60, Duration::from_secs(3601)));
        assert!(!auto_update_due(true, 1, Duration::from_secs(59)));
        assert!(auto_update_due(true, 1, Duration::from_secs(60)));
        assert!(!auto_update_due(true, 60, Duration::ZERO));
    }

    #[test]
    fn blocks_all_tun_modes_without_uac() {
        use settings::ConnMode::*;
        for mode in [Tun, SelectiveApps, SelectiveBrowsers] {
            assert!(check_admin(mode, false).is_err());
            assert!(check_admin(mode, true).is_ok());
        }
        assert!(check_admin(Proxy, false).is_ok());
        assert!(check_admin(SystemProxy, false).is_ok());
    }
}

/// Pure timer predicate for silent subscription auto-update (0 min = off).
pub fn auto_update_due(auto_update: bool, interval_min: u32, elapsed: Duration) -> bool {
    auto_update && interval_min > 0 && elapsed >= Duration::from_secs(u64::from(interval_min) * 60)
}

/// Commands sent from the UI thread to the core worker.
pub enum Command {
    Toggle,
    Update,
    Select(Option<String>),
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
    fetched: anyhow::Result<String>,
    manual: bool,
) -> bool {
    if !manual { panel::reset_tests(tests); }
    let result = fetched.and_then(|text| import_and_apply(&text, |path| {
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

fn import_and_apply(text: &str, apply: impl FnOnce(&std::path::Path) -> anyhow::Result<()>) -> anyhow::Result<String> {
    settings::validate(&settings::get())?;
    let (list, stats) = parse::parse_list_with_stats(text);
    let message = format!("Импорт: {} профилей из {}; пропущено: {} (неподдерживаемая схема/формат: {}; некорректные или неподдерживаемые параметры: {})",
        list.len(), stats.entries, stats.rejected, stats.unsupported_scheme, stats.rejected - stats.unsupported_scheme);
    anyhow::ensure!(!list.is_empty(), "Нет поддерживаемых записей; {message}; прежний список сохранён");
    let previous = config::servers();
    config::set_servers(list);
    let path = match config::write_config() {
        Ok(path) => path,
        Err(_) => {
            config::set_servers(previous);
            anyhow::bail!("Не удалось сохранить конфиг; прежний список сохранён");
        }
    };
    apply(&path)?;
    Ok(message)
}

/// Apply the persisted manual pin after the core API is up.
/// A pin whose server vanished from the list resets to auto.
fn apply_selection(mgr: &CoreManager) -> anyhow::Result<()> {
    if let Some(tag) = config::selection() {
        if config::servers().iter().any(|s| s.tag == tag) {
            mgr.select(&tag)?;
        } else {
            config::set_selection(None);
            mgr.select("auto")?;
        }
    }
    Ok(())
}

/// Start the core on the current config and apply the persisted pin.
/// Shared by the Connect button and scenario presets. Returns connected.
fn start_tunnel(mgr: &mut CoreManager, weak: &slint::Weak<MainWindow>) -> bool {
    push(weak, |ui| {
        ui.set_busy(true);
        ui.set_error_text("".into());
        ui.set_au_tip("Запуск…".into());
    });
    let result = settings::validate(&settings::get()).and_then(|_| config::write_config()).and_then(|path| {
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

/// Spawn the core worker. Returns its join handle (joined on Shutdown).
pub fn spawn(
    weak: slint::Weak<MainWindow>,
    tests: panel::Tests,
    rx_cmd: mpsc::Receiver<Command>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut mgr = CoreManager::new();
        // Startup assessment uses the cached list. Subscription replacement is
        // explicit, so late downloads cannot overwrite scans or restart a VPN.
        let mut connected = false;
        let mut last_update = std::time::Instant::now();
        loop {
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
                        if let Err(e) = fetch::fetch_list().and_then(|text| import_and_apply(&text, |_| Ok(()))) {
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
                        if let Err(e) = mgr.select(tag.as_deref().unwrap_or("auto")) {
                            push(&weak, move |ui| {
                                ui.set_error_text(format!("выбор сервера: {e}").into());
                            });
                        }
                    }
                }
                Command::Scenario(id) => {
                    if id < 0 {
                        scenarios::set_active(None);
                        config::set_selection(None);
                        if connected && mgr.is_running() {
                            let _ = mgr.select("auto");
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
                }
                Command::Shutdown => {
                    if let Err(e) = mgr.stop() { eprintln!("Worker cleanup: {e}"); }
                    break;
                }
            }
        }
    })
}