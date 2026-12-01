//! Anti-DPI module: state, the cached selection and the client of the
//! elevated helper service.
//!
//! WinDivert needs Administrator, the app does not have to be elevated: the
//! helper service owns `winws2.exe` and the app talks to it over a named
//! pipe. The service itself is built in a later stage; until it exists the
//! client simply reports that the service is missing.

use crate::antidpi_strategies;
use auvpn_antidpi::protocol::{Answer, State};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Named pipe of the elevated helper service.
pub const SERVICE_PIPE: &str = auvpn_antidpi::protocol::SERVICE_PIPE;

/// A probe is running right now (the UI drives it, the service answers).
static SCANNING: AtomicBool = AtomicBool::new(false);
/// The last error the service reported, shown until the next successful run.
static LAST_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Mark the module as probing. The dock indicator turns yellow meanwhile.
pub fn set_scanning(value: bool) {
    SCANNING.store(value, Ordering::Relaxed);
}

/// Is a probe running right now?
pub fn scanning() -> bool {
    SCANNING.load(Ordering::Relaxed)
}

/// Remember the last service error (shown in the UI and in the dock).
pub fn note_error(message: &str) {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = Some(message.to_string());
    }
}

/// Forget the last service error.
pub fn clear_error() {
    if let Ok(mut slot) = LAST_ERROR.lock() {
        *slot = None;
    }
}

/// Phase of the module — what the dock, the island and the status window show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Switched off in the settings.
    Off,
    /// Enabled, but the helper service is not running.
    ServiceMissing,
    /// Enabled, the service is there, no strategy selected yet.
    Idle,
    /// A probe is running right now.
    Selecting,
    /// A strategy is selected and applied.
    Active,
    /// The service reported a failure.
    Failed,
}

impl Phase {
    /// Text label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            Phase::Off => "Выключено",
            Phase::ServiceMissing => "Служба не запущена",
            Phase::Idle => "Стратегия не выбрана",
            Phase::Selecting => "Идёт подбор",
            Phase::Active => "Работает",
            Phase::Failed => "Ошибка",
        }
    }

    /// Dock indicator colour code: 1 grey, 2 yellow, 3 green, 4 red.
    pub fn indicator(self) -> i32 {
        match self {
            Phase::Off | Phase::Idle => 1,
            Phase::Selecting => 2,
            Phase::Active => 3,
            // the module is on but the service is not there: that is a failure
            // to work, not a neutral state
            Phase::ServiceMissing | Phase::Failed => 4,
        }
    }
}

/// The cached selection — the result of the one-time probe. It is sticky:
/// the strategy is reused on every start and only a manual rescan replaces it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Selection {
    /// Strategy id from the catalogue.
    pub strategy: String,
    /// Verdict label: PASS / UNSTABLE / FAIL.
    pub verdict: String,
    /// Latency of the successful attempt, milliseconds.
    pub latency_ms: u64,
    /// Unix ms of the selection.
    pub selected_at: u64,
}

/// Everything the UI needs to show the anti-DPI state.
#[derive(Clone, Debug)]
pub struct Status {
    /// Current phase.
    pub phase: Phase,
    /// One line for the island and the dock tooltip.
    pub headline: String,
    /// Detailed line: strategy, verdict, latency, time of selection.
    pub detail: String,
    /// Error text, empty when there is none.
    pub message: String,
    /// Advisory text: another capture program works on the machine.
    pub warning: String,
    /// The DNS bypass is switched on.
    pub dns_enabled: bool,
}

impl Status {
    fn new(phase: Phase, headline: &str, detail: &str, message: &str) -> Self {
        Self {
            phase,
            headline: headline.into(),
            detail: detail.into(),
            message: message.into(),
            warning: String::new(),
            dns_enabled: false,
        }
    }

    /// Add the advisory text.
    fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warning = warning.into();
        self
    }
}

fn cache_path() -> PathBuf {
    crate::config::data_dir().join("antidpi.json")
}

/// Read the cached selection.
pub fn load() -> Option<Selection> {
    let text = std::fs::read_to_string(cache_path()).ok()?;
    serde_json::from_str(&text).ok()
}

/// Store the selection. The write is atomic: a half-written file would lose
/// the chosen strategy and trigger an unnecessary re-probe.
pub fn save(selection: &Selection) -> anyhow::Result<()> {
    let path = cache_path();
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(selection)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Forget the cached selection (the module falls back to "not selected").
#[allow(dead_code)] // the helper service calls it when a strategy leaves the catalogue
pub fn clear() {
    let _ = std::fs::remove_file(cache_path());
}

/// Unix milliseconds, used to stamp a selection.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Compose the state shown in the UI.
pub fn status(enabled: bool) -> Status {
    status_with(enabled, service_present())
}

/// Compose the state shown in the UI, with the answer about the service
/// given by the caller. The tests must not depend on what runs on the
/// machine they run on.
pub fn status_with(enabled: bool, present: bool) -> Status {
    let status = status_base(enabled, present);
    if !enabled {
        return status;
    }
    let conflicts = last_conflicts();
    if conflicts.is_empty() {
        return status;
    }
    let names: Vec<String> = conflicts
        .iter()
        .map(|entry| entry.split(':').next().unwrap_or(entry).to_string())
        .collect();
    status.with_warning(format!(
        "Другой обход DPI уже работает: {}. Два перехвата ломают TLS — отключите чужую программу.",
        names.join(", ")
    ))
}

/// The state of the module, without the advisory text.
fn status_base(enabled: bool, present: bool) -> Status {
    // The DNS bypass belongs to the service: it is the one that owns the
    // resolver and the DNS of the adapter.
    let dns_enabled = last_service_state().map(|state| state.dns_enabled).unwrap_or(false);
    let mut status = status_detail(enabled, present);
    status.dns_enabled = dns_enabled;
    status
}

/// The phase, the headline and the detail of the module.
fn status_detail(enabled: bool, present: bool) -> Status {
    if !enabled {
        return Status::new(Phase::Off, "Обход DPI выключен", "", "");
    }
    let selection = load();
    let strategy = selection
        .as_ref()
        .and_then(|s| antidpi_strategies::by_id(&s.strategy));
    let detail = match (selection.as_ref(), strategy) {
        (Some(sel), Some(st)) => {
            let latency = if sel.latency_ms > 0 { format!(" · {} мс", sel.latency_ms) } else { String::new() };
            format!("{} · {}{}", st.label, sel.verdict, latency)
        }
        (Some(sel), None) => format!("Стратегия «{}» больше не в каталоге", sel.strategy),
        (None, _) => "Подбор ещё не выполнялся".into(),
    };
    if !present {
        return Status::new(
            Phase::ServiceMissing,
            "Служба обхода не запущена",
            &detail,
            "Служба AUVPN Anti-DPI не установлена или не запущена. Установите её от администратора: auvpn-antidpi-service.exe install",
        );
    }
    if scanning() {
        return Status::new(Phase::Selecting, "Идёт подбор стратегии", &detail, "");
    }
    let error = LAST_ERROR.lock().ok().and_then(|slot| slot.clone());
    if let Some(message) = error {
        return Status::new(Phase::Failed, "Подбор не удался", &detail, &message);
    }
    // The service answers, but the bypass itself is not running: without it
    // the module does nothing, so the state must say so.
    if let Some(state) = last_service_state() {
        if !state.running {
            return Status::new(
                Phase::Failed,
                "Обход DPI не запущен",
                &detail,
                "Служба отвечает, но процесс обхода не работает. Проверьте установку zapret2.",
            );
        }
    }
    match selection {
        Some(_) => Status::new(Phase::Active, "Обход DPI работает", &detail, ""),
        None => Status::new(Phase::Idle, "Обход DPI включён", &detail, ""),
    }
}

/// One-line summary for the island and the dock tooltip.
pub fn summary_line(enabled: bool) -> String {
    if !enabled {
        return "Обход DPI: выключен".into();
    }
    let Some(sel) = load() else {
        return "Обход DPI: стратегия не выбрана".into();
    };
    let label = antidpi_strategies::by_id(&sel.strategy)
        .map(|s| s.label)
        .unwrap_or("неизвестная стратегия");
    format!("Обход DPI: {} · {}", label, sel.verdict)
}

/// Parse the service's answer to a re-probe and store the selection.
/// The service answers with `strategy=<id> verdict=<PASS|UNSTABLE> latency=<ms>`
/// or with `error=<code>` when the probe could not run.
pub fn apply_service_answer(answer: &str) -> anyhow::Result<Selection> {
    match Answer::parse(answer) {
        Answer::Selected { strategy, verdict, latency_ms } => {
            anyhow::ensure!(
                antidpi_strategies::by_id(&strategy).is_some(),
                "служба вернула неизвестную стратегию"
            );
            let selection = Selection {
                strategy,
                verdict,
                latency_ms,
                selected_at: now_ms(),
            };
            save(&selection)?;
            Ok(selection)
        }
        Answer::Error(code) => Err(anyhow::anyhow!(auvpn_antidpi::protocol::error_text(&code))),
        _ => Err(anyhow::anyhow!("Служба вернула неожиданный ответ")),
    }
}

/// Ask the service to keep the bypass applied, or to stop it. The app never
/// touches `winws2.exe` itself — the elevated service owns the process.
pub fn set_service_enabled(enabled: bool) -> anyhow::Result<()> {
    let answer = request(if enabled { "enable" } else { "disable" })?;
    match Answer::parse(&answer) {
        Answer::Ok | Answer::State(_) => Ok(()),
        Answer::Error(code) => Err(anyhow::anyhow!(auvpn_antidpi::protocol::error_text(&code))),
        _ => Err(anyhow::anyhow!("Служба вернула неожиданный ответ")),
    }
}

/// Ask the service to apply a strategy from the catalogue right now.
pub fn apply_to_service(strategy: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        antidpi_strategies::by_id(strategy).is_some(),
        "неизвестная стратегия"
    );
    let answer = request(&format!("apply strategy={strategy}"))?;
    match Answer::parse(&answer) {
        Answer::Ok | Answer::State(_) => Ok(()),
        Answer::Error(code) => Err(anyhow::anyhow!(auvpn_antidpi::protocol::error_text(&code))),
        _ => Err(anyhow::anyhow!("Служба вернула неожиданный ответ")),
    }
}

/// Ask the service to switch the DNS bypass on or off.
///
/// The service owns the resolver and the DNS of the adapter: the app only
/// asks. The switch belongs to the whole system, so the service keeps the
/// original addresses and gives them back.
pub fn set_dns_enabled(enabled: bool) -> anyhow::Result<()> {
    let answer = request(if enabled { "dns on" } else { "dns off" })?;
    match Answer::parse(&answer) {
        Answer::Ok | Answer::State(_) => Ok(()),
        Answer::Error(code) => Err(anyhow::anyhow!(auvpn_antidpi::protocol::error_text(&code))),
        _ => Err(anyhow::anyhow!("Служба вернула неожиданный ответ")),
    }
}

/// What the service reports about itself, if it answers at all.
pub fn service_state() -> Option<State> {
    let answer = request("status").ok()?;
    match Answer::parse(&answer) {
        Answer::State(state) => Some(state),
        _ => None,
    }
}

/// The last state the service reported. It is refreshed in the background, so
/// the UI never waits for the pipe.
static SERVICE_STATE: std::sync::Mutex<Option<State>> = std::sync::Mutex::new(None);

/// Remember the state the service reported.
pub fn remember_service_state(state: Option<State>) {
    if let Ok(mut slot) = SERVICE_STATE.lock() {
        *slot = state;
    }
}

/// The last known state of the service.
pub fn last_service_state() -> Option<State> {
    SERVICE_STATE.lock().ok().and_then(|slot| slot.clone())
}

/// Bring the service in line with the settings and the cached selection.
///
/// The module is switched on and the cached strategy is applied — the bypass
/// survives an app restart that way. Errors are ignored on purpose: the
/// service may simply not be installed, and the UI shows that state.
pub fn sync_service(enabled: bool) {
    if !enabled {
        let _ = set_service_enabled(false);
        return;
    }
    if set_service_enabled(true).is_err() {
        return;
    }
    if let Some(selection) = load() {
        let _ = apply_to_service(&selection.strategy);
    }
}

/// Make sure the bypass is running before the tunnel starts.
///
/// The tunnel is the first thing that needs the bypass: the DPI of the
/// provider blocks the very connection to the server, and without the desync
/// of the ClientHello the tunnel never comes up. The bypass must therefore
/// be applied *before* the core is started, not after.
pub fn prepare_tunnel() -> anyhow::Result<()> {
    prepare_tunnel_with(crate::settings::get().antidpi.enabled, load())
}

/// The same, with the decision given by the caller.
///
/// The tests must not depend on the settings of the machine they run on.
fn prepare_tunnel_with(enabled: bool, selection: Option<Selection>) -> anyhow::Result<()> {
    if !enabled {
        return Ok(());
    }
    let Some(selection) = selection else {
        anyhow::bail!("стратегия обхода не выбрана — выполните подбор в Настройках");
    };
    // The service has to be there: the request fails when it is not.
    set_service_enabled(true)?;
    apply_to_service(&selection.strategy)?;
    match service_state() {
        Some(state) if state.running => Ok(()),
        Some(_) => anyhow::bail!("процесс обхода не запущен — проверьте службу AUVPN Anti-DPI"),
        None => anyhow::bail!("служба AUVPN Anti-DPI не ответила"),
    }
}

/// The programs that capture the traffic besides the bypass.
///
/// The answer is cached: the check walks the modules of every process of
/// the machine and must not run on every frame of the interface.
pub fn conflicts() -> Vec<String> {
    match request("conflicts") {
        Ok(line) => match Answer::parse(&line) {
            Answer::Conflicts(list) => list,
            _ => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

/// The last conflict list the service reported.
static CONFLICTS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Remember the conflict list the service reported.
pub fn remember_conflicts(list: Vec<String>) {
    if let Ok(mut slot) = CONFLICTS.lock() {
        *slot = list;
    }
}

/// The known conflicts, as the interface shows them.
pub fn last_conflicts() -> Vec<String> {
    CONFLICTS.lock().ok().map(|slot| slot.clone()).unwrap_or_default()
}

/// The path of the elevated helper service next to the app.
fn service_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("auvpn-antidpi-service.exe");
    candidate.is_file().then_some(candidate)
}

/// Install the helper service in the service manager.
///
/// The service runs as LocalSystem: it needs administrator rights, so the
/// user confirms the UAC prompt. The app never installs it on its own.
pub fn install_service() -> anyhow::Result<()> {
    let exe = service_exe().ok_or_else(|| {
        anyhow::anyhow!("служба не найдена: нет auvpn-antidpi-service.exe рядом с приложением")
    })?;
    crate::elevate::run_elevated(&exe.to_string_lossy(), "install")
        .then_some(())
        .ok_or_else(|| anyhow::anyhow!("установка службы отменена или не удалась"))
}

/// Start the installed helper service.
pub fn start_service() -> anyhow::Result<()> {
    let exe = service_exe().ok_or_else(|| {
        anyhow::anyhow!("служба не найдена: нет auvpn-antidpi-service.exe рядом с приложением")
    })?;
    crate::elevate::run_elevated(&exe.to_string_lossy(), "start")
        .then_some(())
        .ok_or_else(|| anyhow::anyhow!("запуск службы отменен или не удался"))
}

/// Is the elevated helper service reachable?
pub fn service_present() -> bool {
    crate::antidpi_pipe::connect(SERVICE_PIPE).is_some()
}

/// Send a command to the service and read its one-line answer.
pub fn request(command: &str) -> anyhow::Result<String> {
    request_on(SERVICE_PIPE, command)
}

/// Send a command to a named pipe of the service. The pipe name is a
/// parameter so that the tests can address a pipe that is not there.
pub fn request_on(pipe_name: &str, command: &str) -> anyhow::Result<String> {
    crate::antidpi_pipe::send(pipe_name, command)
}

#[cfg(test)]
#[path = "antidpi_tests.rs"]
mod tests;

