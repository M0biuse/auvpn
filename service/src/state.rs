//! The state of the anti-DPI module inside the service.
//!
//! The service owns the state: the app only asks for it and asks for changes.
//! The file lives in ProgramData, so it survives reboots and is not shared
//! with the unprivileged account of the app.

use auvpn_antidpi::protocol::State;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

/// Where the service keeps its state.
fn state_path() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("AUVPN").join("antidpi-service.json")
}

/// What is persisted between restarts of the service.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Inner {
    /// The module is switched on.
    enabled: bool,
    /// The applied strategy id.
    strategy: Option<String>,
    /// The verdict of the last probe.
    verdict: Option<String>,
    /// The latency of the successful attempt, milliseconds.
    latency_ms: u64,
    /// The directory with `winws2.exe`.
    bundle: Option<String>,
    /// The bypass process is running.
    running: bool,
    /// The DNS bypass is switched on.
    dns_enabled: bool,
    /// The DNS servers of the adapter before the switch.
    dns_servers: Option<Vec<String>>,
    /// The index of the adapter the switch was made on.
    dns_index: Option<u32>,
}

/// The state of the module, shared between the pipe thread and the scanner.
pub struct ServiceState {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl ServiceState {
    /// Load the saved state, or the defaults when there is none.
    pub fn load() -> Self {
        Self::load_from(state_path())
    }

    /// Load the state from a given file — the tests use their own path.
    pub fn load_from(path: PathBuf) -> Self {
        let inner = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        ServiceState { path, inner: Mutex::new(inner) }
    }

    /// The state as the app sees it.
    pub fn snapshot(&self) -> State {
        let inner = self.lock();
        State {
            strategy: inner.strategy.clone(),
            verdict: inner.verdict.clone(),
            latency_ms: inner.latency_ms,
            running: inner.running,
            enabled: inner.enabled,
            dns_enabled: inner.dns_enabled,
        }
    }

    /// Switch the module on or off.
    pub fn set_enabled(&self, enabled: bool) {
        let mut inner = self.lock();
        inner.enabled = enabled;
        if !enabled {
            inner.running = false;
        }
        self.save(&inner);
    }

    /// Is the module switched on?
    pub fn enabled(&self) -> bool {
        self.lock().enabled
    }

    /// Remember the strategy the probe chose.
    pub fn set_selection(&self, strategy: &str, verdict: &str, latency_ms: u64) {
        let mut inner = self.lock();
        inner.strategy = Some(strategy.to_string());
        inner.verdict = Some(verdict.to_string());
        inner.latency_ms = latency_ms;
        self.save(&inner);
    }

    /// The applied strategy id, if any.
    pub fn strategy(&self) -> Option<String> {
        self.lock().strategy.clone()
    }

    /// Remember whether the bypass process is running.
    pub fn set_running(&self, running: bool) {
        let mut inner = self.lock();
        inner.running = running;
        self.save(&inner);
    }

    /// The directory with `winws2.exe`, if the app pointed the service at one.
    pub fn bundle(&self) -> Option<PathBuf> {
        self.lock().bundle.as_ref().map(PathBuf::from)
    }

    /// Point the service at a zapret bundle.
    pub fn set_bundle(&self, path: PathBuf) {
        let mut inner = self.lock();
        inner.bundle = Some(path.to_string_lossy().into_owned());
        self.save(&inner);
    }

    /// Switch the DNS bypass on or off.
    pub fn set_dns_enabled(&self, enabled: bool) {
        let mut inner = self.lock();
        inner.dns_enabled = enabled;
        if !enabled {
            inner.dns_servers = None;
            inner.dns_index = None;
        }
        self.save(&inner);
    }

    /// Is the DNS bypass switched on?
    pub fn dns_enabled(&self) -> bool {
        self.lock().dns_enabled
    }

    /// Remember the DNS servers of the adapter before the switch.
    pub fn set_dns_adapter(&self, index: u32, servers: Vec<String>) {
        let mut inner = self.lock();
        inner.dns_index = Some(index);
        inner.dns_servers = Some(servers);
        self.save(&inner);
    }

    /// The adapter the switch was made on: its index and its own servers.
    pub fn dns_adapter(&self) -> Option<(u32, Vec<String>)> {
        let inner = self.lock();
        let index = inner.dns_index?;
        let servers = inner.dns_servers.clone().unwrap_or_default();
        Some((index, servers))
    }

    /// Take the lock; a poisoned lock must not take the service down.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Write the state file. A failure is not fatal: the service keeps
    /// working, the selection is just not remembered across a reboot.
    fn save(&self, inner: &Inner) {
        let path = &self.path;
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let Ok(text) = serde_json::to_vec_pretty(inner) else { return };
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_through_json() {
        let inner = Inner {
            enabled: true,
            strategy: Some("fake_multisplit".into()),
            verdict: Some("PASS".into()),
            latency_ms: 420,
            bundle: Some(r"C:\zapret2".into()),
            running: true,
            dns_enabled: false,
            dns_servers: None,
            dns_index: None,
        };
        let json = serde_json::to_string(&inner).unwrap();
        let back: Inner = serde_json::from_str(&json).unwrap();
        assert_eq!(back.enabled, true);
        assert_eq!(back.strategy.as_deref(), Some("fake_multisplit"));
        assert_eq!(back.latency_ms, 420);
        assert!(back.running);
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let state = ServiceState::load_from(std::env::temp_dir().join("auvpn-svc-missing.json"));
        let snapshot = state.snapshot();
        assert!(!snapshot.enabled);
        assert!(snapshot.strategy.is_none());
        assert!(!snapshot.running);
    }

    #[test]
    fn the_state_is_written_and_read_back() {
        let path = std::env::temp_dir().join(format!("auvpn-svc-state-{}.json", std::process::id()));
        let state = ServiceState::load_from(path.clone());
        state.set_enabled(true);
        state.set_selection("fake_multisplit", "PASS", 420);
        let back = ServiceState::load_from(path.clone());
        let snapshot = back.snapshot();
        assert!(snapshot.enabled);
        assert_eq!(snapshot.strategy.as_deref(), Some("fake_multisplit"));
        assert_eq!(snapshot.latency_ms, 420);
        let _ = std::fs::remove_file(&path);
    }
}
