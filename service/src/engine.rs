//! The engine of the service: it owns the module state, the bypass process
//! and the answer to every command of the app.

use crate::dnsd::Resolver;
use crate::dnsnet;
use crate::doh::Doh;
use crate::runner::{find_bundle, Bundle, Runner};
use crate::scanner;
use crate::state::ServiceState;
use auvpn_antidpi::protocol::{
    Answer, Command, ERR_BUNDLE_MISSING, ERR_BUSY, ERR_DNS_FAILED, ERR_NOT_ALLOWED, ERR_START_FAILED,
    ERR_UNKNOWN, ERR_UNKNOWN_STRATEGY,
};
use auvpn_antidpi::strategies;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// The state and the process of the module.
pub struct Engine {
    state: ServiceState,
    runner: Runner,
    scanning: AtomicBool,
    /// The service switched the TCP timestamps on and has to give them back.
    timestamps_forced: AtomicBool,
    /// The local DNS resolver, while the DNS bypass is on.
    resolver: Mutex<Option<Resolver>>,
}

impl Engine {
    /// A fresh engine with the saved state.
    pub fn new() -> Self {
        let engine = Engine::with_state(ServiceState::load());
        // The saved state may lie: the bypass process dies with the service.
        // The state is brought back into line with the machine before anyone
        // asks about it.
        engine.reconcile();
        engine
    }

    /// Bring the state back into line with the machine.
    ///
    /// A saved "running" means nothing after a restart of the service: the
    /// process is gone. When the module was on, the bypass comes back with
    /// the service — the tunnel needs it from the very first packet.
    fn reconcile(&self) {
        let running = self.runner.running();
        if self.state.snapshot().running != running {
            self.state.set_running(running);
        }
        // The DNS switch belongs to the adapter, not to the process: a
        // restart of the service, a renewal of the lease or a reboot may have
        // taken it away, and the machine must not stay without an address for
        // the blocked sites.
        if self.state.dns_enabled() {
            let _ = self.dns_on();
        }
        if !self.state.enabled() || running {
            return;
        }
        if let Some(strategy) = self.state.strategy() {
            let _ = self.start_bypass(&strategy);
        }
    }

    /// Give everything back before the service stops.
    ///
    /// The adapter must get its own DNS servers back: the local resolver
    /// dies with the service, and the machine would be left without DNS. The
    /// choice of the user is kept — the resolver comes back with the service.
    pub fn shutdown(&self) {
        self.stop_dns(false);
        if self.state.enabled() {
            let _ = self.runner.stop();
        }
        self.sync_timestamps(false);
    }

    /// An engine over a given state — the tests use their own file.
    pub fn with_state(state: ServiceState) -> Self {
        Engine {
            state,
            runner: Runner::new(),
            scanning: AtomicBool::new(false),
            timestamps_forced: AtomicBool::new(false),
            resolver: Mutex::new(None),
        }
    }

    /// The module state, as the app sees it.
    pub fn snapshot(&self) -> auvpn_antidpi::protocol::State {
        self.state.snapshot()
    }

    /// Answer one command of the app.
    pub fn handle(&self, command: Command) -> Answer {
        match command {
            Command::Ping => Answer::Ok,
            Command::Status => Answer::State(self.snapshot()),
            Command::Enable => {
                self.state.set_enabled(true);
                if let Some(strategy) = self.state.strategy() {
                    if let Err(e) = self.start_bypass(&strategy) {
                        return Answer::Error(error_code(&e));
                    }
                }
                Answer::Ok
            }
            Command::Disable => {
                if self.state.enabled() {
                    self.state.set_enabled(false);
                    let _ = self.runner.stop();
                    self.state.set_running(self.runner.running());
                    self.sync_timestamps(false);
                }
                Answer::Ok
            }
            Command::Stop => {
                let _ = self.runner.stop();
                self.state.set_running(self.runner.running());
                self.sync_timestamps(false);
                Answer::Ok
            }
            Command::Apply(strategy) => self.apply(&strategy),
            Command::Rescan => self.rescan(),
            Command::SetBundle(path) => self.set_bundle(&path),
            Command::Conflicts => self.conflicts(),
            Command::Dns(on) => {
                if on {
                    self.dns_on()
                } else {
                    self.dns_off()
                }
            }
            Command::Unknown(_) => Answer::Error(ERR_UNKNOWN.to_string()),
        }
    }

    /// Switch the DNS bypass on.
    ///
    /// The local resolver starts first and the adapter is pointed at it after:
    /// the other way round the machine would have no DNS for a moment.
    fn dns_on(&self) -> Answer {
        if self.resolver.lock().map(|slot| slot.is_some()).unwrap_or(false) {
            return Answer::Ok;
        }
        let adapter = match dnsnet::current() {
            Ok(adapter) => adapter,
            Err(_) => return Answer::Error(ERR_DNS_FAILED.to_string()),
        };
        // The original servers are the ones of the first switch: after a
        // crash the adapter may still point at the local resolver, and that
        // must not be taken for the original list.
        let original = match self.state.dns_adapter() {
            Some((index, servers)) if index == adapter.index && !servers.is_empty() => servers,
            _ => adapter.servers(),
        };
        let resolver = match Resolver::start(Arc::new(Doh::new())) {
            Ok(resolver) => resolver,
            Err(_) => return Answer::Error(ERR_DNS_FAILED.to_string()),
        };
        if dnsnet::apply(&adapter).is_err() {
            // The adapter still uses its own servers: the resolver is of no
            // use and is dropped with its sockets.
            drop(resolver);
            dnsnet::flush();
            return Answer::Error(ERR_DNS_FAILED.to_string());
        }
        self.state.set_dns_adapter(adapter.index, original);
        self.state.set_dns_enabled(true);
        if let Ok(mut slot) = self.resolver.lock() {
            *slot = Some(resolver);
        }
        Answer::Ok
    }

    /// Switch the DNS bypass off and give the adapter its servers back.
    fn dns_off(&self) -> Answer {
        self.stop_dns(true);
        Answer::Ok
    }

    /// Stop the local resolver and give the adapter its servers back.
    ///
    /// The choice of the user is only forgotten when the switch is turned off
    /// by hand: a stop of the service must not forget it.
    fn stop_dns(&self, forget: bool) {
        if let Some((index, servers)) = self.state.dns_adapter() {
            let _ = dnsnet::restore(index, &servers);
        }
        if let Ok(mut slot) = self.resolver.lock() {
            if let Some(mut resolver) = slot.take() {
                resolver.stop();
            }
        }
        if forget {
            self.state.set_dns_enabled(false);
        }
        dnsnet::flush();
    }

    /// Apply a strategy from the catalogue and start the bypass.
    fn apply(&self, strategy: &str) -> Answer {
        let Some(entry) = strategies::by_id(strategy) else {
            return Answer::Error(ERR_UNKNOWN_STRATEGY.to_string());
        };
        // The selection is only recorded when the bypass really started:
        // a strategy that never ran must not be remembered as the applied one.
        if let Err(e) = self.start_bypass(entry.id) {
            return Answer::Error(error_code(&e));
        }
        let current = self.state.snapshot();
        // The verdict and the latency belong to the strategy of the last
        // probe. A strategy applied by hand was never probed, so it must not
        // inherit someone else's PASS.
        let (verdict, latency_ms) = inherited(&current, entry.id);
        self.state.set_selection(entry.id, &verdict, latency_ms);
        Answer::Ok
    }

    /// Run the probe over the whole catalogue.
    fn rescan(&self) -> Answer {
        if self.scanning.swap(true, Ordering::SeqCst) {
            return Answer::Error(ERR_BUSY.to_string());
        }
        let result = self.run_scan();
        self.scanning.store(false, Ordering::SeqCst);
        result
    }

    /// The probe itself: it needs the bundle and the timestamps.
    fn run_scan(&self) -> Answer {
        let Some(bundle) = self.bundle() else {
            return Answer::Error(ERR_BUNDLE_MISSING.to_string());
        };
        let answer = scanner::scan(&self.state, &self.runner, &bundle);
        if let Answer::Selected { strategy, .. } = &answer {
            // the winner is applied right away: a strategy that is not
            // running does not bypass anything.
            let _ = self.start_bypass(strategy);
        }
        answer
    }

    /// Point the service at a zapret bundle.
    fn set_bundle(&self, path: &str) -> Answer {
        let dir = std::path::PathBuf::from(path);
        if !dir.join("winws2.exe").is_file() {
            return Answer::Error(ERR_BUNDLE_MISSING.to_string());
        }
        self.state.set_bundle(dir);
        Answer::Ok
    }

    /// The programs that capture the traffic besides the bypass.
    ///
    /// Two capture layers break the TLS of every site, so the user has to
    /// know about the other one before the bypass starts.
    fn conflicts(&self) -> Answer {
        let found = crate::conflict::detect(std::process::id(), self.runner.child_pid());
        Answer::Conflicts(found.iter().map(|c| c.entry()).collect())
    }

    /// The bundle the service works with.
    fn bundle(&self) -> Option<Bundle> {
        find_bundle(self.state.bundle().as_deref())
    }

    /// Start `winws2.exe` with the strategy.
    fn start_bypass(&self, strategy: &str) -> anyhow::Result<()> {
        let Some(entry) = strategies::by_id(strategy) else {
            anyhow::bail!("unknown strategy");
        };
        let Some(bundle) = self.bundle() else {
            anyhow::bail!("no bundle");
        };
        self.runner.start(&bundle, entry)?;
        // A strategy that rewrites the TCP timestamp only works while the
        // switch is on. The probe turns it on for the time of the scan, but
        // the applied strategy has to keep it.
        self.sync_timestamps(entry.needs_timestamps);
        self.state.set_running(self.runner.running());
        Ok(())
    }

    /// Turn the TCP timestamps on for the applied strategy and give them back
    /// when the bypass is switched off. The switch belongs to the whole
    /// system, so the service only changes it when it has to.
    fn sync_timestamps(&self, needs: bool) {
        let forced = self.timestamps_forced.load(Ordering::SeqCst);
        if !needs {
            if forced {
                let _ = crate::timestamps::set(false);
                self.timestamps_forced.store(false, Ordering::SeqCst);
            }
            return;
        }
        if forced {
            return;
        }
        if crate::timestamps::current() == Some(false) {
            let _ = crate::timestamps::set(true);
            self.timestamps_forced.store(true, Ordering::SeqCst);
        }
    }
}

/// The verdict of a strategy that was applied but never probed.
const UNVERIFIED: &str = "UNKNOWN";

/// The verdict and the latency a selection inherits from the last probe.
/// They belong to the strategy of that probe: another strategy starts
/// unverified, because nobody measured it.
fn inherited(previous: &auvpn_antidpi::protocol::State, id: &str) -> (String, u64) {
    if previous.strategy.as_deref() != Some(id) {
        return (UNVERIFIED.to_string(), 0);
    }
    match previous.verdict.clone() {
        Some(verdict) => (verdict, previous.latency_ms),
        None => (UNVERIFIED.to_string(), 0),
    }
}

/// The error code of a failed start.
fn error_code(error: &anyhow::Error) -> String {
    let text = error.to_string();
    if text.contains("no bundle") {
        return ERR_BUNDLE_MISSING.to_string();
    }
    if text.contains("unknown strategy") {
        return ERR_UNKNOWN_STRATEGY.to_string();
    }
    if text.contains("Access") || text.contains("access") || text.contains("denied") {
        return ERR_NOT_ALLOWED.to_string();
    }
    ERR_START_FAILED.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use auvpn_antidpi::protocol::ERR_BUNDLE_MISSING;

    fn engine() -> Engine {
        let path = std::env::temp_dir().join(format!("auvpn-svc-engine-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Engine::with_state(ServiceState::load_from(path))
    }

    #[test]
    fn an_unknown_strategy_is_refused() {
        let engine = engine();
        let answer = engine.handle(Command::Apply("nope".into()));
        assert_eq!(answer.error_code(), Some(ERR_UNKNOWN_STRATEGY));
    }

    #[test]
    fn a_failed_start_does_not_record_the_strategy() {
        // Without the zapret2 bundle the bypass cannot start: the selection
        // must not be remembered as the applied one.
        let engine = engine();
        let answer = engine.handle(Command::Apply("fake_multisplit".into()));
        assert_eq!(answer.error_code(), Some(ERR_BUNDLE_MISSING));
        assert!(engine.snapshot().strategy.is_none());
    }

    #[test]
    fn the_state_follows_the_switch() {        let engine = engine();
        engine.handle(Command::Enable);
        assert!(engine.snapshot().enabled);
        engine.handle(Command::Disable);
        assert!(!engine.snapshot().enabled);
    }

    #[test]
    fn a_saved_running_state_is_reconciled_with_the_machine() {
        // The bypass process does not survive a restart of the service: the
        // saved state must not claim that it runs.
        let path = std::env::temp_dir().join(format!("auvpn-svc-reconcile-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = ServiceState::load_from(path.clone());
        state.set_running(true);
        state.set_selection("fake_multisplit", "PASS", 420);
        let engine = Engine::with_state(state);
        engine.reconcile();
        assert!(!engine.snapshot().running);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_conflict_list_is_answered() {        // The answer names the programs that hold the capture driver
        // besides the bypass of the service.
        let engine = engine();
        let answer = engine.handle(Command::Conflicts);
        match answer {
            Answer::Conflicts(list) => {
                // The service and its own bypass are never a conflict.
                let own = std::process::id().to_string();
                assert!(list.iter().all(|entry| !entry.ends_with(&format!(":{own}"))));
            }
            other => panic!("expected the conflict list, got {other:?}"),
        }
    }

    #[test]
    fn a_verdict_is_not_inherited_by_another_strategy() {
        let state = auvpn_antidpi::protocol::State {
            strategy: Some("fake_multisplit".into()),
            verdict: Some("PASS".into()),
            latency_ms: 420,
            running: true,
            enabled: true,
            dns_enabled: false,
        };
        // the same strategy keeps its verdict
        let (verdict, latency) = inherited(&state, "fake_multisplit");
        assert_eq!(verdict, "PASS");
        assert_eq!(latency, 420);
        // another one was never measured
        let (verdict, latency) = inherited(&state, "tcpseg");
        assert_eq!(verdict, UNVERIFIED);
        assert_eq!(latency, 0);
        // and nothing was measured at all
        let empty = auvpn_antidpi::protocol::State {
            strategy: None,
            verdict: None,
            latency_ms: 0,
            running: false,
            enabled: false,
            dns_enabled: false,
        };
        assert_eq!(inherited(&empty, "tcpseg").0, UNVERIFIED);
    }
}
