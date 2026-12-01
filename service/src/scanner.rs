//! The probe loop: try every strategy and keep the best one.
//!
//! The service owns the probe because WinDivert needs Administrator. The
//! order and the verdict rules come from the shared core, so the app and the
//! service always agree on what a PASS means.

use crate::probe::Probe;
use crate::runner::{Bundle, Runner};
use crate::state::ServiceState;
use crate::timestamps;
use auvpn_antidpi::probe::{best, plan, verdict_of, Outcome, ATTEMPTS, ATTEMPT_TIMEOUT};
use auvpn_antidpi::protocol::{Answer, ERR_NO_BLOCK, ERR_PROBE_FAILED};
use std::time::Duration;

/// How long winws2 needs to attach its filter before the traffic is mangled.
const ATTACH_DELAY: Duration = Duration::from_secs(2);

/// Probe every strategy of the catalogue and return the answer for the app.
pub fn scan(state: &ServiceState, runner: &Runner, bundle: &Bundle) -> Answer {
    let probe = Probe::new(ATTEMPT_TIMEOUT);
    // The baseline: the targets that stay silent are the ones a strategy has
    // to open. A target that answers on its own needs no bypass, and a target
    // blocked at the DNS level cannot be opened by a TLS desync either.
    let blocked = probe.blocked();
    if blocked.is_empty() {
        return Answer::Error(ERR_NO_BLOCK.to_string());
    }
    // Some strategies rewrite the TCP timestamp field, and the stack only
    // carries it when timestamps are on.
    let had_timestamps = timestamps::current().unwrap_or(false);
    if !had_timestamps {
        let _ = timestamps::set(true);
    }
    let outcomes = run_catalogue(runner, bundle, &probe, &blocked);
    if !had_timestamps {
        let _ = timestamps::set(false);
    }
    log_outcomes(&outcomes);
    match best(&outcomes) {
        Some(winner) => {
            state.set_selection(&winner.id, winner.verdict.label(), winner.latency_ms);
            Answer::Selected {
                strategy: winner.id.clone(),
                verdict: winner.verdict.label().to_string(),
                latency_ms: winner.latency_ms,
            }
        }
        None => Answer::Error(ERR_PROBE_FAILED.to_string()),
    }
}

/// Write the result of every strategy to the log of the service: the scan
/// takes minutes and the user must be able to see what it found.
fn log_outcomes(outcomes: &[Outcome]) {
    let program_data = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    let path = program_data.join("AUVPN").join("antidpi-scan.log");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut text = format!("--- scan of {} strategies ---\n", outcomes.len());
    for outcome in outcomes {
        text.push_str(&format!(
            "{:<28} {:<8} {} ms\n",
            outcome.id,
            outcome.verdict.label(),
            outcome.latency_ms
        ));
    }
    let _ = std::fs::write(&path, text);
}

/// Try every strategy and fold the attempts into outcomes.
fn run_catalogue(
    runner: &Runner,
    bundle: &Bundle,
    probe: &Probe,
    blocked: &[String],
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for strategy in plan(true) {
        let mut attempts = Vec::new();
        let mut latencies = Vec::new();
        for _ in 0..ATTEMPTS {
            if runner.start(bundle, strategy).is_err() {
                attempts.push(false);
                continue;
            }
            std::thread::sleep(ATTACH_DELAY);
            match probe.reach_in(blocked) {
                Some(ms) => {
                    attempts.push(true);
                    latencies.push(ms);
                }
                None => attempts.push(false),
            }
            let _ = runner.stop();
        }
        let verdict = verdict_of(&attempts);
        let latency_ms = latencies.iter().copied().min().unwrap_or(0);
        outcomes.push(Outcome { id: strategy.id.to_string(), verdict, latency_ms });
    }
    outcomes
}
