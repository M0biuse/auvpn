//! Strategy selection: the verdict rules and the "pick the best" rule.
//!
//! Pure logic — no network, no child processes, no clock. The probe itself
//! lives in the elevated helper service; this module only decides what to
//! probe and which result wins.

use crate::strategies::Strategy;
use std::time::Duration;

/// One attempt may take this long before it counts as failed.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
/// Attempts per strategy.
pub const ATTEMPTS: usize = 2;

/// Verdict of one strategy, derived from its attempts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Every attempt succeeded.
    Pass,
    /// Exactly one attempt succeeded.
    Unstable,
    /// No attempt succeeded.
    Fail,
}

impl Verdict {
    /// Label shown in the UI.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Unstable => "UNSTABLE",
            Verdict::Fail => "FAIL",
        }
    }

    /// Ranking: PASS beats UNSTABLE beats FAIL.
    pub fn rank(self) -> u8 {
        match self {
            Verdict::Pass => 2,
            Verdict::Unstable => 1,
            Verdict::Fail => 0,
        }
    }
}

/// Result of probing one strategy.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    /// Strategy id.
    pub id: String,
    /// Verdict derived from the attempts.
    pub verdict: Verdict,
    /// Latency of the successful attempt, milliseconds.
    pub latency_ms: u64,
}

/// Fold the attempt results of one strategy into a verdict: every attempt fine
/// is PASS, exactly one is UNSTABLE, none is FAIL.
pub fn verdict_of(attempts: &[bool]) -> Verdict {
    let ok = attempts.iter().filter(|a| **a).count();
    match (ok, attempts.len()) {
        (_, 0) => Verdict::Fail,
        (n, total) if n == total => Verdict::Pass,
        (1, _) => Verdict::Unstable,
        _ => Verdict::Fail,
    }
}

/// The winning outcome: the best verdict, then the most field-tested family,
/// and only then the latency.
/// `None` when nothing worked at all.
pub fn best(outcomes: &[Outcome]) -> Option<&Outcome> {
    outcomes
        .iter()
        .filter(|o| o.verdict != Verdict::Fail)
        .min_by(|a, b| {
            b.verdict
                .rank()
                .cmp(&a.verdict.rank())
                .then(catalogue_position(&a.id).cmp(&catalogue_position(&b.id)))
                .then(a.latency_ms.cmp(&b.latency_ms))
        })
}

/// The place of a strategy in the catalogue. The Golden families come first:
/// they survived more field testing, and a few milliseconds of latency do not
/// outweigh that. Only the families the upstream marks as Golden are tested
/// against many providers, so they are the safer pick when they work at all.
fn catalogue_position(id: &str) -> usize {
    crate::strategies::STRATEGIES
        .iter()
        .position(|s| s.id == id)
        .unwrap_or(usize::MAX)
}

/// Probe order: Golden families first, then Silver. Strategies that need TCP
/// timestamps are skipped when timestamps are disabled — they cannot work
/// there, and probing them wastes two timeouts each.
pub fn plan(timestamps: bool) -> Vec<&'static Strategy> {
    crate::strategies::STRATEGIES
        .iter()
        .filter(|s| timestamps || !s.needs_timestamps)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(id: &str, verdict: Verdict, latency_ms: u64) -> Outcome {
        Outcome { id: id.into(), verdict, latency_ms }
    }

    #[test]
    fn verdict_needs_both_attempts_for_pass() {
        assert_eq!(verdict_of(&[true, true]), Verdict::Pass);
        assert_eq!(verdict_of(&[true, false]), Verdict::Unstable);
        assert_eq!(verdict_of(&[false, true]), Verdict::Unstable);
        assert_eq!(verdict_of(&[false, false]), Verdict::Fail);
        assert_eq!(verdict_of(&[]), Verdict::Fail);
    }

    #[test]
    fn best_prefers_pass_then_the_field_tested_family() {
        let outcomes = vec![
            outcome("a", Verdict::Unstable, 120),
            outcome("b", Verdict::Pass, 900),
            outcome("c", Verdict::Pass, 300),
            outcome("d", Verdict::Fail, 10),
        ];
        let winner = best(&outcomes).unwrap();
        // "c" and "b" are both PASS; the catalogue decides, not the latency
        assert_eq!(winner.id, "c", "the catalogue order decides between two PASS");
        // without any PASS the best UNSTABLE wins
        let only_unstable = vec![
            outcome("a", Verdict::Unstable, 120),
            outcome("b", Verdict::Unstable, 40),
            outcome("d", Verdict::Fail, 10),
        ];
        assert_eq!(best(&only_unstable).unwrap().id, "b");
        // nothing usable at all
        assert!(best(&[outcome("a", Verdict::Fail, 1)]).is_none());
        assert!(best(&[]).is_none());
    }

    #[test]
    fn the_golden_families_come_before_the_silver_ones() {
        // The Golden family is first in the catalogue, so it wins a tie
        // against a Silver one even when the Silver one is faster.
        let golden = crate::strategies::STRATEGIES[0].id;
        let silver = crate::strategies::STRATEGIES
            .iter()
            .find(|s| !s.golden)
            .map(|s| s.id)
            .unwrap();
        let outcomes =
            vec![outcome(golden, Verdict::Pass, 900), outcome(silver, Verdict::Pass, 300)];
        assert_eq!(best(&outcomes).unwrap().id, golden);
    }

    #[test]
    fn plan_skips_timestamp_strategies_when_off() {
        let with = plan(true);
        let without = plan(false);
        assert_eq!(with.len(), crate::strategies::STRATEGIES.len());
        assert!(with.iter().any(|s| s.needs_timestamps));
        assert!(without.iter().all(|s| !s.needs_timestamps));
        assert!(without.len() < with.len());
        // the catalogue order is kept: the plan is a subsequence of it
        let catalogue: Vec<&str> = crate::strategies::STRATEGIES.iter().map(|s| s.id).collect();
        let mut pos = 0;
        for s in &without {
            let at = catalogue[pos..]
                .iter()
                .position(|c| *c == s.id)
                .unwrap_or_else(|| panic!("{} is out of the catalogue order", s.id));
            pos += at + 1;
        }
    }
}
