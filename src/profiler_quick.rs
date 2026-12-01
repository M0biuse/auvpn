//! Quick re-validation merge for launch-time scans with a cached profile.
//!
//! A quick scan takes ONE probe per transport class. A single failed probe
//! must not downgrade a cached live verdict (transient loss), so quick
//! results only upgrade classes; failures fall back to the cached profile.
//! With no successful probe at all (offline or all listed servers dead) the
//! cached profile is kept untouched apart from a note. Pure and unit-tested.

use crate::profile::Profile;
use crate::profiler::{derive_verdicts, ClassResult, Scan};

/// The note appended when a quick scan finds nothing alive. The cached profile
/// stays as it is — only the note is added.
const OFFLINE_NOTE: &str = "Перепроверка: ни один сервер не ответил — профиль сохранён";

/// Merge a quick `Scan` over the cached profile. `any_success` tells whether
/// at least one probe succeeded. `last_scan` is stamped by the caller.
pub fn merge(cached: &Profile, scan: &Scan, any_success: bool) -> Profile {
    if !any_success {
        let mut p = cached.clone();
        // The note is idempotent: every failed re-check replaces the previous
        // one instead of stacking a copy per attempt. Otherwise the summary
        // grows without bound and the UI shows the same line dozens of times.
        p.summary.retain(|line| !line.starts_with("Перепроверка:"));
        p.summary.push(OFFLINE_NOTE.into());
        return p;
    }
    let mut s = scan.clone();
    // Sticky verdicts: only a positive quick probe overrides the cache.
    if s.udp.alive != Some(true) {
        let cached_alive = match cached.udp_blocked {
            Some(true) => Some(false),
            Some(false) => Some(true),
            None => None,
        };
        s.udp = ClassResult { present: s.udp.present || cached_alive.is_some(), alive: cached_alive };
    }
    if s.tcp443.alive != Some(true) {
        s.tcp443 = ClassResult { present: s.tcp443.present || cached.tcp443_ok.is_some(), alive: cached.tcp443_ok };
    }
    if s.loss_high.is_none() {
        s.loss_high = cached.loss_high;
    }
    if s.ipv6_available.is_none() {
        s.ipv6_available = cached.ipv6_available;
    }
    if s.clock_skew_ms.is_none() {
        s.clock_skew_ms = cached.clock_skew_ms;
    }
    derive_verdicts(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cached() -> Profile {
        Profile {
            udp_blocked: Some(false),
            tcp443_ok: Some(true),
            ipv6_available: Some(false),
            clock_skew_ms: Some(-684),
            loss_high: Some(false),
            ..Default::default()
        }
    }

    #[test]
    fn offline_keeps_cached_profile_and_notes() {
        let p = merge(&cached(), &Scan::default(), false);
        assert_eq!(p.udp_blocked, Some(false));
        assert_eq!(p.tcp443_ok, Some(true));
        assert!(p.summary.iter().any(|s| s.contains("профиль сохранён")));
    }

    #[test]
    fn repeated_offline_scans_do_not_stack_the_note() {
        // The re-check runs on every launch: without idempotence the note was
        // appended once per launch and the summary grew without bound.
        let mut p = cached();
        p.summary.push("IPv6 недоступен".into());
        for _ in 0..10 {
            p = merge(&p, &Scan::default(), false);
        }
        let notes = p.summary.iter().filter(|s| s.contains("Перепроверка")).count();
        assert_eq!(notes, 1, "the offline note must appear exactly once");
        // and the findings of the cached profile survive the re-checks
        assert!(p.summary.iter().any(|s| s.contains("IPv6")));
    }

    #[test]
    fn single_udp_failure_does_not_downgrade_cache() {
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(false) },
            tcp443: ClassResult { present: true, alive: Some(true) },
            ..Default::default()
        };
        let p = merge(&cached(), &scan, true);
        // cached said UDP alive; one failed quick probe must not flip it
        assert_eq!(p.udp_blocked, Some(false));
    }

    #[test]
    fn quick_success_upgrades_verdict() {
        let mut c = cached();
        c.udp_blocked = Some(true);
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(true) },
            tcp443: ClassResult { present: true, alive: Some(true) },
            ..Default::default()
        };
        let p = merge(&c, &scan, true);
        assert_eq!(p.udp_blocked, Some(false));
    }

    #[test]
    fn missing_quick_fields_fall_back_to_cache() {
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(true) },
            tcp443: ClassResult { present: true, alive: Some(true) },
            ..Default::default()
        };
        let p = merge(&cached(), &scan, true);
        assert_eq!(p.ipv6_available, Some(false));
        assert_eq!(p.clock_skew_ms, Some(-684));
        assert_eq!(p.loss_high, Some(false));
    }

    #[test]
    fn quick_scan_cannot_invent_a_loss_verdict() {
        // A quick scan takes one probe per class, so the jitter spread inside a
        // class is unknown: the cached verdict must survive untouched. Pooling
        // the two classes (UDP 9 ms + TCP 230 ms) used to fake a 96 % spread
        // and switch the protocol order to REALITY-first.
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(true) },
            tcp443: ClassResult { present: true, alive: Some(true) },
            loss_high: None,
            ..Default::default()
        };
        let p = merge(&cached(), &scan, true);
        assert_eq!(p.loss_high, Some(false));
        assert_eq!(p.protocol_priority.first().map(String::as_str), Some("hy2"));
    }
}