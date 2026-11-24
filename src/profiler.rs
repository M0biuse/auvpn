//! Environment profiler: scans the PC/network, derives a `Profile` layer and
//! persists it under the user's explicit settings. It NEVER auto-selects a
//! server and never pings-then-connects; the manual flow stays untouched.
//!
//! The public State/snapshot/cancel/invalidate/spawn shape mirrors the old
//! `startup` module so the UI wiring is a straight rename.

use crate::{config, panel, profile::{class, Class, Profile}};
use crate::profiler_io::{self, Probe};
use crate::profiler_steps::{self as steps};
pub use crate::profiler_steps::{Step, StepStatus};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Default)]
pub struct State {
    pub cancelled: bool,
    pub running: bool,
    pub done: usize,
    pub total: usize,
    pub text: String,
    /// Status-Island step rows (fixed 6; empty until a scan starts).
    pub steps: Vec<Step>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

pub fn snapshot() -> State {
    state().lock().unwrap().clone()
}

/// Called synchronously at user intent, before commands enter a worker queue.
pub fn cancel() {
    let mut s = state().lock().unwrap();
    s.cancelled = true;
    if s.running {
        s.text = "Скан окружения отменяется; очистка probe".into();
    }
}

pub fn invalidate() {
    let mut s = state().lock().unwrap();
    s.cancelled = true;
    s.text = if s.running {
        "Скан окружения отменяется; очистка probe"
    } else {
        "Профиль окружения сброшен действием пользователя"
    }
    .into();
}

// --- pure verdict helpers (unit tested) ---

/// Median of the successful samples, requiring a majority (>=2) plus error count.
pub fn summary(samples: &[i64]) -> (Option<i64>, usize) {
    let mut good: Vec<_> = samples.iter().copied().filter(|p| *p >= 0).collect();
    good.sort_unstable();
    let errors = samples.len() - good.len();
    (if good.len() >= 2 { Some(good[good.len() / 2]) } else { None }, errors)
}

/// A class is alive when at least 2 of its samples succeeded.
pub fn majority_alive(samples: &[i64]) -> Option<bool> {
    if samples.is_empty() {
        return None;
    }
    Some(samples.iter().filter(|p| **p >= 0).count() >= 2)
}

/// Spread of the successful samples across classes: `(max-min)/median`.
/// `Some(true)` when the relative spread exceeds 60% (a jitter/loss proxy).
pub fn loss_high(samples: &[i64]) -> Option<bool> {
    let good: Vec<i64> = samples.iter().copied().filter(|p| *p >= 0).collect();
    let (median, _) = summary(&good);
    let median = median?;
    let lo = *good.iter().min().unwrap();
    let hi = *good.iter().max().unwrap();
    Some((hi - lo) as f64 / median.max(1) as f64 > 0.6)
}

/// Raw reachability outcome for one transport class.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClassResult {
    pub present: bool,
    pub alive: Option<bool>,
}

/// Everything the pure derivation consumes (synthetic in tests).
#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub ipv6_available: Option<bool>,
    pub clock_skew_ms: Option<i64>,
    pub udp: ClassResult,
    pub tcp443: ClassResult,
    pub tcp_other: ClassResult,
    pub loss_high: Option<bool>,
    pub dns_note: Option<String>,
}

const TCP_FIRST: &[&str] = &["reality", "vless", "trojan", "ss", "vmess", "hy2", "tuic"];
const REALITY_FIRST: &[&str] = &["reality", "vless", "trojan", "hy2", "tuic", "ss", "vmess"];
const HY2_FIRST: &[&str] = &["hy2", "tuic", "reality", "vless", "trojan", "ss", "vmess"];

/// Pure verdict derivation from a `Scan`. Unit tested with synthetic inputs.
pub fn derive_verdicts(scan: &Scan) -> Profile {
    let tcp_ok = scan.tcp443.alive == Some(true) || scan.tcp_other.alive == Some(true);
    let udp_blocked = if scan.udp.present && scan.udp.alive == Some(false) && tcp_ok {
        Some(true)
    } else if scan.udp.present && scan.udp.alive == Some(true) {
        Some(false)
    } else {
        None
    };
    let protocol_priority: Vec<String> = if udp_blocked == Some(true) {
        TCP_FIRST
    } else if scan.loss_high == Some(true) {
        REALITY_FIRST
    } else {
        HY2_FIRST
    }
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    let mut summary_lines = Vec::new();
    summary_lines.push(match scan.ipv6_available {
        Some(true) => "IPv6 доступен".to_string(),
        Some(false) => "IPv6 недоступен".to_string(),
        None => "IPv6: не определён".to_string(),
    });
    match udp_blocked {
        Some(true) => summary_lines.push("UDP/QUIC блокируются — приоритет TCP-протоколам".into()),
        Some(false) => summary_lines.push("UDP/QUIC проходят".into()),
        None => {}
    }
    match scan.tcp443.alive {
        Some(true) => summary_lines.push("TCP/443 доступен".into()),
        Some(false) => summary_lines.push("TCP/443 недоступен".into()),
        None => {}
    }
    if let Some(x) = scan.clock_skew_ms {
        summary_lines.push(if x.abs() > 120_000 {
            format!("Расхождение часов: {x} мс — включена NTP-синхронизация")
        } else {
            format!("Расхождение часов: {x} мс")
        });
    }
    if scan.loss_high == Some(true) {
        summary_lines.push("Высокие потери/дрейф задержки".into());
    }
    if let Some(note) = &scan.dns_note {
        summary_lines.push(note.clone());
    }

    Profile {
        last_scan: None, // stamped by the caller
        udp_blocked,
        tcp443_ok: scan.tcp443.alive,
        ipv6_available: scan.ipv6_available,
        clock_skew_ms: scan.clock_skew_ms,
        loss_high: scan.loss_high,
        protocol_priority,
        // PMTU discovery needs admin privileges; left unset in this increment.
        mtu: None,
        summary: summary_lines,
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Pick one representative tag per transport class, preserving first-seen order.
fn representatives(outbounds: &[serde_json::Value]) -> Vec<(Class, String)> {
    let mut seen: HashMap<Class, String> = HashMap::new();
    let mut order: Vec<Class> = Vec::new();
    for ob in outbounds {
        let c = class(ob);
        if !seen.contains_key(&c) {
            order.push(c);
            seen.insert(c, ob["tag"].as_str().unwrap_or("").to_string());
        }
    }
    order.into_iter().map(|c| (c, seen[&c].clone())).collect()
}

/// Run the full scan on a background thread. Returns the join handle.
pub fn spawn(_tests: &panel::Tests) -> std::thread::JoinHandle<()> {
    // Sweep probe configs left behind by force-killed sessions (Drop never ran).
    if let Ok(rd) = std::fs::read_dir(config::data_dir()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if (n.starts_with("profiler-probe-") || n.starts_with("startup-probe-")) && n.ends_with(".json") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let outbounds: Vec<serde_json::Value> = config::servers().into_iter().map(|s| s.outbound).collect();
    let reps = representatives(&outbounds);
    let classes_present = reps.len();
    let total = 3 + classes_present * 3; // ipv6 + clock + dns + per-class samples
    {
        let mut s = state().lock().unwrap();
        s.running = true;
        s.cancelled = false;
        s.done = 0;
        s.total = total;
        s.text = "Скан окружения: подготовка".into();
        s.steps = steps::new_steps();
    }
    std::thread::spawn(move || {
        let start = Instant::now();
        let mut scan = Scan::default();
        let bump = |text: &str| {
            let mut s = state().lock().unwrap();
            s.done += 1;
            s.text = format!("Скан окружения: {text} ({}/{})", s.done, s.total);
        };
        // update one island step row (short lock, cancel-safe on bad index)
        let step = |i: usize, status: StepStatus, detail: String, progress: Option<f32>| {
            let mut s = state().lock().unwrap();
            steps::set_step(&mut s.steps, i, status, &detail, progress);
        };
        let cancelled = || snapshot().cancelled;
        let budget_left = || start.elapsed() < Duration::from_secs(60);

        // 1. IPv6 reachability.
        if !cancelled() && budget_left() {
            step(0, StepStatus::Running, String::new(), None);
            scan.ipv6_available = profiler_io::ipv6_available();
            step(0, StepStatus::Done, steps::ipv6_detail(scan.ipv6_available), None);
            bump("IPv6");
        }
        // 2. Clock skew via NTP.
        if !cancelled() && budget_left() {
            step(1, StepStatus::Running, String::new(), None);
            scan.clock_skew_ms = profiler_io::clock_skew_ms();
            step(1, StepStatus::Done, steps::clock_detail(scan.clock_skew_ms), None);
            bump("время (NTP)");
        }
        // 3. UDP/TCP reachability through an isolated probe core.
        let mut all_samples: Vec<i64> = Vec::new();
        if !cancelled() && budget_left() && !reps.is_empty() {
            let udp_total = if reps.iter().any(|(c, _)| *c == Class::Udp) { 3 } else { 0 };
            let tcp_total = reps.iter().filter(|(c, _)| *c != Class::Udp).count() * 3;
            if udp_total > 0 {
                step(2, StepStatus::Running, String::new(), Some(0.0));
            } else {
                step(2, StepStatus::Done, steps::class_detail(None), None);
            }
            if tcp_total > 0 {
                step(3, StepStatus::Running, String::new(), Some(0.0));
            } else {
                step(3, StepStatus::Done, steps::class_detail(None), None);
            }
            let mut udp_done = 0usize;
            let mut tcp_done = 0usize;
            let frac = |d: usize, t: usize| (d as f32 / t as f32).min(1.0);
            match Probe::start(&outbounds, cancelled) {
                Ok(probe) => {
                    for (c, tag) in &reps {
                        let mut samples = Vec::new();
                        for _ in 0..3 {
                            if cancelled() || !budget_left() {
                                break;
                            }
                            samples.push(probe.delay(tag));
                            all_samples.extend(samples.last().copied());
                            if *c == Class::Udp {
                                udp_done += 1;
                                step(2, StepStatus::Running, String::new(), Some(frac(udp_done, udp_total)));
                            } else {
                                tcp_done += 1;
                                step(3, StepStatus::Running, String::new(), Some(frac(tcp_done, tcp_total)));
                            }
                            bump("задержка");
                        }
                        let alive = majority_alive(&samples);
                        match c {
                            Class::Udp => {
                                scan.udp = ClassResult { present: true, alive };
                                step(2, StepStatus::Done, steps::class_detail(alive), Some(1.0));
                            }
                            Class::Tcp443 => scan.tcp443 = ClassResult { present: true, alive },
                            Class::TcpOther => scan.tcp_other = ClassResult { present: true, alive },
                        }
                    }
                    if tcp_total > 0 {
                        let alive = steps::combine_tcp(scan.tcp443.alive, scan.tcp_other.alive);
                        step(3, StepStatus::Done, steps::class_detail(alive), Some(1.0));
                    }
                    drop(probe);
                }
                Err(_) => {
                    // Data insufficient: mark the classes present but undecided.
                    for (c, _) in &reps {
                        let slot = match c {
                            Class::Udp => &mut scan.udp,
                            Class::Tcp443 => &mut scan.tcp443,
                            Class::TcpOther => &mut scan.tcp_other,
                        };
                        *slot = ClassResult { present: true, alive: None };
                    }
                    if udp_total > 0 {
                        step(2, StepStatus::Done, steps::class_detail(None), Some(1.0));
                    }
                    if tcp_total > 0 {
                        step(3, StepStatus::Done, steps::class_detail(None), Some(1.0));
                    }
                }
            }
        }
        // 4. Loss/jitter from the collected samples.
        scan.loss_high = loss_high(&all_samples);

        // 5. DNS pollution note (best-effort).
        if !cancelled() && budget_left() {
            step(4, StepStatus::Running, String::new(), None);
            scan.dns_note = profiler_io::dns_note();
            step(4, StepStatus::Done, steps::dns_detail(scan.dns_note.as_deref()), None);
            bump("DNS");
        }

        // 6. Finalize + persist unless cancelled/interrupted.
        if cancelled() {
            let mut s = state().lock().unwrap();
            s.running = false;
            s.text = "Скан окружения отменён; прежний профиль сохранён".into();
            return;
        }
        step(5, StepStatus::Running, String::new(), None);
        let mut profile = derive_verdicts(&scan);
        profile.last_scan = Some(now_ms());
        let detail = steps::profile_detail(&profile.summary);
        match crate::settings::save_profile(profile) {
            Ok(()) => {
                let mut s = state().lock().unwrap();
                steps::set_step(&mut s.steps, 5, StepStatus::Done, &detail, None);
                s.running = false;
                s.text = "Скан окружения завершён".into();
            }
            Err(e) => {
                let mut s = state().lock().unwrap();
                steps::set_step(&mut s.steps, 5, StepStatus::Error, "не удалось сохранить", None);
                s.running = false;
                s.text = format!("Скан окружения: сохранение не удалось ({e})");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn summary_requires_majority() {
        assert_eq!(summary(&[100, 20, 60]), (Some(60), 0));
        assert_eq!(summary(&[-1, 20, -1]), (None, 2));
        assert_eq!(summary(&[]), (None, 0));
    }

    #[test]
    fn majority_alive_threshold() {
        assert_eq!(majority_alive(&[10, -1, 20]), Some(true));
        assert_eq!(majority_alive(&[10, -1, -1]), Some(false));
        assert_eq!(majority_alive(&[]), None);
    }

    #[test]
    fn loss_high_spread() {
        // tight samples -> not high; wide spread -> high; <2 good -> None
        assert_eq!(loss_high(&[100, 105, 98, 102]), Some(false));
        assert_eq!(loss_high(&[100, 1000, 120]), Some(true));
        assert_eq!(loss_high(&[50, -1, -1]), None);
    }

    #[test]
    fn derive_udp_blocked_prefers_tcp() {
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(false) },
            tcp443: ClassResult { present: true, alive: Some(true) },
            ..Default::default()
        };
        let p = derive_verdicts(&scan);
        assert_eq!(p.udp_blocked, Some(true));
        assert_eq!(p.tcp443_ok, Some(true));
        assert_eq!(p.protocol_priority, TCP_FIRST.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(p.summary.iter().any(|s| s.contains("приоритет TCP")));
    }

    #[test]
    fn derive_udp_blocked_needs_a_live_tcp() {
        // all UDP down and no TCP ok -> insufficient, not "blocked"
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(false) },
            tcp443: ClassResult { present: false, alive: None },
            tcp_other: ClassResult { present: false, alive: None },
            ..Default::default()
        };
        assert_eq!(derive_verdicts(&scan).udp_blocked, None);
    }

    #[test]
    fn derive_reality_first_when_loss_high_udp_ok() {
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(true) },
            loss_high: Some(true),
            ..Default::default()
        };
        let p = derive_verdicts(&scan);
        assert_eq!(p.udp_blocked, Some(false));
        assert_eq!(p.protocol_priority, REALITY_FIRST.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    }

    #[test]
    fn derive_hy2_first_when_healthy() {
        let scan = Scan {
            udp: ClassResult { present: true, alive: Some(true) },
            loss_high: Some(false),
            ipv6_available: Some(true),
            clock_skew_ms: Some(50),
            ..Default::default()
        };
        let p = derive_verdicts(&scan);
        assert_eq!(p.protocol_priority.first().map(String::as_str), Some("hy2"));
        assert_eq!(p.clock_skew_ms, Some(50));
        assert!(p.summary.iter().any(|s| s.contains("IPv6 доступен")));
    }

    #[test]
    fn derive_records_dns_note_and_skips_absent_classes() {
        let scan = Scan {
            dns_note: Some("системный DNS отвечает иначе, чем DoH".into()),
            ..Default::default()
        };
        let p = derive_verdicts(&scan);
        assert_eq!(p.tcp443_ok, None);
        assert!(p.summary.iter().any(|s| s.contains("DoH")));
    }

    #[test]
    fn representatives_one_per_class_in_order() {
        let obs = vec![
            json!({"type":"trojan","tag":"t1","server_port":443}),
            json!({"type":"hysteria2","tag":"h1"}),
            json!({"type":"vless","tag":"v1","server_port":2053}),
            json!({"type":"trojan","tag":"t2","server_port":443}),
        ];
        let reps = representatives(&obs);
        assert_eq!(reps, vec![
            (Class::Tcp443, "t1".to_string()),
            (Class::Udp, "h1".to_string()),
            (Class::TcpOther, "v1".to_string()),
        ]);
    }
}
