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

/// Run the scan on a background thread. Returns the join handle.
/// `quick` = launch-time re-validation with a cached profile: one probe per
/// class and sticky verdicts (see `profiler_quick::merge`).
pub fn spawn(_tests: &panel::Tests, quick: bool) -> std::thread::JoinHandle<()> {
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
    let per = if quick { 1 } else { 3 };
    let total = 3 + classes_present * per; // ipv6 + clock + dns + per-class samples
    let label = if quick { "Перепроверка окружения" } else { "Скан окружения" };
    {
        let mut s = state().lock().unwrap();
        s.running = true;
        s.cancelled = false;
        s.done = 0;
        s.total = total;
        s.text = format!("{label}: подготовка");
        s.steps = steps::new_steps();
    }
    std::thread::spawn(move || {
        let start = Instant::now();
        let mut scan = Scan::default();
        let bump = |text: &str| {
            let mut s = state().lock().unwrap();
            s.done += 1;
            s.text = format!("{label}: {text} ({}/{})", s.done, s.total);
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
        // Per-class samples: the jitter/loss spread must be measured INSIDE one
        // class. UDP and TCP have different baseline latencies by design, so
        // pooling them fakes a "high loss" verdict (a quick scan with UDP 9 ms
        // and TCP 230 ms looked like a 96 % spread and switched the protocol
        // order from HY2-first to REALITY-first).
        let mut udp_samples: Vec<i64> = Vec::new();
        let mut tcp443_samples: Vec<i64> = Vec::new();
        let mut tcp_other_samples: Vec<i64> = Vec::new();
        if !cancelled() && budget_left() && !reps.is_empty() {
            let udp_total = if reps.iter().any(|(c, _)| *c == Class::Udp) { per } else { 0 };
            let tcp_total = reps.iter().filter(|(c, _)| *c != Class::Udp).count() * per;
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
                        for _ in 0..per {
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
                        let alive = if quick { samples.first().map(|p| *p >= 0) } else { majority_alive(&samples) };
                        match c {
                            Class::Udp => {
                                udp_samples.extend(samples.iter().copied());
                                scan.udp = ClassResult { present: true, alive };
                                step(2, StepStatus::Done, steps::class_detail(alive), Some(1.0));
                            }
                            Class::Tcp443 => {
                                tcp443_samples.extend(samples.iter().copied());
                                scan.tcp443 = ClassResult { present: true, alive };
                            }
                            Class::TcpOther => {
                                tcp_other_samples.extend(samples.iter().copied());
                                scan.tcp_other = ClassResult { present: true, alive };
                            }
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
        // 4. Loss/jitter from the collected samples — per class, never across
        //    classes (a class needs >= 2 good samples, so a quick scan keeps
        //    the cached verdict instead of inventing one).
        scan.loss_high = {
            let mut verdict: Option<bool> = None;
            for samples in [&udp_samples, &tcp443_samples, &tcp_other_samples] {
                if let Some(high) = loss_high(samples) {
                    verdict = Some(verdict.unwrap_or(false) || high);
                }
            }
            verdict
        };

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
        let mut profile = if quick {
            crate::profiler_quick::merge(
                &crate::settings::get().profile,
                &scan,
                all_samples.iter().any(|p| *p >= 0),
            )
        } else {
            derive_verdicts(&scan)
        };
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
#[path = "profiler_tests.rs"]
mod tests;
