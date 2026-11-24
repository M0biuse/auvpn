//! Status-Island step tracking for the environment profiler.
//!
//! A fixed 6-step model (see `STEP_LABELS`) is driven by the profiler thread and
//! rendered by `ui/island.slint`. All transition/detail logic is pure and lives
//! here so it can be unit-tested without any IO or window; the thread only calls
//! the setters. This module is re-exported through `crate::profiler`.

/// Lifecycle of a single island step. Ordering is significant: `current_step`
/// treats every non-`Waiting` step as "has started".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepStatus {
    Waiting,
    Running,
    Done,
    Error,
}

impl StepStatus {
    /// Stable integer for the `IslandStep.status` Slint struct field.
    pub fn to_int(self) -> i32 {
        match self {
            StepStatus::Waiting => 0,
            StepStatus::Running => 1,
            StepStatus::Done => 2,
            StepStatus::Error => 3,
        }
    }
}

/// One row in the island card / the current pill.
#[derive(Clone, Debug)]
pub struct Step {
    pub label: String,
    pub detail: String,
    pub status: StepStatus,
    /// 0.0..=1.0 when the step reports progress (the sampling rows).
    pub progress: Option<f32>,
}

/// Fixed display order. Index == step id used by the profiler thread.
pub const STEP_LABELS: [&str; 6] = [
    "Проверка IPv6",
    "Синхронизация часов",
    "Проба UDP/QUIC",
    "Проба TCP/443",
    "Сравнение DNS",
    "Профиль окружения",
];

/// Fresh all-waiting step list.
pub fn new_steps() -> Vec<Step> {
    STEP_LABELS
        .iter()
        .map(|l| Step {
            label: (*l).to_string(),
            detail: String::new(),
            status: StepStatus::Waiting,
            progress: None,
        })
        .collect()
}

/// Overwrite one step by index; out-of-range indices are ignored (cancel-safe).
pub fn set_step(steps: &mut [Step], i: usize, status: StepStatus, detail: &str, progress: Option<f32>) {
    if let Some(s) = steps.get_mut(i) {
        s.status = status;
        s.detail = detail.to_string();
        s.progress = progress;
    }
}

/// The step the pill shows: the LAST non-waiting step (the current task), or
/// `None` while everything is still waiting.
pub fn current_step(steps: &[Step]) -> Option<usize> {
    steps.iter().rposition(|s| s.status != StepStatus::Waiting)
}

/// IPv6 row detail from its tri-state verdict.
pub fn ipv6_detail(v: Option<bool>) -> String {
    match v {
        Some(true) => "доступен".into(),
        Some(false) => "недоступен".into(),
        None => "не определён".into(),
    }
}

/// Clock row detail from the signed skew in ms.
pub fn clock_detail(skew: Option<i64>) -> String {
    match skew {
        Some(x) if x.abs() > 120_000 => format!("{x} мс · NTP"),
        Some(x) => format!("{x} мс"),
        None => "не определён".into(),
    }
}

/// Transport-class row detail from the alive verdict.
pub fn class_detail(alive: Option<bool>) -> String {
    match alive {
        Some(true) => "работает".into(),
        Some(false) => "заблокирован".into(),
        None => "не определён".into(),
    }
}

/// DNS row detail from the optional pollution note.
pub fn dns_detail(note: Option<&str>) -> String {
    match note {
        Some(n) => n.to_string(),
        None => "без аномалий".into(),
    }
}

/// Profile row detail: the first summary line, or a fallback.
pub fn profile_detail(summary: &[String]) -> String {
    summary.first().cloned().unwrap_or_else(|| "сохранён".into())
}

/// Fold the two TCP class verdicts into one: any alive wins, else any decided
/// is blocked, else undecided.
pub fn combine_tcp(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    if a == Some(true) || b == Some(true) {
        Some(true)
    } else if a.is_some() || b.is_some() {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_steps_all_waiting() {
        let s = new_steps();
        assert_eq!(s.len(), 6);
        assert_eq!(s[0].label, "Проверка IPv6");
        assert_eq!(s[5].label, "Профиль окружения");
        assert!(s.iter().all(|x| x.status == StepStatus::Waiting));
        assert_eq!(current_step(&s), None);
    }

    #[test]
    fn current_step_prefers_last_non_waiting() {
        let mut s = new_steps();
        set_step(&mut s, 0, StepStatus::Done, "доступен", None);
        set_step(&mut s, 1, StepStatus::Running, "", None);
        assert_eq!(current_step(&s), Some(1));
        set_step(&mut s, 1, StepStatus::Done, "5 мс", None);
        set_step(&mut s, 2, StepStatus::Running, "", Some(0.3));
        assert_eq!(current_step(&s), Some(2));
        // a later Done outranks an earlier Running (index order, per spec)
        set_step(&mut s, 3, StepStatus::Done, "работает", Some(1.0));
        assert_eq!(current_step(&s), Some(3));
    }

    #[test]
    fn status_int_mapping_is_stable() {
        assert_eq!(StepStatus::Waiting.to_int(), 0);
        assert_eq!(StepStatus::Running.to_int(), 1);
        assert_eq!(StepStatus::Done.to_int(), 2);
        assert_eq!(StepStatus::Error.to_int(), 3);
    }

    #[test]
    fn set_step_out_of_range_is_noop() {
        let mut s = new_steps();
        set_step(&mut s, 99, StepStatus::Done, "x", None);
        assert!(s.iter().all(|x| x.status == StepStatus::Waiting));
    }

    #[test]
    fn detail_helpers_cover_tri_states() {
        assert_eq!(ipv6_detail(Some(true)), "доступен");
        assert_eq!(ipv6_detail(Some(false)), "недоступен");
        assert_eq!(ipv6_detail(None), "не определён");
        assert_eq!(class_detail(Some(true)), "работает");
        assert_eq!(class_detail(Some(false)), "заблокирован");
        assert_eq!(class_detail(None), "не определён");
        assert_eq!(dns_detail(Some("DoH differs")), "DoH differs");
        assert_eq!(dns_detail(None), "без аномалий");
        assert_eq!(profile_detail(&[]), "сохранён");
        assert_eq!(profile_detail(&["IPv6 доступен".into()]), "IPv6 доступен");
        assert_eq!(clock_detail(None), "не определён");
        assert_eq!(clock_detail(Some(5)), "5 мс");
        assert!(clock_detail(Some(200000)).contains("NTP"));
    }

    #[test]
    fn combine_tcp_precedence() {
        assert_eq!(combine_tcp(Some(true), Some(false)), Some(true));
        assert_eq!(combine_tcp(Some(false), Some(false)), Some(false));
        assert_eq!(combine_tcp(Some(false), None), Some(false));
        assert_eq!(combine_tcp(None, None), None);
    }

    /// Synthetic Waiting -> Running -> Done run through the state machine, the
    /// same order the profiler thread drives it (no IO).
    #[test]
    fn full_run_walks_every_step_to_done() {
        let mut s = new_steps();
        for i in 0..6 {
            assert_eq!(s[i].status, StepStatus::Waiting);
            set_step(&mut s, i, StepStatus::Running, "", Some(0.0));
            assert_eq!(current_step(&s), Some(i));
            set_step(&mut s, i, StepStatus::Done, "ok", Some(1.0));
        }
        assert!(s.iter().all(|x| x.status == StepStatus::Done));
        assert_eq!(current_step(&s), Some(5));
    }

    /// The cancel path leaves the profile step unfinished; `current_step` still
    /// returns the last started row (island can render it before closing).
    #[test]
    fn cancel_leaves_later_steps_waiting() {
        let mut s = new_steps();
        set_step(&mut s, 0, StepStatus::Done, "доступен", None);
        set_step(&mut s, 1, StepStatus::Done, "5 мс", None);
        set_step(&mut s, 2, StepStatus::Running, "", Some(0.5));
        // cancel: profile step never started
        assert_eq!(current_step(&s), Some(2));
        assert_eq!(s[5].status, StepStatus::Waiting);
    }
}
