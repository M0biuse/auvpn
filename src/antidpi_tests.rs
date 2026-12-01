//! Tests of the anti-DPI module.
//! Kept in a separate file so that the module itself stays inside the
//! 500-line rule.
use super::*;

#[test]
fn phases_have_labels_and_indicator_colors() {
    assert_eq!(Phase::Active.label(), "Работает");
    assert_eq!(Phase::Active.indicator(), 3);
    assert_eq!(Phase::Selecting.indicator(), 2);
    assert_eq!(Phase::Failed.indicator(), 4);
    assert_eq!(Phase::Off.indicator(), 1);
    assert_eq!(Phase::ServiceMissing.indicator(), 4);
}

#[test]
fn selection_round_trips_through_the_cache() {
    let sel = Selection {
        strategy: "fake_multisplit".into(),
        verdict: "PASS".into(),
        latency_ms: 420,
        selected_at: 1_700_000_000_000,
    };
    save(&sel).unwrap();
    assert_eq!(load(), Some(sel));
    clear();
    assert_eq!(load(), None);
}

#[test]
fn disabled_status_is_off() {
    let s = status(false);
    assert_eq!(s.phase, Phase::Off);
    assert!(s.headline.contains("выключен"));
}

#[test]
fn enabled_status_without_service_says_so() {
    // The service may well run on this machine: the state is built from
    // the answer given by the caller, not from the machine.
    let s = status_with(true, false);
    assert_eq!(s.phase, Phase::ServiceMissing);
    assert!(s.message.contains("Anti-DPI"));
    // and a request to a pipe that is not there fails with the same
    // reason instead of hanging
    let missing = request_on(r"\\.\pipe\auvpn-antidpi-test-missing", "rescan");
    assert!(missing.is_err());
}

#[test]
fn the_status_of_a_present_service_is_not_the_missing_one() {
    let s = status_with(true, true);
    assert_ne!(s.phase, Phase::ServiceMissing);
}

#[test]
fn a_disabled_module_never_blocks_the_tunnel() {
    // The bypass is off: the tunnel starts without it.
    assert!(prepare_tunnel_with(false, None).is_ok());
}

#[test]
fn an_enabled_module_without_a_strategy_blocks_the_tunnel() {
    // The user asked for the bypass: the tunnel must not start without
    // it, because the provider blocks the server itself.
    let error = prepare_tunnel_with(true, None).unwrap_err().to_string();
    assert!(error.contains("стратегия"));
}

#[test]
fn a_conflict_is_shown_to_the_user() {
    remember_conflicts(vec!["winws.exe:3856".into()]);
    let s = status_with(true, true);
    assert!(s.warning.contains("winws.exe"), "warning was: {}", s.warning);
    remember_conflicts(Vec::new());
}
