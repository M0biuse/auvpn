//! Tests of the profiler module.
//! Kept in a separate file so the module itself stays inside the 500-line rule.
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
fn loss_high_needs_two_samples_of_one_class() {
    // one sample per class cannot measure jitter
    assert_eq!(loss_high(&[9]), None);
    assert_eq!(loss_high(&[9, 230]), Some(true));
    // inside a class both are stable
    assert_eq!(loss_high(&[9, 9, 10]), Some(false));
    assert_eq!(loss_high(&[230, 228, 232]), Some(false));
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
