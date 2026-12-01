//! Tests of the settings module.
//! Kept in a separate file so the module itself stays inside the 500-line rule.
use super::*;

#[test]
fn rejects_invalid_rules_and_keeps_state() {
    let base = get();
    let mut invalid = base.clone();
    invalid.routing.rules.push(RoutingRule::default());
    assert!(apply(invalid).is_err());
    assert_eq!(get(), base);
    let mut rule = RoutingRule { kind:"ip_cidr".into(), value:"10.0.0.0/99".into(), ..Default::default() };
    assert!(rule.validate().is_err());
    rule.value = "10.0.0.0/8".into();
    assert!(rule.validate().is_ok());
    let mut s = base;
    s.dns.bootstrap_dns = "udp://dns.example".into();
    assert!(validate(&s).is_err());
    s.dns.bootstrap_dns = "local".into();
    s.dns.remote_dns = "http://dns.example".into();
    assert!(validate(&s).is_err());
}
#[test]
fn failed_write_keeps_state() {
    let base = get();
    let tmp = path().with_extension("json.tmp");
    std::fs::create_dir(&tmp).unwrap();
    let mut changed = base.clone();
    changed.general.advanced = !changed.general.advanced;
    let result = apply(changed);
    std::fs::remove_dir(&tmp).unwrap();
    assert!(result.is_err());
    assert_eq!(get(), base);
}
#[test]
fn defaults_roundtrip_and_partial_fill() {
    let s = Settings::default();
    let json = serde_json::to_string(&s).unwrap();
    let back: Settings = serde_json::from_str(&json).unwrap();
    assert_eq!(s, back);
    // a partial file fills every missing field with defaults
    let partial: Settings = serde_json::from_str(r#"{"connection":{"port":3000}}"#).unwrap();
    assert_eq!(partial.connection.port, 3000);
    assert_eq!(partial.connection.mode, ConnMode::Proxy);
    assert_eq!(partial.routing, Routing::default());
    assert_eq!(partial.core.log_level, "info");
}

#[test]
fn effect_detection() {
    let base = Settings::default();
    // app-only changes never restart the core
    let mut app = base.clone();
    app.general.autostart = true;
    app.general.advanced = true;
    app.subscription.interval_min = 30;
    app.interface.theme = "light".into();
    app.security.kill_switch = false;
    assert_eq!(base.effect_to(&app), Effect::AppOnly);
    // any core-affecting change requires a restart
    let mut core = base.clone();
    core.connection.port = 3000;
    assert_eq!(base.effect_to(&core), Effect::RestartCore);
    let mut tun = base.clone();
    tun.connection.mode = ConnMode::Tun;
    assert_eq!(base.effect_to(&tun), Effect::RestartCore);
    let mut route = base.clone();
    route.routing.bypass_ru = true;
    assert_eq!(base.effect_to(&route), Effect::RestartCore);
    let mut dns = base.clone();
    dns.dns.remote_dns = "https://8.8.8.8/dns-query".into();
    assert_eq!(base.effect_to(&dns), Effect::RestartCore);
    let mut log = base.clone();
    log.core.log_level = "debug".into();
    assert_eq!(base.effect_to(&log), Effect::RestartCore);
}

#[test]
fn signature_ignores_app_only_sections() {
    let mut a = Settings::default();
    let mut b = Settings::default();
    a.general.autostart = true;
    b.subscription.interval_min = 999;
    b.interface.theme = "light".into();
    b.security.kill_switch = true;
    assert_eq!(a.core_signature(), b.core_signature());
}

// Single test: the store is global, scenarios run sequentially.
#[test]
fn apply_persists_and_reports_effect() {
    let base = Settings::default();
    assert_eq!(apply(base.clone()).unwrap(), Effect::AppOnly);
    let mut app = base.clone();
    app.general.advanced = true;
    assert_eq!(apply(app.clone()).unwrap(), Effect::AppOnly);
    assert!(get().general.advanced);
    let mut core = app.clone();
    core.connection.port = 4000;
    assert_eq!(apply(core).unwrap(), Effect::RestartCore);
    assert_eq!(get().connection.port, 4000);
    // persisted file reloads to the same value
    let reloaded: Settings =
        serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(reloaded.connection.port, 4000);
    // restore defaults so other runs start clean
    apply(base).unwrap();
}
