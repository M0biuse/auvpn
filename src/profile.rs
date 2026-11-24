//! Environment profile: the persisted data model (`Profile`) plus the
//! layering function that folds it under explicit user settings.
//!
//! Precedence is **user-explicit > profile > default**. "user-explicit" is
//! detected heuristically as *a field whose value differs from
//! `Settings::default()`* — the model stores no separate "touched" flag, so a
//! value equal to the default is treated as "not explicitly set" and the
//! profile may fill it. This is documented and unit-tested in `effective`.

use crate::settings::Settings;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Transport classes used for priority and reachability verdicts.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Class {
    Udp,
    Tcp443,
    TcpOther,
}

/// The persisted environment profile (a separate layer inside `Settings`).
/// Every field defaults to `None`/empty so a partial file backfills cleanly.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Profile {
    /// unix ms of the last successful scan; `None` = never scanned.
    pub last_scan: Option<u64>,
    /// QUIC/UDP egress verdict.
    pub udp_blocked: Option<bool>,
    pub tcp443_ok: Option<bool>,
    pub ipv6_available: Option<bool>,
    /// signed clock offset in ms from the NTP query.
    pub clock_skew_ms: Option<i64>,
    /// jitter/loss heuristic.
    pub loss_high: Option<bool>,
    /// protocol names best-first, e.g. ["reality","vless","trojan","hy2","tuic","ss","vmess"].
    pub protocol_priority: Vec<String>,
    pub mtu: Option<u16>,
    /// human-readable RU findings for the UI.
    pub summary: Vec<String>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            last_scan: None,
            udp_blocked: None,
            tcp443_ok: None,
            ipv6_available: None,
            clock_skew_ms: None,
            loss_high: None,
            protocol_priority: Vec::new(),
            mtu: None,
            summary: Vec::new(),
        }
    }
}

/// Canonical protocol name for an outbound, used for priority ranking.
/// VLESS+Reality is reported as "reality"; hysteria2 is normalised to "hy2".
pub fn protocol_name(ob: &Value) -> String {
    match ob["type"].as_str().unwrap_or("") {
        "vless" if ob["tls"]["reality"].is_object() => "reality".into(),
        "hysteria2" => "hy2".into(),
        other => other.to_string(),
    }
}

/// Transport class for reachability grouping.
pub fn class(ob: &Value) -> Class {
    let ty = ob["type"].as_str().unwrap_or("");
    if matches!(ty, "hysteria2" | "tuic") {
        return Class::Udp;
    }
    if matches!(ty, "vless" | "trojan" | "shadowsocks" | "ss" | "vmess")
        && ob["server_port"].as_u64() == Some(443)
    {
        return Class::Tcp443;
    }
    Class::TcpOther
}

/// Stable-sort `(tag, protocol)` pairs by their rank in `priority`.
/// Unknown protocols sink to the bottom but keep their relative order.
pub fn reorder_by_priority(items: Vec<(String, String)>, priority: &[String]) -> Vec<String> {
    let rank = |proto: &str| priority.iter().position(|p| p == proto).unwrap_or(usize::MAX);
    let mut indexed: Vec<(usize, (String, String))> = items.into_iter().enumerate().collect();
    indexed.sort_by(|a, b| rank(&a.1 .1).cmp(&rank(&b.1 .1)).then_with(|| a.0.cmp(&b.0)));
    indexed.into_iter().map(|(_, (tag, _))| tag).collect()
}

/// The effective values config generation must honour after layering.
#[derive(Clone, PartialEq, Debug)]
pub struct Effective {
    /// final TUN MTU (user value unless the profile fills a still-default field).
    pub mtu: u32,
    /// inject the sing-box `ntp` block into the generated config.
    pub ntp: bool,
    /// final DNS strategy.
    pub dns_strategy: String,
    /// protocol priority used to order the `auto` urltest group.
    pub protocol_priority: Vec<String>,
}

/// Fold the profile under explicit user settings (user-explicit > profile > default).
pub fn effective(s: &Settings) -> Effective {
    let d = Settings::default();
    let p = &s.profile;
    // MTU: only override while the user's value is still the untouched default.
    let mtu = if s.tun.mtu == d.tun.mtu && p.mtu.is_some() {
        u32::from(p.mtu.unwrap())
    } else {
        s.tun.mtu
    };
    // NTP: user toggle wins; otherwise a large measured skew enables it.
    let ntp = s.core.ntp_enabled || p.clock_skew_ms.is_some_and(|x| x.abs() > 120_000);
    // DNS strategy: only downgrade to ipv4_only while the user keeps the default
    // AND the scan proved IPv6 is unavailable.
    let dns_strategy = if s.dns.strategy == d.dns.strategy && p.ipv6_available == Some(false) {
        "ipv4_only".into()
    } else {
        s.dns.strategy.clone()
    };
    Effective {
        mtu,
        ntp,
        dns_strategy,
        protocol_priority: p.protocol_priority.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn profile_roundtrip_and_partial_backfill() {
        let full = Profile {
            last_scan: Some(1_700_000_000_000),
            udp_blocked: Some(true),
            tcp443_ok: Some(false),
            ipv6_available: Some(true),
            clock_skew_ms: Some(-250),
            loss_high: Some(false),
            protocol_priority: vec!["reality".into(), "hy2".into()],
            mtu: Some(1400),
            summary: vec!["UDP заблокирован".into()],
        };
        let json = serde_json::to_string(&full).unwrap();
        let back: Profile = serde_json::from_str(&json).unwrap();
        assert_eq!(full, back);
        // a partial object fills every missing field with defaults
        let partial: Profile = serde_json::from_str(r#"{"udpBlocked":true,"mtu":1450}"#).unwrap();
        assert_eq!(partial.udp_blocked, Some(true));
        assert_eq!(partial.mtu, Some(1450));
        assert_eq!(partial.last_scan, None);
        assert!(partial.protocol_priority.is_empty());
        assert!(partial.summary.is_empty());
    }

    #[test]
    fn settings_backfills_profile_section() {
        // an old settings file without a "profile" key still loads, all-None.
        let s: Settings = serde_json::from_str(r#"{"connection":{"port":3000}}"#).unwrap();
        assert_eq!(s.profile, Profile::default());
        assert_eq!(s.connection.port, 3000);
        // and a present section round-trips inside the whole settings blob.
        let mut cur = Settings::default();
        cur.profile.last_scan = Some(5);
        cur.profile.protocol_priority = vec!["hy2".into()];
        let back: Settings = serde_json::from_str(&serde_json::to_string(&cur).unwrap()).unwrap();
        assert_eq!(back.profile, cur.profile);
    }

    #[test]
    fn protocol_name_and_class_mapping() {
        assert_eq!(protocol_name(&json!({"type":"hysteria2"})), "hy2");
        assert_eq!(protocol_name(&json!({"type":"vless","tls":{"reality":{"public_key":"k"}}})), "reality");
        assert_eq!(protocol_name(&json!({"type":"vless","tls":{"enabled":true}})), "vless");
        assert_eq!(class(&json!({"type":"tuic"})), Class::Udp);
        assert_eq!(class(&json!({"type":"hysteria2"})), Class::Udp);
        assert_eq!(class(&json!({"type":"trojan","server_port":443})), Class::Tcp443);
        assert_eq!(class(&json!({"type":"ss","server_port":8388})), Class::TcpOther);
        assert_eq!(class(&json!({"type":"vless","server_port":2083})), Class::TcpOther);
    }

    #[test]
    fn reorder_sinks_unknown_but_keeps_relative_order() {
        let items = vec![
            ("a".to_string(), "ss".to_string()),
            ("b".to_string(), "hy2".to_string()),
            ("c".to_string(), "wireguard".to_string()),
            ("d".to_string(), "reality".to_string()),
        ];
        let priority = vec!["reality".to_string(), "hy2".to_string()];
        // reality(d), hy2(b) first; unknown ss(a)+wireguard(c) keep original order at the end.
        assert_eq!(reorder_by_priority(items, &priority), vec!["d", "b", "a", "c"]);
    }

    #[test]
    fn effective_defaults_when_no_profile() {
        let s = Settings::default();
        let e = effective(&s);
        assert_eq!(e.mtu, s.tun.mtu);
        assert!(!e.ntp);
        assert_eq!(e.dns_strategy, s.dns.strategy);
        assert!(e.protocol_priority.is_empty());
    }

    #[test]
    fn effective_profile_fills_only_untouched_defaults() {
        let mut s = Settings::default();
        s.profile.mtu = Some(1400);
        s.profile.clock_skew_ms = Some(200_000);
        s.profile.ipv6_available = Some(false);
        s.profile.protocol_priority = vec!["reality".into()];
        let e = effective(&s);
        assert_eq!(e.mtu, 1400); // user mtu was default -> profile fills it
        assert!(e.ntp); // skew > 120s
        assert_eq!(e.dns_strategy, "ipv4_only"); // ipv6 down + user default strategy
        assert_eq!(e.protocol_priority, vec!["reality".to_string()]);

        // user-explicit values beat the profile (field differs from default)
        let mut s2 = s.clone();
        s2.tun.mtu = 1500;
        s2.dns.strategy = "prefer_ipv6".into();
        s2.core.ntp_enabled = false;
        let e2 = effective(&s2);
        assert_eq!(e2.mtu, 1500);
        assert_eq!(e2.dns_strategy, "prefer_ipv6");
        assert!(e2.ntp); // still on via skew, since user never explicitly enabled ntp
    }

    #[test]
    fn effective_user_ntp_off_is_indistinguishable_from_default() {
        // small skew + user ntp default(false): stays off
        let mut s = Settings::default();
        s.profile.clock_skew_ms = Some(50_000);
        assert!(!effective(&s).ntp);
        // user explicitly enabled: on regardless of skew
        let mut s = Settings::default();
        s.core.ntp_enabled = true;
        assert!(effective(&s).ntp);
    }
}
