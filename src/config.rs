//! Config generation. Server list comes from the subscription parser
//! (fetch.rs + parse.rs); a small builtin set is the offline fallback.
//! The `auto` urltest group picks the fastest live server; the `select`
//! selector group on top lets the user pin a specific server manually.

use crate::parse::{self, ParsedServer};
use serde_json::json;
use std::collections::HashMap;
use std::sync::RwLock;
#[cfg(not(test))]
use std::sync::OnceLock;

pub fn data_dir() -> std::path::PathBuf {
    #[cfg(test)]
    {
        thread_local! { static DIR: std::path::PathBuf = std::env::temp_dir().join(format!("auvpn-isolated-{}-{:?}", std::process::id(), std::thread::current().id())); }
        return DIR.with(|p| { std::fs::create_dir_all(p).unwrap(); p.clone() });
    }
    #[cfg(not(test))]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                if parent.join("portable.flag").is_file() {
                    let dir = parent.join("data");
                    std::fs::create_dir_all(&dir).expect("portable data directory must be writable");
                    return dir;
                }
            }
        }
        let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        let dir = std::path::Path::new(&base).join("AUVPN");
        std::fs::create_dir_all(&dir).expect("create data dir");
        dir
    }
}

fn store() -> &'static RwLock<Vec<ParsedServer>> {
    #[cfg(test)]
    {
        thread_local! { static STORE: &'static RwLock<Vec<ParsedServer>> = Box::leak(Box::new(RwLock::new(Vec::new()))); }
        return STORE.with(|s| *s);
    }
    #[cfg(not(test))]
    {
        static STORE: OnceLock<RwLock<Vec<ParsedServer>>> = OnceLock::new();
        STORE.get_or_init(|| RwLock::new(Vec::new()))
    }
}

pub fn set_servers(list: Vec<ParsedServer>) {
    *store().write().unwrap() = list;
}

pub fn servers() -> Vec<ParsedServer> {
    store().read().unwrap().clone()
}

/// After a ping check: drop servers that failed (tested ping < 0) and sort the
/// rest by ping ascending (lowest first). Untested servers keep their relative
/// order and sink to the bottom. Never empties the list — if every tested
/// server failed, the original set is kept so there is still something to try.
pub fn reorder_by_ping(results: &HashMap<String, i64>) {
    let mut servers = store().write().unwrap();
    let mut kept: Vec<ParsedServer> = servers
        .iter()
        .filter(|s| !matches!(results.get(&s.tag), Some(&ms) if ms < 0))
        .cloned()
        .collect();
    if kept.is_empty() {
        kept = servers.clone();
    }
    // stable sort: known pings ascending, unknown (untested) last in place
    kept.sort_by_key(|s| {
        results.get(&s.tag).copied().filter(|&p| p >= 0).unwrap_or(i64::MAX)
    });
    *servers = kept;
}

/// Manually pinned server tag; None = automatic (urltest) mode.
/// Persisted so the choice survives restarts and list updates.
pub fn selection() -> Option<String> {
    let t = std::fs::read_to_string(data_dir().join("selection.txt")).ok()?;
    let t = t.trim().to_string();
    if t.is_empty() { None } else { Some(t) }
}

pub fn set_selection(tag: Option<&str>) {
    let _ = std::fs::write(data_dir().join("selection.txt"), tag.unwrap_or(""));
}

/// Load the cached subscription at startup; builtin fallback when empty.
pub fn init() {
    let cached = crate::fetch::load_cached()
        .map(|t| parse::parse_list(&t))
        .unwrap_or_default();
    if cached.is_empty() {
        set_servers(builtin());
    } else {
        set_servers(cached);
    }
}

/// Last-resort hardcoded servers (from BLACK_SS+All_RUS.txt) so the app
/// still works with no cache and no network.
fn builtin() -> Vec<ParsedServer> {
    let obs = vec![
        json!({
            "type": "hysteria2", "tag": "hy2-jp-minoh",
            "server": "129.225.181.46", "server_port": 8443,
            "password": "oracle_hy2_pass_2026",
            "tls": { "enabled": true, "server_name": "bing.com", "insecure": true }
        }),
        json!({
            "type": "hysteria2", "tag": "hy2-jp-shibuya",
            "server": "35.221.91.82", "server_port": 443,
            "password": "gG1JyjbJgDmEMvdTgcD9wVOS",
            "tls": { "enabled": true, "server_name": "www.microsoft.com", "insecure": true }
        }),
        json!({
            "type": "hysteria2", "tag": "hy2-kr-yongsan",
            "server": "34.64.134.170", "server_port": 443,
            "password": "gG1JyjbJgDmEMvdTgcD9wVOS",
            "tls": { "enabled": true, "server_name": "www.microsoft.com", "insecure": true }
        }),
        json!({
            "type": "hysteria2", "tag": "hy2-anycast-bg",
            "server": "185.151.243.186", "server_port": 443,
            "password": "29f90c01-02b6-0001-9249-e3558a9c73a4",
            "tls": { "enabled": true, "server_name": "piodr-ru-74sel.my-fade.cloud" }
        }),
    ];
    obs.into_iter()
        .map(|ob| {
            let tag = ob["tag"].as_str().unwrap_or("srv").to_string();
            let address = format!("{}:{}", ob["server"], ob["server_port"]);
            ParsedServer { tag, name: address.clone(), address, outbound: ob }
        })
        .collect()
}

#[path = "config_build.rs"]
mod build;
pub use build::{build_config, build_config_with, build_probe_config, build_probe_config_multi};


pub fn write_config() -> anyhow::Result<std::path::PathBuf> {
    crate::settings::validate(&crate::settings::get())?;
    let path = data_dir().join("config.json");
    let mut cfg = build_config();
    cfg["experimental"]["clash_api"].as_object_mut().unwrap().remove("secret");
    std::fs::write(&path, serde_json::to_string_pretty(&cfg)?)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{ConnMode, Settings};

    #[test]
    fn merged_snapshot_config_check_only() {
        let Ok(path) = std::env::var("AUVPN_SNAPSHOT") else { return };
        let mut text = std::fs::read_to_string(path).unwrap();
        if let Ok(second) = std::env::var("AUVPN_SNAPSHOT_SECOND") {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(second).unwrap());
        }
        let (list, stats) = parse::parse_list_with_stats(&text);
        assert!(!list.is_empty());
        println!("snapshot: accepted={}, rejected={}", list.len(), stats.rejected);
        set_servers(list);
        let path = write_config().unwrap();
        println!("check fixture: {}", path.display());
        crate::core::CoreManager::check_config(&path).unwrap();
    }

    #[test]
    fn routing_dns_check_matrix() {
        use crate::settings::{Settings, ConnMode, RoutingRule};
        set_servers(vec![ParsedServer { tag:"test".into(), name:"test".into(), address:"127.0.0.1:443".into(),
            outbound:json!({"type":"socks", "tag":"test", "server":"127.0.0.1", "server_port":443}) }]);
        let dir = std::env::temp_dir().join(format!("auvpn-matrix-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (mi, mode) in [ConnMode::Proxy, ConnMode::SystemProxy, ConnMode::Tun, ConnMode::SelectiveApps, ConnMode::SelectiveBrowsers].iter().enumerate() {
            for (di, dns) in ["", "https://1.1.1.1/dns-query", "https://dns.example/dns-query", "tls://1.1.1.1", "udp://8.8.8.8:5353"].iter().enumerate() {
                let mut s = Settings::default();
                s.connection.mode = *mode;
                s.connection.selected_apps = vec![r"C:\Apps\app.exe".into()];
                s.connection.selected_browsers = s.connection.selected_apps.clone();
                s.dns.remote_dns = dns.to_string();
                s.dns.direct_dns = "udp://8.8.8.8".into();
                s.dns.bootstrap_dns = "udp://1.1.1.1".into();
                s.dns.fakeip = *mode == ConnMode::Tun && !dns.is_empty();
                s.dns.cache = di % 2 == 0;
                for (i, (kind, value)) in [("domain","example.com"),("domain_suffix","example.org"),("domain_keyword","example"),("ip_cidr","10.0.0.0/8"),("process_name","app.exe"),("process_path",r"C:\Apps\app.exe")].iter().enumerate() {
                    s.routing.rules.push(RoutingRule { enabled:true, action:["proxy","direct","block"][i%3].into(), kind:kind.to_string(), value:value.to_string() });
                let cfg = build_config_with(&s);
                assert_eq!(cfg["dns"]["strategy"], s.dns.strategy);
                assert_eq!(cfg["dns"]["disable_cache"], !s.dns.cache);
                assert_eq!(cfg["route"]["default_domain_resolver"]["server"], "bootstrap");
                // direct is the default route: no detour on bootstrap/direct (sing-box rejects empty-direct detour);
                // only the remote resolver detours through the tunnel selector.
                assert!(cfg["dns"]["servers"][0]["detour"].is_null());
                let rd = &cfg["dns"]["servers"][1]["detour"];
                assert!(rd.is_null() || rd == "select"); // local remote has no detour
                assert!(cfg["dns"]["servers"][2]["detour"].is_null());
                assert_eq!(cfg["dns"]["servers"].as_array().unwrap().iter().any(|v| v["type"] == "fakeip"), s.dns.fakeip);
                let back: Settings = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
                assert_eq!(back, s);
                }
                crate::settings::validate(&s).unwrap();
                let cfg = build_config_with(&s);
                let path = dir.join(format!("mode-{mi}-dns-{di}.json"));
                std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
                let check = std::process::Command::new(crate::core::CoreManager::exe_path()).args(["check","-c"]).arg(&path).output().unwrap();
                assert!(check.status.success(), "{}: status={} stdout={} stderr={}", path.display(), check.status, String::from_utf8_lossy(&check.stdout), String::from_utf8_lossy(&check.stderr));
            }
        }
        println!("matrix: {}", dir.display());
    }
    #[test]
    fn selective_config_and_persistence() {
        set_servers(vec![ParsedServer { tag:"test".into(), name:"test".into(), address:"127.0.0.1:443".into(),
            outbound:json!({"type":"socks", "tag":"test", "server":"127.0.0.1", "server_port":443}) }]);
        use crate::settings::{Settings, ConnMode};
        for mode in [ConnMode::SelectiveApps, ConnMode::SelectiveBrowsers] {
            let mut s = Settings::default();
            s.connection.mode = mode;
            s.connection.selected_apps = vec![r"C:\Apps\app.exe".into()];
            s.connection.selected_browsers = vec![r"C:\Apps\chrome.exe".into()];
            let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
            assert_eq!(back, s);
            let cfg = build_config_with(&s);
            assert_eq!(cfg["inbounds"][1]["type"], "tun");
            assert!(cfg["inbounds"][0].get("set_system_proxy").is_none());
            assert_eq!(cfg["route"]["final"], "direct");
            assert_eq!(cfg["route"]["rules"][0]["action"], "hijack-dns");
            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert_eq!(rules[rules.len()-2]["process_path"], json!(s.connection.selected()));
            assert_eq!(rules.last().unwrap()["outbound"], "direct");
            let dir = std::env::temp_dir();
            let path = dir.join(format!("auvpn-selective-{mode:?}.json"));
            std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            let check = std::process::Command::new(crate::core::CoreManager::exe_path())
                .args(["check", "-c"]).arg(path).output().unwrap();
            assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
        }
        let s = Settings::default();
        assert_eq!(build_config_with(&s)["inbounds"].as_array().unwrap().len(), 1);
        let mut full = s.clone();
        full.connection.mode = ConnMode::Tun;
        assert_eq!(build_config_with(&full)["route"]["final"], "select");
        full.connection.mode = ConnMode::SelectiveApps;
        full.connection.selected_apps.clear();
        assert_eq!(build_config_with(&full)["route"]["rules"][0]["action"], "hijack-dns");
    }

    fn srv(tag: &str) -> ParsedServer {
        ParsedServer {
            tag: tag.into(),
            name: tag.into(),
            address: "1.2.3.4:443".into(),
            outbound: json!({ "type": "trojan", "tag": tag }),
        }
    }

    fn tags() -> Vec<String> {
        servers().iter().map(|s| s.tag.clone()).collect()
    }


    #[test]
    fn reorder_sorts_prunes_and_protects() {
        // 1. sort ascending + prune dead + untested sink to bottom
        set_servers(vec![srv("slow"), srv("dead"), srv("fast"), srv("mid"), srv("untested")]);
        let results: HashMap<String, i64> = [
            ("slow".to_string(), 800),
            ("dead".to_string(), -1),
            ("fast".to_string(), 120),
            ("mid".to_string(), 350),
        ]
        .into_iter()
        .collect();
        reorder_by_ping(&results);
        assert_eq!(tags(), vec!["fast", "mid", "slow", "untested"]);

        // 2. individual ping of one server: only it is judged, rest untouched
        set_servers(vec![srv("a"), srv("b"), srv("c")]);
        let one: HashMap<String, i64> = [("b".to_string(), -1)].into_iter().collect();
        reorder_by_ping(&one);
        assert_eq!(tags(), vec!["a", "c"]);

        // 3. all tested servers dead -> list must not be emptied
        set_servers(vec![srv("x"), srv("y")]);
        let all_dead: HashMap<String, i64> =
            [("x".to_string(), -1), ("y".to_string(), -1)].into_iter().collect();
        reorder_by_ping(&all_dead);
        assert_eq!(tags(), vec!["x", "y"]);

        // 4. equal pings keep stable relative order
        set_servers(vec![srv("p"), srv("q"), srv("r")]);
        let eq: HashMap<String, i64> =
            [("p".to_string(), 200), ("q".to_string(), 200), ("r".to_string(), 100)]
                .into_iter()
                .collect();
        reorder_by_ping(&eq);
        assert_eq!(tags(), vec!["r", "p", "q"]);
    }

    // --- environment-profile layering into generated config ---

    fn auto_group(cfg: &serde_json::Value) -> Vec<String> {
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "auto")
            .unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn profile_priority_reorders_urltest_group() {
        set_servers(parse::parse_list(
            "vless://uuid-1@example.com:443?security=reality&pbk=k&sid=a&sni=www.microsoft.com&fp=chrome#r\n\
             hy2://pass@example.org:443#h\n\
             trojan://pw@example.net:443#t",
        ));
        let mut s = Settings::default();
        // default (empty priority) keeps source order
        assert_eq!(auto_group(&build_config_with(&s)), vec!["vless-000", "hysteria2-001", "trojan-002"]);
        s.profile.protocol_priority = vec!["reality".into(), "trojan".into(), "hy2".into()];
        assert_eq!(auto_group(&build_config_with(&s)), vec!["vless-000", "trojan-002", "hysteria2-001"]);
    }

    #[test]
    fn ntp_block_only_when_skew_and_user_default() {
        set_servers(vec![srv("test")]);
        // no skew -> no ntp
        assert!(build_config_with(&Settings::default()).get("ntp").is_none());
        // large skew, user ntp untouched -> injected
        let mut s = Settings::default();
        s.profile.clock_skew_ms = Some(200_000);
        let cfg = build_config_with(&s);
        assert_eq!(cfg["ntp"]["server"], "time.cloudflare.com");
        assert_eq!(cfg["ntp"]["enabled"], true);
        // small skew -> not injected
        let mut s = Settings::default();
        s.profile.clock_skew_ms = Some(60_000);
        assert!(build_config_with(&s).get("ntp").is_none());
        // user explicitly enabled -> present regardless of skew
        let mut s = Settings::default();
        s.core.ntp_enabled = true;
        assert!(build_config_with(&s).get("ntp").is_some());
    }

    #[test]
    fn dns_ipv4_only_when_no_ipv6_and_user_default() {
        set_servers(vec![srv("test")]);
        let mut s = Settings::default();
        s.profile.ipv6_available = Some(false);
        let cfg = build_config_with(&s);
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        assert_eq!(cfg["route"]["default_domain_resolver"]["strategy"], "ipv4_only");
        // user-explicit strategy wins over the profile
        let mut s2 = Settings::default();
        s2.profile.ipv6_available = Some(false);
        s2.dns.strategy = "prefer_ipv6".into();
        assert_eq!(build_config_with(&s2)["dns"]["strategy"], "prefer_ipv6");
        // ipv6 available -> default untouched
        let mut s3 = Settings::default();
        s3.profile.ipv6_available = Some(true);
        assert_eq!(build_config_with(&s3)["dns"]["strategy"], "prefer_ipv4");
    }

    #[test]
    fn mtu_layering_profile_under_user() {
        set_servers(vec![srv("test")]);
        let tun_mtu = |s: &Settings| -> u64 {
            build_config_with(s)["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == "tun-in")
                .unwrap()["mtu"]
                .as_u64()
                .unwrap()
        };
        let mut s = Settings::default();
        s.connection.mode = ConnMode::Tun;
        s.profile.mtu = Some(1400);
        assert_eq!(tun_mtu(&s), 1400);
        // user-explicit mtu wins
        s.tun.mtu = 1500;
        assert_eq!(tun_mtu(&s), 1500);
    }

    /// Writes a full profile-applied config and validates it with the real
    /// core: `cargo test profile_applied_config_check -- --ignored`
    #[test]
    #[ignore]
    fn profile_applied_config_check() {
        use crate::profile::Profile;
        set_servers(parse::parse_list(
            "vless://uuid-1@example.com:443?security=reality&pbk=3VdUgU3u-Fsngmd5DHS3Mj1IRQyP67d64G4dNvgcogs&sid=abcd&sni=www.microsoft.com&fp=chrome#r\n\
             hy2://pass@example.org:443#h\n\
             trojan://pw@example.net:443#t",
        ));
        let mut s = Settings::default();
        s.connection.mode = ConnMode::Tun;
        s.profile = Profile {
            last_scan: Some(1_700_000_000_000),
            udp_blocked: Some(true),
            tcp443_ok: Some(true),
            ipv6_available: Some(false),
            clock_skew_ms: Some(300_000),
            loss_high: Some(false),
            protocol_priority: vec!["reality".into(), "trojan".into(), "ss".into(), "vmess".into(), "hy2".into(), "tuic".into()],
            mtu: None,
            summary: vec![],
        };
        let cfg = build_config_with(&s);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("run").join("config-check-profile.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        crate::core::CoreManager::check_config(&path).unwrap();
    }
}
