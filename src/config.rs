//! Config generation. Server list comes from the subscription parser
//! (fetch.rs + parse.rs); a small builtin set is the offline fallback.
//! The `auto` urltest group picks the fastest live server; the `select`
//! selector group on top lets the user pin a specific server manually.

use crate::parse::{self, ParsedServer};
use serde_json::{json, Value};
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

/// TUN inbound built from settings (whole-system traffic, needs admin).
fn tun_inbound(s: &crate::settings::Settings) -> Value {
    let t = &s.tun;
    let mut address = vec![t.inet4_address.clone()];
    if t.ipv6 {
        address.push("fdfe:dcba:9876::1/126".to_string());
    }
    let mut tun = json!({
        "type": "tun", "tag": "tun-in", "interface_name": crate::wfp::TUN_NAME,
        "address": address,
        "mtu": t.mtu,
        "auto_route": t.auto_route || s.connection.mode.selective(),
        "strict_route": t.strict_route,
        "stack": t.stack
    });
    if t.bypass_private {
        // keep LAN/private ranges out of the tunnel (also 127/8 + broadcast)
        tun["route_exclude_address"] = json!([
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "127.0.0.0/8", "255.255.255.255/32"
        ]);
    }
    tun
}

fn dns_server(address: &str, tag: &str, detour: &str) -> Value {
    if address.trim().is_empty() || address == "local" { return json!({"type":"local", "tag":tag}); }
    let Ok(url) = url::Url::parse(address) else { return json!({"type":"local", "tag":tag}); };
    let kind = match url.scheme() { "tls" => "tls", "udp" => "udp", _ => "https" };
    let mut v = json!({"type":kind, "tag":tag, "server":url.host_str().unwrap_or("").trim_matches(['[',']']),
        "server_port":url.port().unwrap_or(if kind == "https" {443} else if kind == "tls" {853} else {53}), "detour":detour});
    if tag != "bootstrap" { v["domain_resolver"] = json!("bootstrap"); }
    if kind == "https" { v["path"] = json!(if url.path() == "/" {"/dns-query"} else {url.path()}); }
    v
}

fn build_dns(s: &crate::settings::Settings) -> Option<Value> {
    let d = &s.dns;
    let mut servers = vec![dns_server(&d.bootstrap_dns, "bootstrap", "direct"),
        dns_server(&d.remote_dns, "remote", "select"), dns_server(&d.direct_dns, "direct", "direct")];
    let mut rules = Vec::new();
    for rule in s.routing.rules.iter().filter(|r| r.enabled && r.kind != "ip_cidr") {
        let mut v = json!({});
        v[&rule.kind] = json!([crate::settings::validation::normalized(rule)]);
        if rule.action == "block" { v["action"] = json!("reject"); }
        else { v["action"] = json!("route"); v["server"] = json!(if rule.action == "direct" {"direct"} else if d.fakeip {"fakeip"} else {"remote"}); }
        rules.push(v);
    }
    if s.routing.bypass_ru { rules.push(json!({"domain_suffix":["ru","su","рф"], "action":"route", "server":"direct"})); }
    let domains: Vec<_> = s.routing.direct_domains.split([',',';',' ','\n','\r','\t']).filter(|d| !d.is_empty()).map(|d| crate::settings::validation::domain(d,true).unwrap_or_else(|_| d.into())).collect();
    if !domains.is_empty() { rules.push(json!({"domain_suffix":domains, "action":"route", "server":"direct"})); }
    if s.connection.mode.selective() {
        if !s.connection.selected().is_empty() { rules.push(json!({"process_path":s.connection.selected(), "action":"route", "server":"remote"})); }
        rules.push(json!({"action":"route", "server":"direct"}));
    }
    if d.fakeip {
        servers.push(json!({"type":"fakeip", "tag":"fakeip", "inet4_range":"198.18.0.0/15", "inet6_range":"fc00::/18"}));
        rules.push(json!({"query_type":["A","AAAA"], "action":"route", "server":"fakeip"}));
    }
    Some(json!({"servers":servers, "rules":rules, "final":"remote", "strategy":d.strategy, "disable_cache":!d.cache}))
}

pub fn build_config() -> Value {
    build_config_with(&crate::settings::get())
}

pub fn build_config_with(s: &crate::settings::Settings) -> Value {
    let mut outbounds: Vec<Value> = servers().into_iter().map(|sv| {
        let mut ob = sv.outbound;
        // Policy overrides the generated copy, never the imported profile.
        if !s.security.allow_insecure && ob["tls"]["insecure"] == true {
            ob["tls"]["insecure"] = json!(false);
        }
        ob
    }).collect();
    let mut tags: Vec<String> = outbounds
        .iter()
        .map(|o| o["tag"].as_str().unwrap_or("").to_string())
        .collect();
    // Only seed the automatic group's initial order; never persist a manual pin.
    if selection().is_none() {
        if let Some(seed) = crate::startup::seed() {
            if let Some(i) = tags.iter().position(|t| *t == seed) { let t = tags.remove(i); tags.insert(0, t); }
        }
    }
    // direct outbound: target for bypass rules (LAN / .ru)
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({
        "type": "urltest", "tag": "auto",
        "outbounds": tags,
        "url": "https://www.gstatic.com/generate_204",
        "interval": s.core.urltest_interval, "tolerance": s.core.urltest_tolerance
    }));
    // selector on top: default = auto, user can pin any server via Clash API
    let mut select_tags = vec!["auto".to_string()];
    select_tags.extend(tags);
    outbounds.push(json!({
        "type": "selector", "tag": "select",
        "outbounds": select_tags
    }));

    // inbounds: mixed always; system-proxy flag and TUN depend on mode
    let listen = if s.connection.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mut mixed = json!({
        "type": "mixed", "tag": "mixed-in",
        "listen": listen, "listen_port": s.connection.port
    });
    if s.connection.mode == crate::settings::ConnMode::SystemProxy {
        mixed["set_system_proxy"] = json!(true);
    }
    let mut inbounds = vec![mixed];
    if s.connection.mode.needs_tun() {
        inbounds.push(tun_inbound(&s));
    }

    // routing rules (bypass presets). Sniffing is a route action in 1.13+
    // (the legacy inbound `sniff` field was removed).
    let mut rules: Vec<Value> = Vec::new();
    if s.core.sniff {
        rules.push(json!({ "action": "sniff" }));
    }
    if s.connection.mode.needs_tun() {
        // TUN: intercept DNS so it goes through sing-box (no leaks, fakeip works)
        rules.push(json!({ "port": 53, "action": "hijack-dns" }));
    }
    for rule in s.routing.rules.iter().filter(|r| r.enabled) {
        let mut v = json!({});
        v[&rule.kind] = json!([crate::settings::validation::normalized(rule)]);
        if rule.action == "block" { v["action"] = json!("reject"); }
        else { v["action"] = json!("route"); v["outbound"] = json!(if rule.action == "direct" {"direct"} else {"select"}); }
        rules.push(v);
    }
    if s.routing.bypass_lan {
        rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }
    if s.routing.bypass_ru {
        rules.push(json!({ "domain_suffix": [".ru", ".su", ".рф"], "outbound": "direct" }));
    }
    // user-defined direct domains (comma/space/newline separated)
    let custom: Vec<String> = s.routing.direct_domains
        .split([',', ' ', '\n', '\r', ';', '\t'])
        .map(|d| d.trim().trim_start_matches('.').to_lowercase())
        .filter(|d| !d.is_empty())
        .map(|d| format!(".{d}"))
        .collect();
    if !custom.is_empty() {
        rules.push(json!({ "domain_suffix": custom, "outbound": "direct" }));
    }
    if s.routing.block_ads {
        rules.push(json!({ "rule_set": "ads", "action": "reject" }));
    }
    if s.connection.mode.selective() {
        if !s.connection.selected().is_empty() {
            rules.push(json!({"process_path": s.connection.selected(), "outbound": "select"}));
        }
        rules.push(json!({"outbound": "direct"}));
    }
    let mut route = json!({
        "final": if s.connection.mode.selective() { "direct" } else { "select" }, "find_process": true,
        "auto_detect_interface": true, "rules": rules
    });
    if s.routing.block_ads {
        route["rule_set"] = json!([{
            "type": "remote", "tag": "ads", "format": "binary",
            "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
            "download_detour": "direct"
        }]);
    }

    let mut experimental = json!({
        "clash_api": crate::security::api_config(9090)
    });
    if s.core.cache_file {
        experimental["cache_file"] = json!({ "enabled": true, "store_fakeip": s.dns.fakeip });
    }

    let mut cfg = json!({
        "log": { "level": s.core.log_level, "timestamp": true },
        "experimental": experimental,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route
    });
    if let Some(dns) = build_dns(&s) {
        cfg["dns"] = dns;
        // 1.12+: a DNS section requires a default domain resolver for dial
        // fields (outbound / DNS-server hostnames). Resolve them via local DNS.
        cfg["route"]["default_domain_resolver"] = json!({
            "server": "bootstrap", "strategy": s.dns.strategy
        });
    }
    if s.core.ntp_enabled {
        cfg["ntp"] = json!({
            "enabled": true, "server": "time.apple.com", "server_port": 123,
            "interval": "30m", "detour": "direct"
        });
    }
    if s.security.cert_store != "system" {
        cfg["certificate"] = json!({ "store": s.security.cert_store });
    }
    cfg
}

/// Minimal config for a detached per-server test core on dynamic ports.
/// Never touches the main tunnel (9090 / 2080).
pub fn build_probe_config(outbound: &Value, proxy_port: u16, api_port: u16) -> Value {
    json!({
        "log": { "level": "error" },
        "experimental": {
            "clash_api": crate::security::api_config(api_port)
        },
        "inbounds": [
            { "type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": proxy_port }
        ],
        "outbounds": [ crate::security::probe_outbound(outbound) ],
        "route": { "final": outbound["tag"] }
    })
}

/// One probe core holding many outbounds: the Clash delay API can test each
/// by tag, so a whole chunk of servers is pinged without respawning sing-box.
/// route.final is required for the delay API to work.
pub fn build_probe_config_multi(outbounds: &[Value], proxy_port: u16, api_port: u16) -> Value {
    json!({
        "log": { "level": "error" },
        "experimental": {
            "clash_api": crate::security::api_config(api_port)
        },
        "inbounds": [
            { "type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": proxy_port }
        ],
"outbounds": outbounds.iter().map(crate::security::probe_outbound).collect::<Vec<_>>(),
        "route": { "final": outbounds[0]["tag"] }
    })
}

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
                assert_eq!(cfg["dns"]["servers"][2]["detour"], "direct");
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
}
