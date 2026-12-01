//! sing-box config generation, split out of config.rs (500-line file limit).
use super::{blacklist, whitelist, ParsedServer};
use crate::profile::{effective, protocol_name};
use serde_json::{json, Value};

/// TUN inbound built from settings (whole-system traffic, needs admin).
/// `mtu` is the layered effective MTU (user-explicit > profile > default).
fn tun_inbound(s: &crate::settings::Settings, mtu: u32) -> Value {
    let t = &s.tun;
    let mut address = vec![t.inet4_address.clone()];
    if t.ipv6 {
        address.push("fdfe:dcba:9876::1/126".to_string());
    }
    let mut tun = json!({
        "type": "tun", "tag": "tun-in", "interface_name": crate::guard::TUN_NAME,
        "address": address,
        "mtu": mtu,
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
        "server_port":url.port().unwrap_or(if kind == "https" {443} else if kind == "tls" {853} else {53})});
    // sing-box 1.14 rejects a detour to an empty direct outbound ("makes no sense").
    // direct is the default route, so only emit a detour when it is a real outbound (e.g. select).
    if detour != "direct" { v["detour"] = json!(detour); }
    if tag != "bootstrap" { v["domain_resolver"] = json!("bootstrap"); }
    if kind == "https" { v["path"] = json!(if url.path() == "/" {"/dns-query"} else {url.path()}); }
    v
}

fn build_dns(s: &crate::settings::Settings, strategy: &str) -> Option<Value> {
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
    Some(json!({"servers":servers, "rules":rules, "final":"remote", "strategy":strategy, "disable_cache":!d.cache}))
}

pub fn build_config() -> Value {
    build_config_with(&crate::settings::get())
}

pub fn build_config_with(s: &crate::settings::Settings) -> Value {
    let eff = effective(s);
    let bl = blacklist();
    let wl = whitelist();
    let mut outbounds: Vec<Value> = bl.iter().chain(wl.iter()).map(|sv| {
        let mut ob = sv.outbound.clone();
        // Policy overrides the generated copy, never the imported profile.
        if !s.security.allow_insecure && ob["tls"]["insecure"] == true {
            ob["tls"]["insecure"] = json!(false);
        }
        ob
    }).collect();
    // Order the automatic group by the profile's protocol priority. The manual
    // flow (Ping all -> pick -> Connect) is untouched: this only sets urltest's
    // initial try order, never a pinned selection.
    let priority = |list: &[ParsedServer]| -> Vec<String> {
        let tags: Vec<String> = list
            .iter()
            .map(|s| s.outbound["tag"].as_str().unwrap_or("").to_string())
            .collect();
        if eff.protocol_priority.is_empty() {
            return tags;
        }
        let protos: Vec<String> = list.iter().map(|s| protocol_name(&s.outbound)).collect();
        crate::profile::reorder_by_priority(
            tags.into_iter().zip(protos).collect(),
            &eff.protocol_priority,
        )
    };
    let bl_tags = priority(&bl);
    let wl_tags = priority(&wl);
    // direct outbound: target for bypass rules (LAN / .ru)
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({
        "type": "urltest", "tag": "auto",
        "outbounds": bl_tags.clone(),
        "url": "https://www.gstatic.com/generate_204",
        "interval": s.core.urltest_interval, "tolerance": s.core.urltest_tolerance
    }));
    // The white lists get their own automatic group, so the black list keeps
    // behaving exactly as before and the two lists never compete for a slot.
    if !wl_tags.is_empty() {
        outbounds.push(json!({
            "type": "urltest", "tag": "wl-auto",
            "outbounds": wl_tags.clone(),
            "url": "https://www.gstatic.com/generate_204",
            "interval": s.core.urltest_interval, "tolerance": s.core.urltest_tolerance
        }));
    }
    // selector on top: default = auto, user can pin any server via Clash API
    let mut select_tags = vec!["auto".to_string()];
    if !wl_tags.is_empty() {
        select_tags.push("wl-auto".to_string());
    }
    select_tags.extend(bl_tags.iter().cloned());
    select_tags.extend(wl_tags.iter().cloned());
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
        inbounds.push(tun_inbound(&s, eff.mtu));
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
    if let Some(dns) = build_dns(&s, &eff.dns_strategy) {
        cfg["dns"] = dns;
        // 1.12+: a DNS section requires a default domain resolver for dial
        // fields (outbound / DNS-server / NTP hostnames). Resolve them via local DNS.
        cfg["route"]["default_domain_resolver"] = json!({
            "server": "bootstrap", "strategy": eff.dns_strategy
        });
    }
    if eff.ntp {
        // sing-box 1.14 NTP schema: enabled/server/server_port/interval/detour.
        // (The `enable`/`port`/`sync_interval`/`adjust_time` spelling is rejected
        // by this core build, so the proven field names are used.)
        cfg["ntp"] = json!({
            "enabled": true, "server": "time.cloudflare.com", "server_port": 123,
            "interval": "21600h", "detour": "direct"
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

/// One probe core that holds a whole chunk of the list behind a selector.
/// The bench switches the selector through the Clash API and measures every
/// server through the same core: a list of thousands of servers needs a few
/// processes instead of one process per server.
pub fn build_probe_config_bench(outbounds: &[Value], proxy_port: u16, api_port: u16) -> Value {
    let tags: Vec<String> = outbounds
        .iter()
        .map(|o| o["tag"].as_str().unwrap_or("").to_string())
        .collect();
    let mut obs: Vec<Value> = outbounds.iter().map(crate::security::probe_outbound).collect();
    obs.push(json!({ "type": "selector", "tag": "bench", "outbounds": tags }));
    json!({
        "log": { "level": "error" },
        "experimental": {
            "clash_api": crate::security::api_config(api_port)
        },
        "inbounds": [
            { "type": "mixed", "tag": "probe-in", "listen": "127.0.0.1", "listen_port": proxy_port }
        ],
        "outbounds": obs,
        "route": { "final": "bench" }
    })
}
