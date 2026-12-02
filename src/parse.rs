//! Share-link parser: ss / vmess / vless / trojan / hysteria2 → sing-box
//! outbound JSON. Handles the quirks of the BLACK_SS+All_RUS lists: stripped
//! base64 padding, percent-encoded credentials, legacy ss format, ws/grpc
//! transports, TLS/Reality/uTLS, salamander obfs.
//!
//! The public API and list-level logic live here; the per-protocol parsers and
//! their private helpers live in `parse_protocols.rs` (kept flat in `src/`).

use crate::source::Source;
use serde_json::{json, Value};
use std::collections::HashSet;

#[path = "parse_protocols.rs"]
mod parse_protocols;
use parse_protocols::{parse_hy2, parse_ss, parse_trojan, parse_vless, parse_vmess};

#[derive(Clone)]
pub struct ParsedServer {
    pub tag: String,
    pub name: String,
    pub address: String,
    pub outbound: Value,
}

/// Counts contain no endpoint or credential data.
#[derive(Default, Debug)]
pub struct ParseStats {
    pub entries: usize,
    pub rejected: usize,
    pub unsupported_scheme: usize,
}

pub fn parse_list(text: &str) -> Vec<ParsedServer> {
    parse_list_with_stats(text).0
}

/// Parse a list into sing-box outbounds. Every entry gets a unique internal
/// tag of the shape `{prefix}{type}-{NNN}`, where the prefix namespaces the
/// list (empty for the black list, `wl-` for the white lists) so both lists
/// can live in one config without colliding.
pub fn parse_list_for(text: &str, source: Source) -> (Vec<ParsedServer>, ParseStats) {
    parse_prefixed(text, source.tag_prefix())
}

/// Parse a list with an explicit tag prefix.
fn parse_prefixed(text: &str, prefix: &str) -> (Vec<ParsedServer>, ParseStats) {
    let mut stats = ParseStats::default();
    let mut out: Vec<ParsedServer> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        stats.entries += 1;
        let Some(mut s) = parse_link(line) else {
            stats.rejected += 1;
            if !matches!(line.split_once("://").map(|s| s.0),
                Some("ss" | "vmess" | "vless" | "trojan" | "hysteria2" | "hy2")) {
                stats.unsupported_scheme += 1;
            }
            continue;
        };
        let ob = &s.outbound;
        s.tag = format!(
            "{}{}-{:03}",
            prefix,
            ob["type"].as_str().unwrap_or("srv"),
            out.len()
        );
        s.outbound["tag"] = json!(s.tag);
        out.push(s);
    }
    (out, stats)
}

/// Parse the white lists.
///
/// The upstream publishes the same server under several profiles (the mobile
/// list is a subset of the full one), so an entry that repeats the same
/// endpoint and credentials collapses into a single row. The tag of a server
/// carries the profile, so the four profiles never collide in one config, and
/// the caption of the row shows the profile the server comes from.
pub fn parse_whitelist(profiles: &[(crate::whitelist::Profile, String)]) -> Vec<ParsedServer> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<ParsedServer> = Vec::new();
    for (profile, text) in profiles {
        let mut lines: Vec<&str> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if seen.insert(link_identity(line)) {
                lines.push(line);
            }
        }
        let (list, _) = parse_prefixed(&lines.join("\n"), &profile.tag_prefix());
        for mut server in list {
            server.name = crate::whitelist::clean_name(&server.name, profile);
            out.push(server);
        }
    }
    out
}

/// Identity of a share link: everything except the display name.
fn link_identity(line: &str) -> String {
    line.split('#').next().unwrap_or(line).to_string()
}

/// Preserve every supported entry in source order, assigning unique internal tags.
pub fn parse_list_with_stats(text: &str) -> (Vec<ParsedServer>, ParseStats) {
    parse_list_for(text, Source::Blacklist)
}

pub fn parse_link(line: &str) -> Option<ParsedServer> {
    let (scheme, _) = line.split_once("://")?;
    let mut s = match scheme {
        "vmess" => parse_vmess(line)?,
        "vless" => parse_vless(line)?,
        "trojan" => parse_trojan(line)?,
        "hysteria2" | "hy2" => parse_hy2(line)?,
        "ss" => parse_ss(line)?,
        _ => return None,
    };
    if s.name.is_empty() {
        s.name = format!("{} {}", scheme, s.outbound["server"].as_str().unwrap_or("?"));
    }
    s.address = format!(
        "{}:{}",
        s.outbound["server"].as_str().unwrap_or("?"),
        s.outbound["server_port"]
    );
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn unknown_utls_fingerprint_falls_back_to_the_core_default() {
        // the upstream publishes `fp=unsafe` and mangled `fp=chromefp=chrome`;
        // sing-box rejects the whole config because of one unknown fingerprint
        let link = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=unsafe";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["utls"]["fingerprint"], "chrome");
        let link = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=chromefp=chrome";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["utls"]["fingerprint"], "chrome");
        // a known fingerprint survives untouched
        let link = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=firefox";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["utls"]["fingerprint"], "firefox");
    }

    #[test]
    fn an_unknown_flow_drops_the_link_instead_of_the_config() {
        // the upstream published `flow=xtls-rprx-vision-udp443`: the core
        // does not know it and rejects the whole config because of it
        let link = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&flow=xtls-rprx-vision-udp443";
        assert!(parse_link(link).is_none(), "the link must be dropped");
        // a known flow survives
        let link = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&flow=xtls-rprx-vision";
        let s = parse_link(link).expect("the link must be parsed");
        assert_eq!(s.outbound["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn the_alpn_of_the_upstream_is_decoded_twice() {
        // the upstream encodes the value twice: the core would compare
        // "http%2F1.1" with the "http/1.1" of the server, the handshake
        // would fail and a working server would look dead
        let link = "vless://u@example.com:443?security=tls&alpn=http%252F1.1";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["alpn"], json!(["http/1.1"]));
        let link = "vless://u@example.com:443?security=tls&alpn=h2%252Chttp%252F1.1";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["alpn"], json!(["h2", "http/1.1"]));
        // a plain value stays as it is
        let link = "vless://u@example.com:443?security=tls&alpn=h2";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["tls"]["alpn"], json!(["h2"]));
    }

    #[test]
    fn vmess_ws_tls() {
        // real-shaped link with stripped padding
        let json = r#"{"v":"2","ps":"🇸🇬 Singapore | [BL]","add":"141.193.213.20","port":"8443","id":"bd67fcd2-ec34-40a6-aac6-67731f2d7011","aid":"0","net":"ws","type":"none","tls":"tls","sni":"matrix.phonicsindia.mobi","path":"/","host":"","scy":"auto","alpn":"","fp":"chrome"}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        let b64 = b64.trim_end_matches('=');
        let s = parse_link(&format!("vmess://{b64}")).unwrap();
        assert_eq!(s.outbound["type"], "vmess");
        assert_eq!(s.outbound["server"], "141.193.213.20");
        assert_eq!(s.outbound["server_port"], 8443);
        assert_eq!(s.outbound["tls"]["server_name"], "matrix.phonicsindia.mobi");
        assert_eq!(s.outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(s.outbound["transport"]["type"], "ws");
        assert_eq!(s.name, "🇸🇬 Singapore | [BL]");
        assert_eq!(s.address, "141.193.213.20:8443");
    }

    #[test]
    fn vmess_no_tls_tcp() {
        let json = r#"{"add":"39.108.113.127","id":"a625d148-e988-4008-b957-e9051a6371d2","port":"10086","scy":"auto","v":"2","net":"tcp","host":"","path":"/","tls":"none","ps":"test","aid":"0"}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        let s = parse_link(&format!("vmess://{b64}")).unwrap();
        assert!(s.outbound.get("tls").is_none());
        assert!(s.outbound.get("transport").is_none());
    }

    #[test]
    fn trojan_ws_insecure() {
        let link = "trojan://e7TTceggMwUMg%2BaFN%3AF4@172.66.47.18:443?security=tls&sni=APkD964o1oghlTghHt0L0Of.pAgeS.Dev&fp=chrome&type=ws&path=/tr/SIeRkg2QvR2Zcpu0SeEMow?ed=2560&allowInsecure=1#%F0%9F%8C%90%20Anycast";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["type"], "trojan");
        assert_eq!(s.outbound["password"], "e7TTceggMwUMg+aFN:F4");
        assert_eq!(s.outbound["tls"]["insecure"], true);
        assert_eq!(s.outbound["transport"]["type"], "ws");
        assert_eq!(s.name, "🌐 Anycast");
    }

    #[test]
    fn hysteria2_insecure() {
        let link = "hysteria2://gG1JyjbJgDmEMvdTgcD9wVOS@35.221.91.82:443?sni=www.microsoft.com&insecure=1#%F0%9F%87%AF%F0%9F%87%B5%20Japan";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["type"], "hysteria2");
        assert_eq!(s.outbound["password"], "gG1JyjbJgDmEMvdTgcD9wVOS");
        assert_eq!(s.outbound["tls"]["server_name"], "www.microsoft.com");
        assert_eq!(s.outbound["tls"]["insecure"], true);
        assert_eq!(s.name, "🇯🇵 Japan");
    }

    #[test]
    fn hysteria2_obfs() {
        let link = "hy2://pass@example.com:8443?obfs=salamander&obfs-password=obfspass&sni=example.com#n";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["obfs"]["type"], "salamander");
        assert_eq!(s.outbound["obfs"]["password"], "obfspass");
    }

    #[test]
    fn reality_without_fingerprint_requires_utls() {
        for fp in ["", "&fp=", "&fp=firefox"] {
            let link = format!("vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&pbk=fixture{fp}");
            let server = parse_link(&link).unwrap();
            assert_eq!(server.outbound["tls"]["utls"]["enabled"], true);
            assert_eq!(server.outbound["tls"]["utls"]["fingerprint"],
                if fp == "&fp=firefox" { "firefox" } else { "chrome" });
        }
        let server = parse_link("vless://fixture@example.com:443?security=tls").unwrap();
        assert!(server.outbound["tls"].get("utls").is_none());
    }

    #[test]
    fn vless_reality() {
        let link = "vless://uuid-123@example.com:443?type=tcp&security=reality&pbk=PUBKEY&sid=abcd&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#Reality";
        let s = parse_link(link).unwrap();
        assert_eq!(s.outbound["type"], "vless");
        assert_eq!(s.outbound["flow"], "xtls-rprx-vision");
        assert_eq!(s.outbound["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(s.outbound["tls"]["reality"]["short_id"], "abcd");
    }

    #[test]
    fn ss_sip002_and_legacy() {
        let cred = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:secretpass");
        let s = parse_link(&format!("ss://{cred}@1.2.3.4:8388#SIP002")).unwrap();
        assert_eq!(s.outbound["method"], "aes-256-gcm");
        assert_eq!(s.outbound["password"], "secretpass");
        assert_eq!(s.outbound["server"], "1.2.3.4");
        assert_eq!(s.outbound["server_port"], 8388);

        let full = base64::engine::general_purpose::STANDARD.encode("chacha20-ietf-poly1305:pw@5.6.7.8:443");
        let s = parse_link(&format!("ss://{full}#legacy")).unwrap();
        assert_eq!(s.outbound["server"], "5.6.7.8");
        assert_eq!(s.outbound["method"], "chacha20-ietf-poly1305");
    }

    #[test]
    fn preserves_repeated_entries_and_skip_comments() {
        let link = "hysteria2://pw@example.com:443?sni=x#one";
        let text = format!("# comment\n{link}\n{link}\n\nnot-a-link\nvless://u@example.com:443?type=xhttp\n");
        let (list, stats) = parse_list_with_stats(&text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, list[1].name);
        assert_eq!(list[0].tag, "hysteria2-000");
        assert_eq!(list[1].tag, "hysteria2-001");
        assert_eq!(stats.entries, 4);
        assert_eq!(stats.rejected, 2);
        assert_eq!(stats.unsupported_scheme, 1);
        for s in list { assert_eq!(s.outbound["tag"], s.tag); }
    }

    #[test]
    fn vmess_query_overrides_preserve_entries() {
        let body = base64::engine::general_purpose::STANDARD_NO_PAD.encode(
            r#"{"add":"example.com","port":443,"id":"test","net":"ws","tls":"tls","fp":"edge","host":"example.com"}"#);
        let list = parse_list(&format!("vmess://{body}?fp=chrome\nvmess://{body}?fp=firefox\nvmess://{body}?fp=chrome#renamed"));
        assert_eq!(list.len(), 3);
        assert_eq!(list[1].outbound["tls"]["utls"]["fingerprint"], "firefox");
        assert_ne!(list[0].tag, list[2].tag);
        assert_eq!(list[0].outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_ne!(list[0].tag, list[1].tag);
    }

    #[test]
    fn import_preserves_transport_tls_and_cipher() {
        let text = "vless://u@example.com:443?type=ws&path=/a&security=tls&sni=a\nvless://u@example.com:443?type=ws&path=/b&security=tls&sni=a\nvless://u@example.com:443?type=ws&path=/a&security=tls&sni=b\nvless://u@example.com:443?security=tls&sni=a&type=ws&path=/a#renamed";
        let (list, stats) = parse_list_with_stats(text);
        assert_eq!(list.len(), 4);
        assert_eq!(stats.rejected, 0);
        let a = base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:pw");
        let b = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:pw");
        assert_eq!(parse_list(&format!("ss://{a}@example.com:443\nss://{b}@example.com:443")).len(), 2);
    }

    #[test]
    fn vless_raw_grpc_and_unsupported_options() {
        let raw = parse_link("vless://u@example.com:443?type=raw&packetEncoding=xudp").unwrap();
        assert!(raw.outbound.get("transport").is_none());
        assert_eq!(raw.outbound["packet_encoding"], "xudp");
        let grpc = parse_link("vless://u@example.com:443?type=grpc&serviceName=service").unwrap();
        assert_eq!(grpc.outbound["transport"]["service_name"], "service");
        for query in ["security=unknown", "encryption=unknown", "headerType=http", "packetEncoding=unknown"] {
            assert!(parse_link(&format!("vless://u@example.com:443?{query}")).is_none());
        }
    }

    #[test]
    fn subscription_snapshot_aggregate() {
        let Ok(path) = std::env::var("AUVPN_SNAPSHOT") else { return };
        let text = std::fs::read_to_string(path).unwrap();
        let (list, stats) = parse_list_with_stats(&text);
        let mut schemes = std::collections::BTreeMap::new();
        let mut old_seen = HashSet::new();
        let mut old_rejected = 0;
        let mut old_duplicates = 0;
        let mut query_vmess = 0;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            *schemes.entry(line.split_once("://").map(|s| s.0).unwrap_or("invalid")).or_insert(0) += 1;
            if line.starts_with("vmess://") && line.contains('?') {
                query_vmess += 1;
                old_rejected += 1;
                continue;
            }
            if let Some(s) = parse_link(line) {
                let ob = s.outbound;
                let cred = ob["uuid"].as_str().or_else(|| ob["password"].as_str()).unwrap_or("");
                let key = format!("{}|{}|{}|{}", ob["type"], ob["server"], ob["server_port"], cred);
                if !old_seen.insert(key) { old_duplicates += 1; }
            } else { old_rejected += 1; }
        }
        println!("aggregate: schemes={schemes:?}, entries={}, rejected={}, unsupported_scheme={}, kept={}, old_kept={}, old_rejected={}, old_duplicates={}, vmess_query={}", stats.entries, stats.rejected, stats.unsupported_scheme, list.len(), old_seen.len(), old_rejected, old_duplicates, query_vmess);
        assert_eq!(stats.entries, list.len() + stats.rejected);
    }

    #[test]
    fn unsupported_cipher_and_obfs_are_not_normalized() {
        let body = base64::engine::general_purpose::STANDARD_NO_PAD.encode(
            r#"{"add":"example.com","port":443,"id":"test","scy":"unsupported"}"#);
        assert!(parse_link(&format!("vmess://{body}")).is_none());
        assert!(parse_link("hy2://test@example.com:443?obfs=unsupported").is_none());
        assert!(parse_link("hy2://test@example.com:443?obfs=salamander").is_none());
    }

    #[test]
    fn unsupported_transport_skipped() {
        let link = "vless://u@h.com:443?type=xhttp&security=tls&sni=h.com#x";
        assert!(parse_link(link).is_none());
    }

    #[test]
    fn white_list_tags_are_namespaced() {
        let text = "vless://u@example.com:443?security=reality&pbk=k&sid=a#r\nhy2://pw@example.org:443#h";
        let (list, _) = parse_list_for(text, Source::Whitelist);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].tag, "wl-vless-000");
        assert_eq!(list[1].tag, "wl-hysteria2-001");
        assert_eq!(list[0].outbound["tag"], "wl-vless-000");
        // the black list keeps its historic tag shape
        let (bl, _) = parse_list_for(text, Source::Blacklist);
        assert_eq!(bl[0].tag, "vless-000");
    }

    #[test]
    fn white_list_collapses_overlapping_profiles() {
        // the same endpoint published by two profiles, plus one that differs
        // only in the uTLS fingerprint (a genuinely different outbound)
        let one = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=chrome#a";
        let same = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=chrome#b";
        let other_fp = "vless://u@example.com:443?security=reality&pbk=k&sid=a&sni=s.example.com&fp=firefox#c";
        let text = format!("{one}\n{same}\n{other_fp}\n# comment\n");
        let profile = crate::whitelist::PROFILES[0];
        let list = parse_whitelist(&[(profile, text)]);
        assert_eq!(list.len(), 2, "identical endpoints must collapse");
        assert_eq!(list[0].tag, "wl-mob-vless-000");
        assert_eq!(list[1].tag, "wl-mob-vless-001");
        assert_eq!(list[0].outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(list[1].outbound["tls"]["utls"]["fingerprint"], "firefox");
    }

    #[test]
    fn the_profiles_of_the_white_lists_never_collide() {
        let profiles: Vec<(crate::whitelist::Profile, String)> = crate::whitelist::PROFILES
            .iter()
            .enumerate()
            .map(|(i, p)| {
                (
                    *p,
                    format!("vless://u{i}@example.com:443?security=reality&pbk=k&sid=a#n\n"),
                )
            })
            .collect();
        let list = parse_whitelist(&profiles);
        assert_eq!(list.len(), crate::whitelist::PROFILES.len());
        let mut tags: Vec<&str> = list.iter().map(|s| s.tag.as_str()).collect();
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags.len(), list.len(), "two servers share a tag");
        // the row carries the profile of the server
        assert!(list[0].name.starts_with(crate::whitelist::PROFILES[0].label));
    }

    #[test]
    fn white_list_keeps_blank_and_comment_lines_out() {
        let profile = crate::whitelist::PROFILES[0];
        assert!(parse_whitelist(&[]).is_empty());
        assert!(parse_whitelist(&[(profile, "# profile-title: x\n# Количество: 0\n".into())]).is_empty());
    }
}
