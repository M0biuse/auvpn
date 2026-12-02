//! Per-protocol share-link parsers (ss / vmess / vless / trojan / hysteria2)
//! and the private helpers they share. Split out of `parse.rs` to keep each
//! file small; `parse_link` there dispatches into these `pub(crate)` fns.

use super::ParsedServer;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

// ---------- helpers ----------

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s: String = s.trim().chars().filter(|c| !c.is_whitespace()).collect();
    let s = s.replace('-', "+").replace('_', "/");
    let pad = (4 - s.len() % 4) % 4;
    let s = format!("{s}{}", "=".repeat(pad));
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn pct(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

fn flag(p: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|k| {
        p.get(*k)
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
    })
}

fn nonempty(s: Option<&str>) -> Option<String> {
    s.filter(|s| !s.is_empty()).map(|s| s.to_string())
}

/// The ALPN of a link.
///
/// The upstream encodes the value twice (`alpn=http%252F1.1`): the query
/// parser decodes it once, and the core would then compare "http%2F1.1" with
/// the "http/1.1" of the server — the handshake fails and the server looks
/// dead. One more decoding gives the core the value it expects.
fn alpn_list(p: &HashMap<String, String>) -> Vec<String> {
    p.get("alpn")
        .map(|a| {
            // The value is decoded first: the separator of the list is
            // encoded too ("h2%252Chttp%252F1.1").
            let decoded = pct(a);
            decoded
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// uTLS fingerprints the bundled sing-box understands. The upstream regularly
/// publishes values the core rejects (`unsafe`) or a mangled pair
/// (`chromefp=chrome`); a single bad outbound makes the core reject the whole
/// config, so every fingerprint is normalized here.
const UTLS_FINGERPRINTS: &[&str] = &[
    "chrome", "firefox", "edge", "safari", "ios", "android", "qq", "random", "randomized",
];

/// Map a raw `fp=` value onto a fingerprint the core accepts. A mangled value
/// keeps the intended fingerprint after the last "="; anything unknown falls
/// back to `chrome` — the core default — so the server stays usable.
fn fingerprint(raw: &str) -> &'static str {
    let raw = raw.trim().to_ascii_lowercase();
    let tail = raw.rsplit('=').next().unwrap_or("");
    UTLS_FINGERPRINTS
        .iter()
        .find(|k| **k == tail || **k == raw.as_str())
        .copied()
        .unwrap_or("chrome")
}

fn tls_obj(
    server_name: &str,
    insecure: bool,
    alpn: Vec<String>,
    fp: Option<&str>,
    reality: Option<(&str, &str)>,
) -> Value {
    let mut tls = json!({
        "enabled": true,
        "server_name": server_name,
        "insecure": insecure,
    });
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }
    if let Some(fp) = fp.filter(|f| !f.is_empty()) {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fingerprint(fp) });
    }
    if let Some((pbk, sid)) = reality {
        tls["reality"] = json!({ "enabled": true, "public_key": pbk, "short_id": sid });
    }
    tls
}

/// sing-box transport object; None = plain TCP. Unsupported kinds → skip config.
fn transport(kind: &str, path: &str, host: &str) -> Option<Option<Value>> {
    let path = if path.is_empty() { "/" } else { path };
    match kind {
        "" | "tcp" | "raw" | "none" => Some(None),
        "ws" => {
            let mut t = json!({ "type": "ws", "path": path });
            if !host.is_empty() {
                t["headers"] = json!({ "Host": host });
            }
            Some(Some(t))
        }
        "grpc" => Some(Some(json!({ "type": "grpc", "service_name": path.trim_start_matches('/') }))),
        "http" | "h2" => {
            let mut t = json!({ "type": "http", "path": path });
            if !host.is_empty() {
                t["host"] = json!([host]);
            }
            Some(Some(t))
        }
        "httpupgrade" => {
            let mut t = json!({ "type": "httpupgrade", "path": path });
            if !host.is_empty() {
                t["host"] = json!(host);
            }
            Some(Some(t))
        }
        _ => None, // xhttp etc. — not supported by sing-box
    }
}

fn port_of(v: &Value) -> Option<u16> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .filter(|p| *p > 0 && *p <= 65535)
        .map(|p| p as u16)
}

fn fragment_name(url: &Url) -> String {
    url.fragment().map(pct).unwrap_or_default()
}

fn host_port(url: &Url) -> Option<(String, u16)> {
    Some((url.host_str()?.to_string(), url.port()?))
}

// ---------- vmess ----------

pub(crate) fn parse_vmess(line: &str) -> Option<ParsedServer> {
    let body = line.strip_prefix("vmess://")?;
    let body = body.split('#').next()?;
    let (body, query) = body.split_once('?').unwrap_or((body, ""));
    let mut v: Value = serde_json::from_slice(&b64_decode(body)?).ok()?;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if matches!(key.as_ref(), "fp" | "sni" | "alpn") {
            v[key.as_ref()] = json!(value);
        }
    }
    let server = v["add"].as_str()?.to_string();
    let port = port_of(&v["port"])?;
    let uuid = v["id"].as_str()?.to_string();
    let aid = port_of(&v["aid"]).unwrap_or(0);
    let scy = match v["scy"].as_str().unwrap_or("auto") {
        "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" | "auto" => v["scy"].as_str().unwrap_or("auto"),
        _ => return None,
    };
    let net = v["net"].as_str().unwrap_or("tcp");
    let host = v["host"].as_str().unwrap_or("");
    let path = v["path"].as_str().unwrap_or("");
    let tr = transport(net, path, host)?;

    let mut ob = json!({
        "type": "vmess",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "security": scy,
        "alter_id": aid,
    });
    if v["tls"].as_str() == Some("tls") {
        let sni = nonempty(v["sni"].as_str()).unwrap_or_else(|| host.to_string());
        let alpn = v["alpn"]
            .as_str()
            .map(|a| {
                let decoded = pct(a);
                decoded
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let insecure = ["insecure", "allowInsecure", "skip-cert-verify"].iter().any(|k| {
            v[*k] == true || v[*k] == 1 || matches!(v[*k].as_str(), Some("1" | "true"))
        });
        ob["tls"] = tls_obj(&sni, insecure, alpn, v["fp"].as_str(), None);
    }
    if let Some(t) = tr {
        ob["transport"] = t;
    }
    Some(ParsedServer {
        tag: String::new(),
        name: v["ps"].as_str().unwrap_or("").to_string(),
        address: String::new(),
        outbound: ob,
    })
}

// ---------- vless ----------

pub(crate) fn parse_vless(line: &str) -> Option<ParsedServer> {
    let url = Url::parse(line).ok()?;
    let (server, port) = host_port(&url)?;
    let uuid = pct(url.username());
    if uuid.is_empty() {
        return None;
    }
    let p = query_map(&url);
    let tr = transport(
        p.get("type").map(String::as_str).unwrap_or("tcp"),
        p.get("serviceName").or_else(|| p.get("path")).map(String::as_str).unwrap_or(""),
        p.get("host").map(String::as_str).unwrap_or(""),
    )?;
    let mut ob = json!({
        "type": "vless",
        "server": server,
        "server_port": port,
        "uuid": uuid,
    });
    if let Some(flow) = nonempty(p.get("flow").map(String::as_str)) {
        // The core knows a fixed set of flows. A link with a flow it does
        // not know would break the whole config — one such link out of
        // thousands is enough — so the link is dropped instead.
        if !matches!(flow.as_str(), "xtls-rprx-vision") {
            return None;
        }
        ob["flow"] = json!(flow);
    }
    let security = p.get("security").map(String::as_str).unwrap_or("none");
    if !matches!(security, "" | "none" | "tls" | "reality")
        || p.get("encryption").is_some_and(|v| !matches!(v.as_str(), "" | "none"))
        || p.get("headerType").is_some_and(|v| !matches!(v.as_str(), "" | "none")) {
        return None;
    }
    if let Some(encoding) = p.get("packetEncoding") {
        ob["packet_encoding"] = match encoding.as_str() {
            "xudp" | "packetaddr" => json!(encoding),
            "none" | "" => json!(""),
            _ => return None,
        };
    }
    if security == "tls" || security == "reality" {
        let sni = nonempty(p.get("sni").map(String::as_str)).unwrap_or_else(|| server.clone());
        let reality = if security == "reality" {
            let pbk = p.get("pbk").filter(|s| !s.is_empty())?;
            Some((pbk.as_str(), p.get("sid").map(String::as_str).unwrap_or("")))
        } else {
            None
        };
        ob["tls"] = tls_obj(
            &sni,
            flag(&p, &["insecure", "allowInsecure"]),
            alpn_list(&p),
            p.get("fp").map(String::as_str).filter(|fp| !fp.is_empty())
                .or(if reality.is_some() { Some("chrome") } else { None }),
            reality,
        );
    }
    if let Some(t) = tr {
        ob["transport"] = t;
    }
    Some(ParsedServer {
        tag: String::new(),
        name: fragment_name(&url),
        address: String::new(),
        outbound: ob,
    })
}

// ---------- trojan ----------

pub(crate) fn parse_trojan(line: &str) -> Option<ParsedServer> {
    let url = Url::parse(line).ok()?;
    let (server, port) = host_port(&url)?;
    let password = pct(url.username());
    if password.is_empty() {
        return None;
    }
    let p = query_map(&url);
    let tr = transport(
        p.get("type").map(String::as_str).unwrap_or("tcp"),
        p.get("serviceName").or_else(|| p.get("path")).map(String::as_str).unwrap_or(""),
        p.get("host").map(String::as_str).unwrap_or(""),
    )?;
    let sni = nonempty(p.get("sni").map(String::as_str)).unwrap_or_else(|| server.clone());
    let mut ob = json!({
        "type": "trojan",
        "server": server,
        "server_port": port,
        "password": password,
        "tls": tls_obj(&sni, flag(&p, &["insecure", "allowInsecure"]), alpn_list(&p), p.get("fp").map(String::as_str), None),
    });
    if let Some(t) = tr {
        ob["transport"] = t;
    }
    Some(ParsedServer {
        tag: String::new(),
        name: fragment_name(&url),
        address: String::new(),
        outbound: ob,
    })
}

// ---------- hysteria2 ----------

pub(crate) fn parse_hy2(line: &str) -> Option<ParsedServer> {
    let url = Url::parse(line).ok()?;
    let (server, port) = host_port(&url)?;
    let password = pct(url.username());
    if password.is_empty() {
        return None;
    }
    let p = query_map(&url);
    let sni = nonempty(p.get("sni").map(String::as_str)).unwrap_or_else(|| server.clone());
    let mut ob = json!({
        "type": "hysteria2",
        "server": server,
        "server_port": port,
        "password": password,
        "tls": tls_obj(&sni, flag(&p, &["insecure", "allowInsecure"]), alpn_list(&p), None, None),
    });
    match p.get("obfs").map(String::as_str).unwrap_or("") {
        "" | "none" => {},
        "salamander" => {
            let op = nonempty(p.get("obfs-password").map(String::as_str))?;
            ob["obfs"] = json!({ "type": "salamander", "password": op });
        }
        _ => return None,
    }
    Some(ParsedServer {
        tag: String::new(),
        name: fragment_name(&url),
        address: String::new(),
        outbound: ob,
    })
}

// ---------- shadowsocks ----------

pub(crate) fn parse_ss(line: &str) -> Option<ParsedServer> {
    let body = line.strip_prefix("ss://")?;
    let (body, name) = match body.split_once('#') {
        Some((b, n)) => (b, pct(n)),
        None => (body, String::new()),
    };
    let (method, password, server, port) = if let Some((userinfo, hostpart)) = body.split_once('@') {
        // SIP002: ss://b64(method:password)@host:port[?plugin]
        let hostpart = hostpart.split('?').next().unwrap_or(hostpart);
        let decoded = String::from_utf8(b64_decode(&pct(userinfo))?).ok()?;
        let (m, pw) = decoded.split_once(':')?;
        let (h, p) = hostpart.rsplit_once(':')?;
        (m.to_string(), pw.to_string(), h.to_string(), p.parse::<u16>().ok()?)
    } else {
        // legacy: ss://b64(method:password@host:port)
        let decoded = String::from_utf8(b64_decode(body)?).ok()?;
        let (cred, hostport) = decoded.rsplit_once('@')?;
        let (m, pw) = cred.split_once(':')?;
        let (h, p) = hostport.rsplit_once(':')?;
        (m.to_string(), pw.to_string(), h.to_string(), p.parse::<u16>().ok()?)
    };
    if body.contains("plugin=") {
        return None; // plugins not supported in MVP
    }
    const METHODS: &[&str] = &[
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "none",
    ];
    if !METHODS.contains(&method.as_str()) || port == 0 {
        return None;
    }
    Some(ParsedServer {
        tag: String::new(),
        name,
        address: String::new(),
        outbound: json!({
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }),
    })
}
