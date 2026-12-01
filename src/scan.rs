//! Fast server scan: the reachability stage and the protocol stage.
//!
//! The subscription of the upstream carries thousands of entries, and most of
//! them share one endpoint with a different credential or a different uTLS
//! fingerprint. A protocol probe of every entry is therefore both slow and
//! redundant, so the scan works in two stages:
//!
//!   1. the reachability stage: every unique endpoint is checked with a TCP
//!      handshake, many endpoints at a time. A server on an endpoint that does
//!      not answer cannot work, so it is dropped without a protocol probe;
//!   2. the protocol stage: the survivors are probed through the Clash delay
//!      API of a detached probe core, with the requests running in parallel.
//!
//! The first stage turns thousands of slow probes into hundreds of fast
//! handshakes: on the full list it removes most of the dead entries in a few
//! seconds.

use crate::parse::ParsedServer;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

/// How long one endpoint may take to answer.
pub const TCP_TIMEOUT: Duration = Duration::from_millis(1200);
/// How long the name of an endpoint may take to resolve.
pub const DNS_TIMEOUT: Duration = Duration::from_millis(1500);
/// How many endpoints are checked at the same time.
pub const ENDPOINT_WORKERS: usize = 32;

/// One network endpoint of the list.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    /// UDP protocols (hysteria2, tuic) answer over QUIC: a TCP handshake
    /// says nothing about them, so they skip the reachability stage.
    pub udp: bool,
    /// The tags of the servers that live on this endpoint.
    pub tags: Vec<String>,
}

/// Protocols that speak UDP. The share link calls hysteria2 "hy2", the core
/// calls it "hysteria2": both speak QUIC over UDP.
fn is_udp(outbound: &serde_json::Value) -> bool {
    matches!(outbound["type"].as_str(), Some("hysteria2" | "hy2" | "tuic"))
}

/// Group the servers of a list by endpoint. The same host:port is published
/// by several profiles of the upstream, and the reachability of the endpoint
/// is the same for all of them.
pub fn endpoints(servers: &[ParsedServer]) -> Vec<Endpoint> {
    let mut map: HashMap<(String, u16), Endpoint> = HashMap::new();
    for server in servers {
        let host = server.outbound["server"].as_str().unwrap_or_default().to_string();
        let port = server.outbound["server_port"].as_u64().unwrap_or(0) as u16;
        if host.is_empty() || port == 0 {
            continue;
        }
        let entry = map.entry((host.clone(), port)).or_insert_with(|| Endpoint {
            host,
            port,
            udp: is_udp(&server.outbound),
            tags: Vec::new(),
        });
        entry.tags.push(server.tag.clone());
    }
    let mut list: Vec<Endpoint> = map.into_values().collect();
    list.sort_by(|a, b| a.host.cmp(&b.host).then(a.port.cmp(&b.port)));
    list
}

/// Resolve the name of an endpoint, but not longer than `budget`.
///
/// `None` means the name did not answer in time. Such an endpoint stays
/// unknown and goes to the protocol stage untouched: a wrong "dead" verdict
/// would lose a working server.
fn resolve(host: &str, port: u16, budget: Duration) -> Option<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![SocketAddr::new(ip, port)]);
    }
    let (tx, rx) = mpsc::channel();
    let name = host.to_string();
    std::thread::spawn(move || {
        let addrs: Vec<SocketAddr> = (name.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.collect())
            .unwrap_or_default();
        let _ = tx.send(addrs);
    });
    match rx.recv_timeout(budget) {
        Ok(addrs) if !addrs.is_empty() => Some(addrs),
        _ => None,
    }
}

/// Does the endpoint answer at all?
///
/// `None` = unknown (the name did not resolve in time), `Some(true)` = alive,
/// `Some(false)` = the endpoint does not answer.
pub fn reachable(host: &str, port: u16, timeout: Duration) -> Option<bool> {
    let addrs = resolve(host, port, DNS_TIMEOUT)?;
    Some(addrs.iter().any(|a| TcpStream::connect_timeout(a, timeout).is_ok()))
}

/// Check every endpoint in parallel and return the verdict per endpoint.
pub fn probe_endpoints(
    eps: &[Endpoint],
    timeout: Duration,
    workers: usize,
    stop: &AtomicBool,
) -> Vec<Option<bool>> {
    let results: Mutex<Vec<Option<bool>>> = Mutex::new(vec![None; eps.len()]);
    let queue: Mutex<Vec<usize>> = Mutex::new((0..eps.len()).rev().collect());
    std::thread::scope(|scope| {
        for _ in 0..workers.max(1) {
            scope.spawn(|| loop {
                let index = {
                    let mut q = queue.lock().unwrap();
                    q.pop()
                };
                let Some(index) = index else { break };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let ep = &eps[index];
                // A UDP endpoint is not judged by a TCP handshake.
                let verdict = if ep.udp {
                    Some(true)
                } else {
                    reachable(&ep.host, ep.port, timeout)
                };
                results.lock().unwrap()[index] = verdict;
            });
        }
    });
    results.into_inner().unwrap()
}

/// The servers whose endpoint does not answer.
pub fn dead_tags(eps: &[Endpoint], verdicts: &[Option<bool>]) -> Vec<String> {
    eps.iter()
        .zip(verdicts)
        .filter(|(_, verdict)| **verdict == Some(false))
        .flat_map(|(ep, _)| ep.tags.iter().cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn server(tag: &str, kind: &str, host: &str, port: u16) -> ParsedServer {
        ParsedServer {
            tag: tag.into(),
            name: tag.into(),
            address: format!("{host}:{port}"),
            outbound: json!({ "type": kind, "tag": tag, "server": host, "server_port": port }),
        }
    }

    #[test]
    fn servers_of_one_endpoint_are_grouped() {
        let list = vec![
            server("a", "vless", "1.2.3.4", 443),
            server("b", "trojan", "1.2.3.4", 443),
            server("c", "hy2", "5.6.7.8", 8443),
        ];
        let eps = endpoints(&list);
        assert_eq!(eps.len(), 2);
        let first = eps.iter().find(|e| e.host == "1.2.3.4").unwrap();
        assert_eq!(first.tags, vec!["a", "b"]);
        assert!(!first.udp);
        let second = eps.iter().find(|e| e.host == "5.6.7.8").unwrap();
        assert!(second.udp, "hysteria2 speaks UDP");
    }

    #[test]
    fn a_list_without_endpoints_is_empty() {
        let list = vec![server("a", "vless", "", 0)];
        assert!(endpoints(&list).is_empty());
    }

    #[test]
    fn a_dead_endpoint_drops_every_server_on_it() {
        let eps = endpoints(&[
            server("a", "vless", "1.2.3.4", 443),
            server("b", "trojan", "1.2.3.4", 443),
            server("c", "vless", "5.6.7.8", 443),
        ]);
        let verdicts = vec![Some(false), Some(true)];
        let dead = dead_tags(&eps, &verdicts);
        assert_eq!(dead, vec!["a", "b"]);
    }

    #[test]
    fn an_unknown_endpoint_is_never_called_dead() {
        // a name that does not resolve in time must not lose a server
        let eps = endpoints(&[server("a", "vless", "no-such-host.invalid", 443)]);
        let verdicts = probe_endpoints(&eps, Duration::from_millis(50), 2, &AtomicBool::new(false));
        assert_eq!(verdicts.len(), 1);
        if verdicts[0].is_some() {
            assert!(!dead_tags(&eps, &verdicts).contains(&"a".to_string()));
        }
    }

    #[test]
    fn a_udp_endpoint_is_never_judged_by_tcp() {
        let eps = endpoints(&[server("a", "hy2", "127.0.0.1", 1)]);
        let verdicts = probe_endpoints(&eps, Duration::from_millis(50), 2, &AtomicBool::new(false));
        assert_eq!(verdicts, vec![Some(true)]);
    }
}
