//! Exact allowlist for a future service-owned WFP transaction.
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol { Tcp, Udp }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint { pub address: SocketAddr, pub protocol: Protocol }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    // Adapter resolves this protected installation identity, never a client-supplied path.
    pub core_identity: [u8; 32],
    pub endpoints: Vec<Endpoint>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer { ConnectV4, ConnectV6, ReceiveV4, ReceiveV6 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    // All fields are AND conditions; never permit the entire core executable.
    CoreEndpoint { identity: [u8; 32], endpoint: Endpoint },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter { pub layer: Layer, pub priority: u64, pub action: Action }

impl Policy {
    pub fn compile(&self) -> Result<Vec<Filter>, &'static str> {
        if self.core_identity == [0; 32] || self.endpoints.is_empty() || self.endpoints.len() > 32 {
            return Err("invalid protected core identity or endpoint count");
        }
        let mut filters = vec![];
        for layer in [Layer::ConnectV4, Layer::ConnectV6, Layer::ReceiveV4, Layer::ReceiveV6] {
            filters.push(Filter { layer, priority: 1, action: Action::Block });
        }
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let ip = endpoint.address.ip();
            let invalid_v6 = matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some()
                || v.segments()[0] & 0xffc0 == 0xfe80 || endpoint.address.is_ipv6() && matches!(endpoint.address, SocketAddr::V6(a) if a.scope_id() != 0 || a.flowinfo() != 0));
            if endpoint.address.port() == 0 || ip.is_unspecified() || ip.is_loopback()
                || ip.is_multicast() || invalid_v6 || matches!(ip, IpAddr::V4(v) if v.is_broadcast()) {
                return Err("invalid external endpoint");
            }
            if self.endpoints[..index].contains(endpoint) { return Err("duplicate endpoint"); }
            filters.push(Filter {
                layer: if ip.is_ipv4() { Layer::ConnectV4 } else { Layer::ConnectV6 },
                priority: 100,
                action: Action::CoreEndpoint { identity: self.core_identity, endpoint: endpoint.clone() },
            });
        }
        Ok(filters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn policy() -> Policy {
        Policy { core_identity: [1; 32], endpoints: vec![Endpoint {
            address: "203.0.113.10:443".parse().unwrap(), protocol: Protocol::Tcp,
        }] }
    }
    #[test]
    fn exact_outbound_exception_and_dual_stack_default_deny() {
        let filters = policy().compile().unwrap();
        assert_eq!(filters.iter().filter(|f| f.action == Action::Block).count(), 4);
        assert_eq!(filters.len(), 5);
        assert_eq!(filters[4].layer, Layer::ConnectV4);
        assert!(filters[4].priority > filters[0].priority);
        assert!(matches!(&filters[4].action, Action::CoreEndpoint { endpoint, .. }
            if endpoint.address.port() == 443 && endpoint.protocol == Protocol::Tcp));
    }
    #[test]
    fn rejects_unbounded_or_ambiguous_exceptions() {
        for address in ["0.0.0.0:443", "127.0.0.1:443", "224.0.0.1:443", "255.255.255.255:443",
            "203.0.113.10:0", "[::]:443", "[::1]:443", "[::ffff:203.0.113.10]:443", "[fe80::1]:443"] {
            let mut p = policy(); p.endpoints[0].address = address.parse().unwrap();
            assert!(p.compile().is_err(), "{address}");
        }
        let mut p = policy(); p.endpoints.push(p.endpoints[0].clone());
        assert!(p.compile().is_err());
        p.endpoints.clear(); assert!(p.compile().is_err());
        let mut p = policy(); p.core_identity = [0; 32]; assert!(p.compile().is_err());
    }
}
