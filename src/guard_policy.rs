//! Canonical kill-switch policy: default block with loopback/core/TUN/DHCP permits.
//! The verified core carries all user traffic, so it is permitted as a whole binary;
//! an exact-endpoint allowlist would break its DNS/DoH, NTP and rule-set fetches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// SHA-256 of the protected core file, resolved by the store, never client-supplied.
    pub core_identity: [u8; 32],
    /// TUN adapter LUID. None = sealed (core dead or not yet ready): no TUN permits.
    pub tun_luid: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer { ConnectV4, ConnectV6, ReceiveV4, ReceiveV6 }
impl Layer {
    pub fn is_connect(self) -> bool { matches!(self, Self::ConnectV4 | Self::ConnectV6) }
    pub fn is_v4(self) -> bool { matches!(self, Self::ConnectV4 | Self::ReceiveV4) }
}
pub const LAYERS: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::ReceiveV4, Layer::ReceiveV6];
pub const PERMIT: u64 = 100;
pub const BLOCK: u64 = 1;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    Loopback,
    Core { identity: [u8; 32] },
    Tun { luid: u64 },
    /// UDP only; ports and protocol match, never broadcast/unspecified addresses.
    Dhcp { remote_port: u16, local_port: u16 },
}
impl Action {
    pub fn is_block(self) -> bool { self == Self::Block }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter { pub layer: Layer, pub priority: u64, pub action: Action }

impl Policy {
    /// Reconstruct the policy from a filter set; compile() must then round-trip it.
    pub fn from_filters(filters: &[Filter]) -> Result<Policy, &'static str> {
        let mut identity = None;
        let mut tun = None;
        for f in filters {
            match f.action {
                Action::Core { identity: id } => {
                    if identity.is_some_and(|v| v != id) { return Err("mixed core identities"); }
                    identity = Some(id);
                }
                Action::Tun { luid } => {
                    if tun.is_some_and(|v| v != luid) { return Err("mixed TUN LUIDs"); }
                    tun = Some(luid);
                }
                _ => {}
            }
        }
        Ok(Policy { core_identity: identity.ok_or("missing core identity")?, tun_luid: tun })
    }
    pub fn compile(&self) -> Result<Vec<Filter>, &'static str> {
        if self.core_identity == [0; 32] { return Err("invalid protected core identity"); }
        if self.tun_luid == Some(0) { return Err("invalid TUN interface LUID"); }
        let mut filters = vec![];
        for layer in LAYERS {
            let permit = |action| Filter { layer, priority: PERMIT, action };
            filters.push(permit(Action::Loopback));
            filters.push(permit(Action::Core { identity: self.core_identity }));
            filters.push(permit(if layer.is_v4() {
                Action::Dhcp { remote_port: 67, local_port: 68 }
            } else {
                Action::Dhcp { remote_port: 547, local_port: 546 }
            }));
            if let Some(luid) = self.tun_luid { filters.push(permit(Action::Tun { luid })); }
            filters.push(Filter { layer, priority: BLOCK, action: Action::Block });
        }
        Ok(filters)
    }
}

#[cfg(test)]
#[path = "guard_policy_tests.rs"]
mod tests;