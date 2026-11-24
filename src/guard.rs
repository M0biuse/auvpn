//! Static WFP kill switch owned by the elevated application itself.
//! Static objects survive app exit/crash; BFE removes them on stop/shutdown.
//! Explicit release (user disconnect, setting off, or --guard-release) restores
//! networking. Drop never releases.
use anyhow::{ensure, Result};
use auvpn::{guard_controller::{Controller, PeerEvidence, State},
    guard_policy::Policy, guard_static::{Durable, native::Native}};
use std::path::Path;

pub const TUN_NAME: &str = "AUVPN-TUN";

pub struct Guard {
    controller: Controller<Durable<Native>>,
    evidence: PeerEvidence,
    identity: [u8; 32],
}
impl Guard {
    /// Arm the block without TUN permits. The store attests the protected install
    /// itself; the caller-supplied path must match it and is never trusted alone.
    pub fn install(core_path: &Path) -> Result<Self> {
        let native = Native::open().map_err(err)?;
        ensure!(core_path == native.core_path(), "kill switch: core path does not match the protected install");
        let identity = native.identity();
        let controller = Controller::recover(Durable::reopen(native)).map_err(err)?;
        let evidence = PeerEvidence { elevated: true, protected_install: true, core_verified: true };
        let mut guard = Self { controller, evidence, identity };
        guard.apply(None)?;
        Ok(guard)
    }
    fn apply(&mut self, tun_luid: Option<u64>) -> Result<()> {
        let policy = Policy { core_identity: self.identity, tun_luid };
        let desired = policy.compile().map_err(err)?;
        let (snapshot, _) = self.controller.status();
        if snapshot.state == State::Sealed && snapshot.filters == desired { return Ok(()); }
        let generation = snapshot.generation;
        self.controller.arm(&self.evidence, generation, &policy).map_err(err)
    }
    /// Core died or is stopping: drop TUN permits, keep the block.
    pub fn seal(&mut self) -> Result<()> { self.apply(None) }
    /// Core API is up and the TUN adapter exists: replace (never accumulate) permits.
    pub fn allow_tun(&mut self) -> Result<()> { self.apply(Some(tun_luid()?)) }
    /// Explicit user disconnect / setting off only.
    pub fn release(&mut self) -> Result<()> {
        let (snapshot, _) = self.controller.status();
        if snapshot.state == State::Released { return Ok(()); }
        let generation = snapshot.generation;
        self.controller.release(&self.evidence, generation).map_err(err)
    }
}
fn err(e: &'static str) -> anyhow::Error { anyhow::anyhow!("kill switch: {e}") }

fn tun_luid() -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::NetworkManagement::{IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH};
    let wide: Vec<u16> = std::ffi::OsStr::new(TUN_NAME).encode_wide().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    let code = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    ensure!(code == 0, "kill switch: TUN adapter {TUN_NAME} not found (0x{code:08x})");
    let value = unsafe { luid.Value };
    ensure!(value != 0, "kill switch: invalid TUN interface LUID");
    Ok(value)
}

pub fn validate(s: &crate::settings::Settings, admin: bool) -> Result<()> {
    if !s.security.kill_switch { return Ok(()); }
    ensure!(s.connection.mode == crate::settings::ConnMode::Tun && s.tun.auto_route,
        "Kill switch требует режим всего компьютера (full TUN) и auto_route. Selective apps не блокируются глобально.");
    ensure!(admin, "Kill switch требует права администратора. Перезапустите AUVPN от администратора.");
    for dns in [&s.dns.remote_dns, &s.dns.direct_dns, &s.dns.bootstrap_dns] {
        let endpoint = url::Url::parse(dns)?;
        ensure!(matches!(endpoint.scheme(), "https" | "tls" | "udp")
            && endpoint.host_str().is_some_and(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok())
            && endpoint.username().is_empty() && endpoint.password().is_none()
            && endpoint.query().is_none() && endpoint.fragment().is_none() && endpoint.port() != Some(0),
            "Kill switch: remote/direct/bootstrap DNS должны использовать IP endpoint, не local или домен.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_and_priorities() {
        use crate::settings::{Settings, ConnMode};
        let mut s = Settings::default(); s.security.kill_switch = true;
        for mode in [ConnMode::Proxy, ConnMode::SystemProxy, ConnMode::SelectiveApps, ConnMode::SelectiveBrowsers] {
            s.connection.mode = mode; assert!(validate(&s, true).is_err());
        }
        s.connection.mode = ConnMode::Tun;
        s.dns.remote_dns = "https://1.1.1.1/dns-query".into();
        s.dns.direct_dns = "udp://1.1.1.1".into(); s.dns.bootstrap_dns = "udp://1.1.1.1".into();
        assert!(validate(&s, false).is_err()); assert!(validate(&s, true).is_ok());
        for bad in ["", "local", "https://dns.example/dns-query", "udp://1.1.1.1:0"] {
            s.dns.bootstrap_dns = bad.into(); assert!(validate(&s, true).is_err());
        }
        s.dns.bootstrap_dns = "udp://[2606:4700:4700::1111]".into();
        assert!(validate(&s, true).is_ok());
        s.tun.auto_route = false; assert!(validate(&s, true).is_err());
    }
    #[test]
    fn install_requires_attestation_before_any_engine() {
        if !crate::elevate::is_elevated() {
            assert!(Guard::install(Path::new("C:\\nonexistent\\sing-box.exe")).is_err());
        }
    }
}