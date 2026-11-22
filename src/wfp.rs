//! Dynamic ALE policy, not crash-persistent protection or a packet-layer firewall.
//! No persistent objects; never opened by unit tests. Core and loopback bypass this policy.
use anyhow::{ensure, Result};
use std::{os::windows::ffi::OsStrExt, path::Path, ptr::{null, null_mut}};
use windows_sys::{core::GUID, Win32::{Foundation::HANDLE,
    NetworkManagement::{WindowsFilteringPlatform::*, IpHelper::*, Ndis::NET_LUID_LH}}};

pub const TUN_NAME: &str = "AUVPN-TUN";
const SUBLAYER: GUID = GUID::from_u128(0xe72ace80_89d5_43a8_abb6_895bd1e9b346);
const ALLOW: u64 = 100;
const DENY: u64 = 1;
fn status(code: u32, operation: &str) -> Result<()> {
    ensure!(code == 0, "Windows WFP {operation}: 0x{code:08x}");
    Ok(())
}
fn wide(s: &std::ffi::OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }
fn condition(key: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: key, matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}
struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) { unsafe { FwpmFreeMemory0(&mut self.0 as *mut _ as *mut *mut _); } }
}

pub struct Guard { engine: HANDLE, tun_filters: Vec<u64> }
impl Guard {
    pub fn install(exe: &Path) -> Result<Self> {
        let mut app = AppId(null_mut());
        status(unsafe { FwpmGetAppIdFromFileName0(wide(exe.as_os_str()).as_ptr(), &mut app.0) }, "AppId")?;
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        let mut guard = Self { engine: null_mut(), tun_filters: Vec::new() };
        status(unsafe { FwpmEngineOpen0(null(), 10, null(), &session, &mut guard.engine) }, "open dynamic session")?;
        guard.transaction(|g| {
            let mut name = wide(std::ffi::OsStr::new("AUVPN dynamic kill switch"));
            let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, weight: u16::MAX,
                displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() }, ..Default::default() };
            status(unsafe { FwpmSubLayerAdd0(g.engine, &sub, null_mut()) }, "add sublayer")?;
            for layer in layers() {
                g.add(layer, ALLOW, FWP_ACTION_PERMIT, vec![condition(FWPM_CONDITION_ALE_APP_ID,
                    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app.0 })])?;
                let mut loopback = condition(FWPM_CONDITION_FLAGS, FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK });
                loopback.matchType = FWP_MATCH_FLAGS_ALL_SET;
                g.add(layer, ALLOW, FWP_ACTION_PERMIT, vec![loopback])?;
                // Soft permits respect other providers; unconditional block is hard by default.
                g.add(layer, DENY, FWP_ACTION_BLOCK, vec![])?;
            }
            Ok(())
        })?;
        Ok(guard)
    }
    fn transaction(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        status(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "begin")?;
        let result = f(self).and_then(|_| status(unsafe { FwpmTransactionCommit0(self.engine) }, "commit"));
        if result.is_err() {
            let abort = status(unsafe { FwpmTransactionAbort0(self.engine) }, "abort");
            if let Err(e) = abort { return Err(anyhow::anyhow!("{}; {e}", result.unwrap_err())); }
        }
        result
    }
    fn add(&self, layer: GUID, mut weight: u64, action: u32, mut conditions: Vec<FWPM_FILTER_CONDITION0>) -> Result<u64> {
        let mut name = wide(std::ffi::OsStr::new("AUVPN session filter"));
        let mut filter = FWPM_FILTER0 { layerKey: layer, subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut weight } },
            numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(), ..Default::default() };
        filter.action.r#type = action;
        let mut id = 0;
        status(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id) }, "add filter")?;
        Ok(id)
    }
    /// Remove stale TUN permits before core stop, retaining core/loopback/block filters.
    pub fn seal(&mut self) -> Result<()> {
        let ids = self.tun_filters.clone();
        self.transaction(|g| {
            for id in ids { status(unsafe { FwpmFilterDeleteById0(g.engine, id) }, "remove TUN permit")?; }
            Ok(())
        })?;
        self.tun_filters.clear();
        Ok(())
    }
    pub fn allow_tun(&mut self) -> Result<()> {
        let mut luid = NET_LUID_LH::default();
        status(unsafe { ConvertInterfaceAliasToLuid(wide(std::ffi::OsStr::new(TUN_NAME)).as_ptr(), &mut luid) }, "find TUN")?;
        let mut interface = unsafe { luid.Value };
        ensure!(interface != 0, "WFP: invalid TUN interface");
        let previous = self.tun_filters.clone();
        let mut ids = Vec::new();
        self.transaction(|g| {
            for (layer, key) in tun_layers() {
                ids.push(g.add(layer, ALLOW, FWP_ACTION_PERMIT, vec![condition(key,
                    FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut interface })])?);
            }
            for id in previous { status(unsafe { FwpmFilterDeleteById0(g.engine, id) }, "replace TUN permit")?; }
            Ok(())
        })?;
        self.tun_filters = ids;
        Ok(())
    }
    pub fn close(&mut self) -> Result<()> {
        if !self.engine.is_null() {
            status(unsafe { FwpmEngineClose0(self.engine) }, "close dynamic session")?;
            self.engine = null_mut();
            self.tun_filters.clear();
        }
        Ok(())
    }
}
impl Drop for Guard { fn drop(&mut self) { let _ = self.close(); } }
fn layers() -> [GUID; 4] {
    [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6]
}
fn tun_layers() -> [(GUID, GUID); 4] {
    // Match the outbound route's next hop, not the interface of the local address.
    // Unknown fields on reauthorization deliberately do not grant permission.
    [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_CONDITION_IP_NEXTHOP_INTERFACE),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_CONDITION_IP_NEXTHOP_INTERFACE),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_CONDITION_IP_LOCAL_INTERFACE),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_CONDITION_IP_LOCAL_INTERFACE)]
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
        assert!(ALLOW > DENY); assert_eq!(layers().len(), 4);
        assert_eq!(tun_layers().len(), layers().len());
        for bad in ["", "local", "https://dns.example/dns-query", "udp://1.1.1.1:0"] {
            s.dns.bootstrap_dns = bad.into(); assert!(validate(&s, true).is_err());
        }
        s.dns.bootstrap_dns = "udp://[2606:4700:4700::1111]".into();
        assert!(validate(&s, true).is_ok());
        s.tun.auto_route = false; assert!(validate(&s, true).is_err());
    }
}
