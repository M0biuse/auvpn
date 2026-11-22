//! Persistent BFE store. Construction is deployment-gated, never automatic from SCM.
//! Closing this nondynamic session does not release committed policy.
use super::{DurableBackend, Inventory, validate};
use crate::{guard_controller::Snapshot, guard_policy::{Filter, Action, Layer, Protocol}};
use std::{net::IpAddr, ptr::{null, null_mut}};
use windows_sys::{core::GUID, Win32::{Foundation::{HANDLE, LocalFree}, Security::Authorization::*,
    NetworkManagement::WindowsFilteringPlatform::*, System::Rpc::RPC_C_AUTHN_WINNT}};
#[path = "guard_persistent_codec.rs"] mod codec;
const PROVIDER: GUID = GUID::from_u128(0xc6a1a7d3_4d82_4eef_8b93_4ff44b6cb29a);
const SUBLAYER: GUID = GUID::from_u128(0xb0bcf560_fdb5_4a86_a09d_6aa0e113f14c);
const SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)";
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
fn same(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
fn check(code: u32, name: &'static str) -> Result<(), &'static str> { if code == 0 { Ok(()) } else { Err(name) } }
unsafe fn blob<'a>(b: &FWP_BYTE_BLOB) -> Result<&'a [u8], &'static str> {
    if b.size > 4096 || (b.size != 0 && b.data.is_null()) { return Err("invalid blob"); }
    if b.size == 0 { Ok(&[]) } else { Ok(std::slice::from_raw_parts(b.data, b.size as usize)) }
}
fn data(bytes: &mut [u8]) -> FWP_BYTE_BLOB { FWP_BYTE_BLOB { size: bytes.len() as u32, data: bytes.as_mut_ptr() } }
struct Security(*mut std::ffi::c_void);
impl Security {
    fn new() -> Result<Self, &'static str> {
        let mut sd = null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(SDDL).as_ptr(), 1, &mut sd, null_mut()) } == 0 {
            return Err("security descriptor");
        }
        Ok(Self(sd))
    }
}
impl Drop for Security { fn drop(&mut self) { unsafe { LocalFree(self.0); } } }
pub struct Native {
    engine: HANDLE, owner: [u8;32], identity: [u8;32], app: Vec<u8>, transaction: bool,
}
impl Native {
    /// No public attestation bypass. IPC/environment cannot supply a path or identity.
    pub fn open() -> Result<Self, &'static str> { super::readiness()?; unreachable!() }
    /// Internal bootstrap seam, not callable from external code. AppId must come from
    /// a verified protected core file; owner from protected install provisioning.
    #[allow(dead_code)]
    fn open_engine(owner: [u8;32], identity: [u8;32], app: Vec<u8>) -> Result<Self, &'static str> {
        if owner == [0;32] || identity == [0;32] || app.is_empty() || app.len() > 4096 { return Err("unverified mapping"); }
        let mut engine = null_mut();
        let session = FWPM_SESSION0 { txnWaitTimeoutInMSec: 2000, ..Default::default() };
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) }, "FwpmEngineOpen0")?;
        Ok(Self { engine, owner, identity, app, transaction: false })
    }
    fn require_transaction(&self) -> Result<(), &'static str> {
        if self.transaction { Ok(()) } else { Err("explicit transaction required") }
    }
    fn sublayer(&mut self, snapshot: &Snapshot) -> Result<(), &'static str> {
        let mut bytes = codec::encode(snapshot, &self.owner)?;
        let mut name = wide("AUVPN persistent guard v1"); let mut provider = PROVIDER;
        let sd = Security::new()?;
        let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, weight: u16::MAX,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT, providerKey: &mut provider, providerData: data(&mut bytes),
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() }, ..Default::default() };
        check(unsafe { FwpmSubLayerAdd0(self.engine, &sub, sd.0) }, "FwpmSubLayerAdd0")
    }
    /// Provision only an empty, collision-free namespace. Never adopt existing objects
    /// on ALREADY_EXISTS. Caller must separately authorize provisioning, not startup.
    #[allow(dead_code)]
    fn provision(&mut self) -> Result<(), &'static str> {
        self.begin()?;
        let result = (|| {
            let mut bytes = self.owner.to_vec(); let mut name = wide("AUVPN persistent guard v1");
            let mut service = wide("AUVPNGuard"); let sd = Security::new()?;
            let p = FWPM_PROVIDER0 { providerKey: PROVIDER, flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                providerData: data(&mut bytes), serviceName: service.as_mut_ptr(),
                displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() } };
            check(unsafe { FwpmProviderAdd0(self.engine, &p, sd.0) }, "FwpmProviderAdd0")?;
            self.sublayer(&Snapshot { generation: 0, state: crate::guard_controller::State::Released, filters: vec![] })
        })();
        if let Err(e) = result { let _ = self.abort(); return Err(e); }
        // Caller must discard this engine on lost commit acknowledgement.
        self.commit()
    }
    fn audit_namespace(&mut self) -> Result<Snapshot, &'static str> {
        unsafe {
            let mut p = null_mut();
            check(FwpmProviderGetByKey0(self.engine, &PROVIDER, &mut p), "FwpmProviderGetByKey0")?;
            let result = (|| {
                if p.is_null() || (*p).flags != FWPM_PROVIDER_FLAG_PERSISTENT || blob(&(*p).providerData)? != self.owner {
                    return Err("provider ownership/lifetime/disabled mismatch");
                }
                let expected = wide("AUVPNGuard");
                if (*p).serviceName.is_null() { return Err("provider service missing"); }
                for (i, c) in expected.iter().enumerate() {
                    if *(*p).serviceName.add(i) != *c { return Err("provider service mismatch"); }
                }
                Ok(())
            })();
            FwpmFreeMemory0((&mut p as *mut *mut FWPM_PROVIDER0).cast()); result?;
            self.audit_security(PROVIDER, 0)?;
            let mut sub = null_mut();
            check(FwpmSubLayerGetByKey0(self.engine, &SUBLAYER, &mut sub), "FwpmSubLayerGetByKey0")?;
            let result = (|| {
                if sub.is_null() || (*sub).flags != FWPM_SUBLAYER_FLAG_PERSISTENT || (*sub).weight != u16::MAX
                    || (*sub).providerKey.is_null() || !same(*(*sub).providerKey, PROVIDER) { return Err("sublayer ownership mismatch"); }
                codec::decode(blob(&(*sub).providerData)?, &self.owner)
            })();
            FwpmFreeMemory0((&mut sub as *mut *mut FWPM_SUBLAYER0).cast());
            self.audit_security(SUBLAYER, 1)?; result
        }
    }
    fn audit_security(&self, key: GUID, kind: u8) -> Result<(), &'static str> {
        use windows_sys::Win32::Security::*;
        unsafe {
            let mut sd = null_mut();
            let info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            let code = match kind {
                0 => FwpmProviderGetSecurityInfoByKey0(self.engine, &key, info, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd),
                1 => FwpmSubLayerGetSecurityInfoByKey0(self.engine, &key, info, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd),
                _ => FwpmFilterGetSecurityInfoByKey0(self.engine, &key, info, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd),
            };
            check(code, "WFP GetSecurityInfo")?;
            let mut text = null_mut(); let mut len = 0;
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, info, &mut text, &mut len);
            let result = if ok == 0 || text.is_null() { Err("security conversion") } else {
                let actual = String::from_utf16_lossy(std::slice::from_raw_parts(text, len.saturating_sub(1) as usize));
                if actual == SDDL { Ok(()) } else { Err("WFP object ACL/owner mismatch") }
            };
            if !text.is_null() { LocalFree(text.cast()); }
            FwpmFreeMemory0((&mut sd as *mut *mut std::ffi::c_void).cast()); result
        }
    }
    fn enumerate(&mut self, snapshot: Snapshot) -> Result<Inventory, &'static str> {
        let mut enumeration = null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, null(), &mut enumeration) }, "FwpmFilterCreateEnumHandle0")?;
        let result = (|| {
            let mut ids = vec![0; snapshot.filters.len()]; let mut total = 0usize;
            loop {
                let mut entries = null_mut(); let mut count = 0;
                let code = unsafe { FwpmFilterEnum0(self.engine, enumeration, 64, &mut entries, &mut count) };
                let page = (|| {
                    check(code, "FwpmFilterEnum0")?;
                    if count > 64 || (count != 0 && entries.is_null()) { return Err("invalid enum page"); }
                    for i in 0..count as usize { unsafe {
                        let ptr = *entries.add(i); if ptr.is_null() { return Err("null enum filter"); } let f = &*ptr;
                        let ours = !f.providerKey.is_null() && same(*f.providerKey, PROVIDER);
                        if !ours && !same(f.subLayerKey, SUBLAYER) { continue; }
                        if !ours || !same(f.subLayerKey, SUBLAYER) { return Err("foreign namespace collision"); }
                        let b = blob(&f.providerData)?;
                        let mut prefix = codec::encode(&snapshot, &self.owner)?; let n = prefix.len();
                        if b.len() != n+1 || b[..n] != prefix { return Err("filter metadata mismatch"); }
                        prefix.clear(); let index = b[n] as usize;
                        if index >= ids.len() || ids[index] != 0 || f.filterId == 0 { return Err("duplicate/unexpected filter"); }
                        self.matches(f, &snapshot.filters[index])?; self.audit_security(f.filterKey, 2)?;
                        ids[index] = f.filterId;
                    }}
                    Ok(())
                })();
                if !entries.is_null() { unsafe { FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast()); } }
                page?; total += count as usize;
                if total > 65536 { return Err("inventory bound exceeded"); }
                if count < 64 { break; }
            }
            if ids.contains(&0) { return Err("missing owned filter: refuse release/adoption"); }
            Ok(Inventory { snapshot, ids })
        })();
        check(unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enumeration) }, "FwpmFilterDestroyEnumHandle0")?;
        result
    }
    fn add(&mut self, s: &Filter, snapshot: &Snapshot, index: usize) -> Result<(), &'static str> {
        let mut metadata = codec::encode(snapshot, &self.owner)?; metadata.push(index as u8);
        let mut app_bytes = self.app.clone(); let mut app = data(&mut app_bytes);
        let mut v6 = FWP_BYTE_ARRAY16 { byteArray16: [0;16] };
        let conditions = self.conditions(s, &mut app, &mut v6)?;
        let mut conditions = conditions; let mut priority = s.priority; let mut provider = PROVIDER;
        let mut name = wide("AUVPN persistent exact filter v1"); let sd = Security::new()?;
        let f = FWPM_FILTER0 { flags: FWPM_FILTER_FLAG_PERSISTENT, providerKey: &mut provider,
            providerData: data(&mut metadata), layerKey: layer(s.layer), subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut priority } },
            numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 { r#type: if s.action == Action::Block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT }, ..Default::default() },
            ..Default::default() };
        check(unsafe { FwpmFilterAdd0(self.engine, &f, sd.0, null_mut()) }, "FwpmFilterAdd0")
    }
    fn conditions(&self, s: &Filter, app: &mut FWP_BYTE_BLOB, v6: &mut FWP_BYTE_ARRAY16) -> Result<Vec<FWPM_FILTER_CONDITION0>, &'static str> {
        let mut c = vec![];
        if let Action::CoreEndpoint { identity, endpoint } = &s.action {
            if *identity != self.identity { return Err("unmapped core identity"); }
            c.push(condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app }));
            c.push(condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: if endpoint.protocol == Protocol::Tcp { 6 } else { 17 } }));
            c.push(condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: endpoint.address.port() }));
            let (kind, value) = match endpoint.address.ip() {
                IpAddr::V4(ip) => (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: u32::from(ip) }),
                IpAddr::V6(ip) => { v6.byteArray16 = ip.octets(); (FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_VALUE0_0 { byteArray16: v6 }) }
            };
            c.push(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, kind, value));
        }
        Ok(c)
    }
    fn matches(&self, f: &FWPM_FILTER0, s: &Filter) -> Result<(), &'static str> {
        unsafe {
            if f.flags != FWPM_FILTER_FLAG_PERSISTENT || !same(f.layerKey, layer(s.layer))
                || f.weight.r#type != FWP_UINT64 || f.weight.Anonymous.uint64.is_null()
                || *f.weight.Anonymous.uint64 != s.priority
                || f.action.r#type != if s.action == Action::Block { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT } {
                return Err("filter flags/layer/weight/action mismatch");
            }
            let mut app_bytes = self.app.clone(); let mut app = data(&mut app_bytes);
            let mut v6 = FWP_BYTE_ARRAY16 { byteArray16: [0;16] }; let expected = self.conditions(s, &mut app, &mut v6)?;
            if f.numFilterConditions as usize != expected.len() || (!expected.is_empty() && f.filterCondition.is_null()) { return Err("condition count"); }
            for (i, e) in expected.iter().enumerate() {
                let c = &*f.filterCondition.add(i);
                if !same(c.fieldKey, e.fieldKey) || c.matchType != FWP_MATCH_EQUAL || c.conditionValue.r#type != e.conditionValue.r#type { return Err("condition key/type/match"); }
                let a = c.conditionValue.Anonymous; let b = e.conditionValue.Anonymous;
                let equal = match e.conditionValue.r#type {
                    FWP_UINT8 => a.uint8 == b.uint8, FWP_UINT16 => a.uint16 == b.uint16, FWP_UINT32 => a.uint32 == b.uint32,
                    FWP_BYTE_ARRAY16_TYPE => !a.byteArray16.is_null() && (*a.byteArray16).byteArray16 == (*b.byteArray16).byteArray16,
                    FWP_BYTE_BLOB_TYPE => !a.byteBlob.is_null() && blob(&*a.byteBlob)? == blob(&*b.byteBlob)?, _ => false,
                };
                if !equal { return Err("condition value mismatch"); }
            }
            Ok(())
        }
    }
}
fn layer(l: Layer) -> GUID { match l { Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6, Layer::ReceiveV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    Layer::ReceiveV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 } }
fn condition(key: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: key, matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}
impl DurableBackend for Native {
    fn begin(&mut self) -> Result<(), &'static str> {
        if self.transaction { return Err("nested transaction"); }
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "FwpmTransactionBegin0")?; self.transaction = true; Ok(())
    }
    fn inspect(&mut self) -> Result<Inventory, &'static str> { self.require_transaction()?; let s = self.audit_namespace()?; self.enumerate(s) }
    fn replace(&mut self, old: &Inventory, next: &Snapshot) -> Result<(), &'static str> {
        self.require_transaction()?; super::validate(next)?;
        let actual = self.inspect()?;
        if &actual != old || old.snapshot.generation.checked_add(1) != Some(next.generation) { return Err("stale inventory"); }
        // All deletion and addition is isolated until commit. Sublayer metadata is
        // replaced only after its references are removed, within this same transaction.
        for id in &actual.ids { check(unsafe { FwpmFilterDeleteById0(self.engine, *id) }, "FwpmFilterDeleteById0")?; }
        check(unsafe { FwpmSubLayerDeleteByKey0(self.engine, &SUBLAYER) }, "FwpmSubLayerDeleteByKey0")?;
        self.sublayer(next)?;
        for (i, f) in next.filters.iter().enumerate() { self.add(f, next, i)?; }
        let verified = self.inspect()?;
        if verified.snapshot != *next { return Err("replacement readback mismatch"); }
        Ok(())
    }
    fn commit(&mut self) -> Result<(), &'static str> {
        self.require_transaction()?; let code = unsafe { FwpmTransactionCommit0(self.engine) };
        if code == 0 { self.transaction = false; } check(code, "FwpmTransactionCommit0")
    }
    fn abort(&mut self) -> Result<(), &'static str> {
        self.require_transaction()?; let code = unsafe { FwpmTransactionAbort0(self.engine) };
        if code == 0 { self.transaction = false; } check(code, "FwpmTransactionAbort0")
    }
}
impl Drop for Native { fn drop(&mut self) { if !self.engine.is_null() { unsafe { FwpmEngineClose0(self.engine); } } } }
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn gate_never_opens_engine() { assert!(Native::open().is_err()); }
    #[test] fn foreign_guid_is_not_owned() { assert!(!same(PROVIDER, SUBLAYER)); }
}
