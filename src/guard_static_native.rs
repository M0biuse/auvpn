//! Static BFE store. Objects are added in a NON-dynamic session with flags = 0
//! (no FWPM_*_FLAG_PERSISTENT): static objects live until deleted, BFE stops, or
//! the system shuts down. Closing this session does not release committed policy.
use super::{DurableBackend, Inventory, validate};
use crate::{guard_controller::{Snapshot, State}, guard_policy::{Filter, Action, Layer}};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::{core::GUID, Win32::{Foundation::{HANDLE, LocalFree, FWP_E_PROVIDER_NOT_FOUND, FWP_E_ALREADY_EXISTS},
    Security::Authorization::*, NetworkManagement::WindowsFilteringPlatform::*, System::Rpc::RPC_C_AUTHN_WINNT}};
#[path = "guard_static_codec.rs"] mod codec;
const PROVIDER: GUID = GUID::from_u128(0xc6a1a7d3_4d82_4eef_8b93_4ff44b6cb29a);
const SUBLAYER: GUID = GUID::from_u128(0xb0bcf560_fdb5_4a86_a09d_6aa0e113f14c);
const SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)";
pub const ABSENT: &str = "no owned static guard objects";
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
/// WFP renders a protected DACL with the auto-inherited flag ("D:PAI") and maps
/// GENERIC_ALL to the object-specific full-access mask (0xf07ff). Normalize these
/// equivalent renderings before comparing. Fail-safe: any real policy deviation
/// (different owner/group, a non-privileged SID, a non-protected DACL) still
/// fails the match and refuses to arm.
fn canonical_sddl(s: &str) -> String {
    s.replace("D:PAI", "D:P").replace("0xf07ff", "GA")
}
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
    engine: HANDLE, owner: [u8;32], identity: [u8;32], app: Vec<u8>, core_path: PathBuf, transaction: bool,
}
impl Native {
    /// Attest the local install, then provision the namespace on first use.
    /// Existing objects must pass the full ownership audit; never adopted blindly.
    pub fn open() -> Result<Self, &'static str> {
        let mut native = Self::attested_engine()?;
        native.ensure_namespace()?;
        Ok(native)
    }
    /// Inspection/recovery path: requires an existing owned namespace.
    pub fn open_existing() -> Result<Self, &'static str> {
        let mut native = Self::attested_engine()?;
        if !native.provider_exists()? { return Err(ABSENT); }
        native.audit_namespace()?;
        Ok(native)
    }
    pub fn identity(&self) -> [u8; 32] { self.identity }
    pub fn core_path(&self) -> &Path { &self.core_path }
    fn attested_engine() -> Result<Self, &'static str> {
        let att = super::attest::attest()?;
        enable_object_privileges()?;
        let app = app_id(&att.core_path)?;
        Self::open_engine(att.owner, att.identity, app, att.core_path)
    }
    /// Non-dynamic session: committed objects are static and outlive this handle.
    fn open_engine(owner: [u8;32], identity: [u8;32], app: Vec<u8>, core_path: PathBuf) -> Result<Self, &'static str> {
        if owner == [0;32] || identity == [0;32] || app.is_empty() || app.len() > 4096 { return Err("unverified mapping"); }
        let mut engine = null_mut();
        let session = FWPM_SESSION0 { txnWaitTimeoutInMSec: 2000, ..Default::default() };
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) }, "FwpmEngineOpen0")?;
        Ok(Self { engine, owner, identity, app, core_path, transaction: false })
    }
    fn provider_exists(&mut self) -> Result<bool, &'static str> {
        let mut p = null_mut();
        let code = unsafe { FwpmProviderGetByKey0(self.engine, &PROVIDER, &mut p) };
        if !p.is_null() { unsafe { FwpmFreeMemory0((&mut p as *mut *mut FWPM_PROVIDER0).cast()); } }
        if code == 0 { return Ok(true); }
        if code == FWP_E_PROVIDER_NOT_FOUND as u32 { return Ok(false); }
        Err("FwpmProviderGetByKey0")
    }
    fn ensure_namespace(&mut self) -> Result<(), &'static str> {
        if self.provider_exists()? { return self.audit_namespace().map(|_| ()); }
        self.provision()
    }
    fn require_transaction(&self) -> Result<(), &'static str> {
        if self.transaction { Ok(()) } else { Err("explicit transaction required") }
    }
    fn sublayer(&mut self, snapshot: &Snapshot) -> Result<(), &'static str> {
        let mut bytes = codec::encode(snapshot, &self.owner)?;
        let mut name = wide("AUVPN static guard v1"); let mut provider = PROVIDER;
        let sd = Security::new()?;
        let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, weight: u16::MAX,
            flags: 0, providerKey: &mut provider, providerData: data(&mut bytes),
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() }, ..Default::default() };
        check(unsafe { FwpmSubLayerAdd0(self.engine, &sub, sd.0) }, "FwpmSubLayerAdd0")
    }
    /// Provision only an empty, collision-free namespace. ALREADY_EXISTS means a
    /// concurrent creator won the race: audit required, never adopt blindly.
    fn provision(&mut self) -> Result<(), &'static str> {
        self.begin()?;
        let result = (|| {
            let mut bytes = self.owner.to_vec(); let mut name = wide("AUVPN static guard v1");
            let sd = Security::new()?;
            let p = FWPM_PROVIDER0 { providerKey: PROVIDER, flags: 0,
                providerData: data(&mut bytes), serviceName: null_mut(),
                displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() } };
            let code = unsafe { FwpmProviderAdd0(self.engine, &p, sd.0) };
            let _ = std::fs::write(std::env::temp_dir().join("auvpn-wfp-diag.txt"), format!("FwpmProviderAdd0 code=0x{code:08x}\n"));
            if code == FWP_E_ALREADY_EXISTS as u32 { return Err("namespace already exists: audit required"); }
            check(code, "FwpmProviderAdd0")?;
            self.sublayer(&Snapshot { generation: 0, state: State::Released, filters: vec![] })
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
                if p.is_null() || (*p).flags != 0 || blob(&(*p).providerData)? != self.owner {
                    return Err("provider ownership/lifetime/disabled mismatch");
                }
                if !(*p).serviceName.is_null() { return Err("provider must not reference a service"); }
                Ok(())
            })();
            FwpmFreeMemory0((&mut p as *mut *mut FWPM_PROVIDER0).cast()); result?;
            self.audit_security(PROVIDER, 0)?;
            let mut sub = null_mut();
            check(FwpmSubLayerGetByKey0(self.engine, &SUBLAYER, &mut sub), "FwpmSubLayerGetByKey0")?;
            let result = (|| {
                if sub.is_null() { return Err("sublayer null"); }
                let s = &*sub;
                let pk_ok = !s.providerKey.is_null() && same(*s.providerKey, PROVIDER);
                // WFP reserves the top sublayer weights: a u16::MAX request is
                // stored as 0xFFEB. Ownership is anchored by providerKey + the
                // owner blob below, so accept the high range rather than an exact
                // value that WFP normalizes.
                if s.flags != 0 || s.weight < 0xFF00 || !pk_ok {
                    let _ = std::fs::write(std::env::temp_dir().join("auvpn-wfp-diag.txt"),
                        format!("sublayer flags={} weight={} pk_null={} pk_ok={}\n", s.flags, s.weight, s.providerKey.is_null(), pk_ok));
                    return Err("sublayer ownership mismatch");
                }
                codec::decode(blob(&s.providerData)?, &self.owner)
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
                let actual = String::from_utf16_lossy(std::slice::from_raw_parts(text, len.saturating_sub(1) as usize))
                    .trim_end_matches('\0').trim().to_string();
                if canonical_sddl(&actual) == canonical_sddl(SDDL) { Ok(()) } else {
                    let _ = std::fs::write(std::env::temp_dir().join("auvpn-wfp-diag.txt"),
                        format!("kind={kind}\nexpected={}\nactual={}\ncanon_exp={}\ncanon_act={}\n",
                            SDDL, actual, canonical_sddl(SDDL), canonical_sddl(&actual)));
                    Err("WFP object ACL/owner mismatch")
                }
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
        let mut luid = 0u64;
        let mut conditions = self.conditions(s, &mut app, &mut luid)?;
        let mut priority = s.priority; let mut provider = PROVIDER;
        let mut name = wide("AUVPN static guard filter v1"); let sd = Security::new()?;
        let f = FWPM_FILTER0 { flags: 0, providerKey: &mut provider,
            providerData: data(&mut metadata), layerKey: layer(s.layer), subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut priority } },
            numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 { r#type: if s.action.is_block() { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT }, ..Default::default() },
            ..Default::default() };
        check(unsafe { FwpmFilterAdd0(self.engine, &f, sd.0, null_mut()) }, "FwpmFilterAdd0")
    }
    fn conditions(&self, s: &Filter, app: &mut FWP_BYTE_BLOB, luid: &mut u64) -> Result<Vec<FWPM_FILTER_CONDITION0>, &'static str> {
        let mut c = vec![];
        match &s.action {
            Action::Block => {}
            Action::Loopback => {
                let mut cond = condition(FWPM_CONDITION_FLAGS, FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK });
                cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
                c.push(cond);
            }
            Action::Core { identity } => {
                if *identity != self.identity { return Err("unmapped core identity"); }
                c.push(condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app }));
            }
            Action::Tun { luid: value } => {
                *luid = *value;
                // Outbound: next hop of the route, not the local address interface.
                let key = if s.layer.is_connect() { FWPM_CONDITION_IP_NEXTHOP_INTERFACE } else { FWPM_CONDITION_IP_LOCAL_INTERFACE };
                c.push(condition(key, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: luid }));
            }
            Action::Dhcp { remote_port, local_port } => {
                c.push(condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: 17 }));
                c.push(condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *remote_port }));
                c.push(condition(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *local_port }));
            }
        }
        Ok(c)
    }
    fn matches(&self, f: &FWPM_FILTER0, s: &Filter) -> Result<(), &'static str> {
        unsafe {
            let want_action = if s.action.is_block() { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT };
            let w_ok = f.weight.r#type == FWP_UINT64 && !f.weight.Anonymous.uint64.is_null()
                && *f.weight.Anonymous.uint64 == s.priority;
            // BFE sets FWPM_FILTER_FLAG_INDEXED (0x40) on filters with indexable
            // conditions — a benign lookup optimization, not a policy change.
            // Reject every other flag (PERSISTENT/BOOTTIME/DISABLED/...).
            const FWPM_FILTER_FLAG_INDEXED: u32 = 0x40;
            if f.flags & !FWPM_FILTER_FLAG_INDEXED != 0 || !same(f.layerKey, layer(s.layer)) || !w_ok || f.action.r#type != want_action {
                let wv = if f.weight.Anonymous.uint64.is_null() { 0 } else { *f.weight.Anonymous.uint64 };
                let _ = std::fs::write(std::env::temp_dir().join("auvpn-wfp-diag.txt"),
                    format!("filter flags={} layer_ok={} wtype={} wval={} want_w={} action={} want_action={}\n",
                        f.flags, same(f.layerKey, layer(s.layer)), f.weight.r#type, wv, s.priority, f.action.r#type, want_action));
                return Err("filter flags/layer/weight/action mismatch");
            }
            let mut app_bytes = self.app.clone(); let mut app = data(&mut app_bytes);
            let mut luid = 0u64; let expected = self.conditions(s, &mut app, &mut luid)?;
            if f.numFilterConditions as usize != expected.len() || (!expected.is_empty() && f.filterCondition.is_null()) { return Err("condition count"); }
            for (i, e) in expected.iter().enumerate() {
                let c = &*f.filterCondition.add(i);
                if !same(c.fieldKey, e.fieldKey) || c.matchType != e.matchType || c.conditionValue.r#type != e.conditionValue.r#type { return Err("condition key/type/match"); }
                let a = c.conditionValue.Anonymous; let b = e.conditionValue.Anonymous;
                let equal = match e.conditionValue.r#type {
                    FWP_UINT8 => a.uint8 == b.uint8, FWP_UINT16 => a.uint16 == b.uint16, FWP_UINT32 => a.uint32 == b.uint32,
                    FWP_UINT64 => !a.uint64.is_null() && !b.uint64.is_null() && *a.uint64 == *b.uint64,
                    FWP_BYTE_BLOB_TYPE => !a.byteBlob.is_null() && blob(&*a.byteBlob)? == blob(&*b.byteBlob)?, _ => false,
                };
                if !equal { return Err("condition value mismatch"); }
            }
            Ok(())
        }
    }
}
/// Enable the privileges required to create SYSTEM-owned WFP objects with a
/// protected DACL. An elevated administrator holds these but they are disabled
/// by default; without SeRestorePrivilege, assigning owner/group SYSTEM fails
/// with ERROR_INVALID_OWNER (1307 / 0x51B). Verified on a live Windows run.
fn enable_object_privileges() -> Result<(), &'static str> {
    use windows_sys::Win32::{Foundation::{CloseHandle, LUID},
        Security::{AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES,
            SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken}};
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return Err("OpenProcessToken");
        }
        let mut result = Ok(());
        for name in ["SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeSecurityPrivilege"] {
            let w = wide(name);
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(null(), w.as_ptr(), &mut luid) == 0 { continue; }
            let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
            if AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut()) == 0 {
                result = Err("AdjustTokenPrivileges");
            }
        }
        CloseHandle(token);
        result
    }
}
fn app_id(path: &Path) -> Result<Vec<u8>, &'static str> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut raw = null_mut();
    check(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut raw) }, "FwpmGetAppIdFromFileName0")?;
    let result = (|| {
        if raw.is_null() { return Err("null AppId"); }
        let bytes = unsafe { blob(&*raw)? };
        if bytes.is_empty() { return Err("empty AppId"); }
        Ok(bytes.to_vec())
    })();
    unsafe { FwpmFreeMemory0((&mut raw as *mut *mut FWP_BYTE_BLOB).cast()); }
    result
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
        self.require_transaction()?; validate(next)?;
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
    fn destroy(&mut self, old: &Inventory) -> Result<(), &'static str> {
        self.require_transaction()?;
        let actual = self.inspect()?;
        if &actual != old { return Err("stale inventory"); }
        for id in &actual.ids { check(unsafe { FwpmFilterDeleteById0(self.engine, *id) }, "FwpmFilterDeleteById0")?; }
        check(unsafe { FwpmSubLayerDeleteByKey0(self.engine, &SUBLAYER) }, "FwpmSubLayerDeleteByKey0")?;
        check(unsafe { FwpmProviderDeleteByKey0(self.engine, &PROVIDER) }, "FwpmProviderDeleteByKey0")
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
#[cfg(test)]
#[path = "guard_static_native_tests.rs"]
mod tests;