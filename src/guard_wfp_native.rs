//! Documented FWPM_*0 API. Explicit construction only, never a test fixture.
use super::Backend;
use crate::guard_policy::{Action, Filter, Layer, Protocol};
use std::{ffi::OsStr, net::IpAddr, os::windows::ffi::OsStrExt, path::Path, ptr::{null, null_mut}};
use windows_sys::{core::GUID, Win32::{Foundation::HANDLE,
    NetworkManagement::WindowsFilteringPlatform::*, System::Rpc::RPC_C_AUTHN_WINNT}};

const SUBLAYER: GUID = GUID::from_u128(0x684c74ce_5a78_49ec_bfce_a98664026499);
fn wide(s: &OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }
fn condition(key: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: key, matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}
fn layer(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::ReceiveV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::ReceiveV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError { pub operation: &'static str, pub code: u32 }
struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) {
        if !self.0.is_null() { unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()); } }
    }
}
pub struct Native {
    engine: HANDLE,
    app: AppId,
    identity: [u8; 32],
    last_error: Option<ApiError>,
}
impl Native {
    /// Caller must verify protected installation ACLs and map identity to this path.
    /// WFP AppId is a path identity, NOT a cryptographic executable hash.
    /// Opening this object touches live WFP and is forbidden in unit tests.
    pub fn open_verified(core_path: &Path, identity: [u8; 32]) -> Result<Self, ApiError> {
        if identity == [0; 32] || !core_path.is_absolute()
            || core_path.as_os_str().encode_wide().any(|c| c == 0) {
            return Err(ApiError { operation: "invalid protected core mapping", code: 87 });
        }
        let mut native = Self { engine: null_mut(), app: AppId(null_mut()), identity, last_error: None };
        let code = unsafe { FwpmGetAppIdFromFileName0(wide(core_path.as_os_str()).as_ptr(), &mut native.app.0) };
        native.check(code, "FwpmGetAppIdFromFileName0").map_err(|_| native.last_error.clone().unwrap())?;
        let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        let code = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut native.engine) };
        native.check(code, "FwpmEngineOpen0").map_err(|_| native.last_error.clone().unwrap())?;
        // Sublayer collision is an error, not permission to reuse someone else's objects.
        let mut name = wide(OsStr::new("AUVPN guard session"));
        let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, weight: u16::MAX,
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            ..Default::default() };
        let code = unsafe { FwpmSubLayerAdd0(native.engine, &sub, null_mut()) };
        native.check(code, "FwpmSubLayerAdd0").map_err(|_| native.last_error.clone().unwrap())?;
        Ok(native)
    }
    pub fn last_error(&self) -> Option<&ApiError> { self.last_error.as_ref() }
    fn check(&mut self, code: u32, operation: &'static str) -> Result<(), &'static str> {
        if code == 0 { return Ok(()); }
        self.last_error = Some(ApiError { operation, code });
        Err(operation)
    }
}
impl Backend for Native {
    fn begin(&mut self) -> Result<(), &'static str> {
        self.check(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "FwpmTransactionBegin0")
    }
    fn add(&mut self, spec: &Filter) -> Result<u64, &'static str> {
        let mut ipv6 = FWP_BYTE_ARRAY16 { byteArray16: [0; 16] };
        let mut conditions = vec![];
        if let Action::CoreEndpoint { identity, endpoint } = &spec.action {
            if *identity != self.identity { return Err("unmapped core identity"); }
            if !matches!((spec.layer, endpoint.address.ip()),
                (Layer::ConnectV4, IpAddr::V4(_)) | (Layer::ConnectV6, IpAddr::V6(_))) {
                return Err("endpoint layer mismatch");
            }
            conditions.push(condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: self.app.0 }));
            conditions.push(condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: match endpoint.protocol { Protocol::Tcp => 6, Protocol::Udp => 17 } }));
            conditions.push(condition(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: endpoint.address.port() }));
            let (kind, value) = match endpoint.address.ip() {
                // WFP UINT32 IPv4 address is host-order numeric, not network-order memory.
                IpAddr::V4(ip) => (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: u32::from(ip) }),
                IpAddr::V6(ip) => {
                    ipv6.byteArray16 = ip.octets();
                    (FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_VALUE0_0 { byteArray16: &mut ipv6 })
                }
            };
            conditions.push(condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, kind, value));
        }
        let mut weight = spec.priority;
        let mut name = wide(OsStr::new("AUVPN exact guard filter"));
        let mut filter = FWPM_FILTER0 { layerKey: layer(spec.layer), subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() },
            weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut weight } },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() { null_mut() } else { conditions.as_mut_ptr() },
            ..Default::default() };
        // Soft permit allows other providers to block; no CLEAR_ACTION_RIGHT bypass.
        filter.action.r#type = match spec.action { Action::Block => FWP_ACTION_BLOCK, _ => FWP_ACTION_PERMIT };
        let mut id = 0;
        self.check(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id) }, "FwpmFilterAdd0")?;
        Ok(id)
    }
    fn delete(&mut self, id: u64) -> Result<(), &'static str> {
        self.check(unsafe { FwpmFilterDeleteById0(self.engine, id) }, "FwpmFilterDeleteById0")
    }
    fn commit(&mut self) -> Result<(), &'static str> {
        self.check(unsafe { FwpmTransactionCommit0(self.engine) }, "FwpmTransactionCommit0")
    }
    fn abort(&mut self) -> Result<(), &'static str> {
        self.check(unsafe { FwpmTransactionAbort0(self.engine) }, "FwpmTransactionAbort0")
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        // Dynamic session teardown removes protection; this is NOT a durable adapter.
        if !self.engine.is_null() { unsafe { FwpmEngineClose0(self.engine); } }
    }
}
