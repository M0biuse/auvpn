//! Bounded, versioned WFP metadata; not an IPC format or authorization token.
use crate::{guard_controller::{Snapshot, State}, guard_policy::{Action, Policy, Endpoint, Protocol}};
pub fn encode(s: &Snapshot, owner: &[u8;32]) -> Result<Vec<u8>, &'static str> {
    super::validate(s)?;
    let mut b = b"AUPW0001".to_vec(); b.extend(owner); b.extend(s.generation.to_le_bytes());
    b.push(if s.state == State::Released { 0 } else { 1 });
    let mut endpoints = vec![]; let mut identity = [0;32];
    for f in &s.filters { if let Action::CoreEndpoint { identity: id, endpoint } = &f.action {
        identity = *id; endpoints.push(endpoint);
    }}
    b.extend(identity); b.push(endpoints.len() as u8);
    for e in endpoints { let text = e.address.to_string(); b.push(text.len() as u8);
        b.extend(text.as_bytes()); b.push(if e.protocol == Protocol::Tcp { 6 } else { 17 }); }
    Ok(b)
}
pub fn decode(b: &[u8], owner: &[u8;32]) -> Result<Snapshot, &'static str> {
    if b.len() < 82 || b.len() > 4096 || &b[..8] != b"AUPW0001" || &b[8..40] != owner {
        return Err("unknown ownership metadata");
    }
    let generation = u64::from_le_bytes(b[40..48].try_into().unwrap());
    let identity = b[49..81].try_into().unwrap(); let count = b[81] as usize;
    if count > 32 { return Err("metadata endpoint bound"); }
    let mut pos = 82; let mut endpoints = vec![];
    for _ in 0..count {
        let n = *b.get(pos).ok_or("truncated metadata")? as usize; pos += 1;
        let text = b.get(pos..pos+n).ok_or("truncated endpoint")?; pos += n;
        let address = std::str::from_utf8(text).map_err(|_| "endpoint utf8")?.parse().map_err(|_| "endpoint syntax")?;
        let protocol = match b.get(pos) { Some(6) => Protocol::Tcp, Some(17) => Protocol::Udp, _ => return Err("protocol") }; pos += 1;
        endpoints.push(Endpoint { address, protocol });
    }
    if pos != b.len() { return Err("metadata trailing bytes"); }
    let s = match b[48] {
        0 if count == 0 && identity == [0;32] => Snapshot { generation, state: State::Released, filters: vec![] },
        1 => Snapshot { generation, state: State::Sealed, filters: Policy { core_identity: identity, endpoints }.compile()? },
        _ => return Err("metadata state"),
    };
    if encode(&s, owner)? != b { return Err("noncanonical metadata"); } Ok(s)
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn native_condition_validation_without_engine() {
        use super::super::*;
        let native = Native { engine: null_mut(), owner: [2;32], identity: [3;32],
            app: vec![1,2,3,4], transaction: false };
        for address in ["203.0.113.1:443", "[2001:db8::1]:53"] {
            for protocol in [Protocol::Tcp, Protocol::Udp] {
                let s = Policy { core_identity: [3;32], endpoints: vec![Endpoint {
                    address: address.parse().unwrap(), protocol }] }.compile().unwrap().pop().unwrap();
                let mut bytes = native.app.clone(); let mut app = data(&mut bytes);
                let mut ipv6 = FWP_BYTE_ARRAY16 { byteArray16: [0;16] };
                let mut conditions = native.conditions(&s, &mut app, &mut ipv6).unwrap();
                let mut priority = s.priority;
                let mut f = FWPM_FILTER0 { flags: FWPM_FILTER_FLAG_PERSISTENT,
                    layerKey: layer(s.layer),
                    weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut priority } },
                    action: FWPM_ACTION0 { r#type: FWP_ACTION_PERMIT, ..Default::default() },
                    numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(),
                    ..Default::default() };
                assert!(native.matches(&f, &s).is_ok());
                f.flags |= FWPM_FILTER_FLAG_DISABLED; assert!(native.matches(&f, &s).is_err());
                f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                f.numFilterConditions -= 1; assert!(native.matches(&f, &s).is_err());
                f.numFilterConditions += 1;
                conditions[2].conditionValue.Anonymous.uint16 = 999;
                assert!(native.matches(&f, &s).is_err());
                conditions[2].conditionValue.Anonymous.uint16 = 443;
                conditions[0].conditionValue.Anonymous.byteBlob = null_mut();
                assert!(native.matches(&f, &s).is_err());
                let mut unmapped = s.clone();
                if let Action::CoreEndpoint { identity, .. } = &mut unmapped.action { *identity = [4;32]; }
                assert!(native.conditions(&unmapped, &mut app, &mut ipv6).is_err());
            }
        }
        // Drop sees a null engine and invokes no Windows API.
        assert!(native.require_transaction().is_err());
    }
    #[test] fn ownership_compares_all_guid_bits_and_blob_bounds() {
        use super::super::*;
        let value = 0xc6a1a7d3_4d82_4eef_8b93_4ff44b6cb29au128;
        for bit in 0..128 { assert!(!same(PROVIDER, GUID::from_u128(value ^ (1u128 << bit)))); }
        assert!(same(PROVIDER, GUID::from_u128(value)));
        unsafe {
            assert!(blob(&FWP_BYTE_BLOB { size: 1, data: null_mut() }).is_err());
            assert!(blob(&FWP_BYTE_BLOB { size: 4097, data: null_mut() }).is_err());
            assert_eq!(blob(&FWP_BYTE_BLOB { size: 0, data: null_mut() }).unwrap(), &[]);
        }
    }
    #[test] fn sealed_dual_stack_roundtrip_and_invalid_state() {
        let s = Snapshot { generation: u64::MAX, state: State::Sealed,
            filters: Policy { core_identity: [3;32], endpoints: vec![
                Endpoint { address: "203.0.113.1:443".parse().unwrap(), protocol: Protocol::Tcp },
                Endpoint { address: "[2001:db8::1]:53".parse().unwrap(), protocol: Protocol::Udp },
            ] }.compile().unwrap() };
        let b = encode(&s, &[2;32]).unwrap();
        assert_eq!(decode(&b, &[2;32]).unwrap(), s);
        for n in 0..b.len() { assert!(decode(&b[..n], &[2;32]).is_err()); }
        for value in [0, 2, 255] { let mut bad = b.clone(); bad[48] = value;
            assert!(decode(&bad, &[2;32]).is_err()); }
        let mut bad = b; bad[81] = 33; assert!(decode(&bad, &[2;32]).is_err());
    }
    #[test] fn metadata_rejects_corruption_and_other_owner() {
        let s = Snapshot { generation: 9, state: State::Released, filters: vec![] };
        let b = encode(&s, &[1;32]).unwrap(); assert_eq!(decode(&b, &[1;32]).unwrap(), s);
        assert!(decode(&b, &[2;32]).is_err());
        for n in 0..b.len() { assert!(decode(&b[..n], &[1;32]).is_err()); }
        let mut extra = b; extra.push(0); assert!(decode(&extra, &[1;32]).is_err());
    }
}
