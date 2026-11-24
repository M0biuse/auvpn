use super::*;
use crate::guard_policy::Policy;

fn native() -> Native {
    Native { engine: null_mut(), owner: [2; 32], identity: [3; 32],
        app: vec![1, 2, 3, 4], core_path: PathBuf::from("C:\\protected\\sing-box.exe"), transaction: false }
}
fn with_filter<R>(n: &Native, s: &Filter, f: impl FnOnce(&mut FWPM_FILTER0, &mut Vec<FWPM_FILTER_CONDITION0>) -> R) -> R {
    let mut app_bytes = n.app.clone(); let mut app = data(&mut app_bytes);
    let mut luid = 0u64;
    let mut conditions = n.conditions(s, &mut app, &mut luid).unwrap();
    let mut priority = s.priority;
    let mut filter = FWPM_FILTER0 { flags: 0, layerKey: layer(s.layer),
        weight: FWP_VALUE0 { r#type: FWP_UINT64, Anonymous: FWP_VALUE0_0 { uint64: &mut priority } },
        action: FWPM_ACTION0 { r#type: if s.action.is_block() { FWP_ACTION_BLOCK } else { FWP_ACTION_PERMIT }, ..Default::default() },
        numFilterConditions: conditions.len() as u32, filterCondition: conditions.as_mut_ptr(),
        ..Default::default() };
    f(&mut filter, &mut conditions)
}

#[test]
fn open_requires_elevation() {
    if !crate::elevate::is_elevated() {
        assert!(Native::open().is_err());
        assert!(Native::open_existing().is_err());
    }
}

#[test]
fn foreign_guid_is_not_owned() {
    assert!(!same(PROVIDER, SUBLAYER));
    let value = 0xc6a1a7d3_4d82_4eef_8b93_4ff44b6cb29au128;
    for bit in 0..128 { assert!(!same(PROVIDER, GUID::from_u128(value ^ (1u128 << bit)))); }
    assert!(same(PROVIDER, GUID::from_u128(value)));
    unsafe {
        assert!(blob(&FWP_BYTE_BLOB { size: 1, data: null_mut() }).is_err());
        assert!(blob(&FWP_BYTE_BLOB { size: 4097, data: null_mut() }).is_err());
        assert_eq!(blob(&FWP_BYTE_BLOB { size: 0, data: null_mut() }).unwrap(), &[]);
    }
}

#[test]
fn every_compiled_filter_matches_its_static_shape() {
    let n = native();
    let filters = Policy { core_identity: [3; 32], tun_luid: Some(9) }.compile().unwrap();
    for s in &filters {
        with_filter(&n, s, |f, _| assert!(n.matches(f, s).is_ok(), "{s:?}"));
    }
}

#[test]
fn tampered_filters_are_rejected() {
    let n = native();
    let filters = Policy { core_identity: [3; 32], tun_luid: Some(9) }.compile().unwrap();
    for s in &filters {
        // The PERSISTENT bit (1) must be rejected: this store is static, flags == 0.
        with_filter(&n, s, |f, _| { f.flags = 1; assert!(n.matches(f, s).is_err()); });
        with_filter(&n, s, |f, _| { f.flags = FWPM_FILTER_FLAG_DISABLED; assert!(n.matches(f, s).is_err()); });
        with_filter(&n, s, |f, _| { unsafe { *f.weight.Anonymous.uint64 += 1; } assert!(n.matches(f, s).is_err()); });
        with_filter(&n, s, |f, _| {
            f.action.r#type = if s.action.is_block() { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
            assert!(n.matches(f, s).is_err());
        });
        if !s.action.is_block() {
            with_filter(&n, s, |f, _| { f.numFilterConditions -= 1; assert!(n.matches(f, s).is_err()); });
        }
        match s.action {
            Action::Loopback => with_filter(&n, s, |f, _| {
                unsafe { (*f.filterCondition).matchType = FWP_MATCH_EQUAL; }
                assert!(n.matches(f, s).is_err());
            }),
            Action::Core { .. } => with_filter(&n, s, |f, _| {
                unsafe { (*f.filterCondition).conditionValue.Anonymous.byteBlob = null_mut(); }
                assert!(n.matches(f, s).is_err());
            }),
            Action::Tun { .. } => with_filter(&n, s, |f, _| {
                unsafe { *(*f.filterCondition).conditionValue.Anonymous.uint64 = 10; }
                assert!(n.matches(f, s).is_err());
            }),
            Action::Dhcp { .. } => with_filter(&n, s, |f, _| {
                unsafe { (*f.filterCondition.add(1)).conditionValue.Anonymous.uint16 = 999; }
                assert!(n.matches(f, s).is_err());
            }),
            Action::Block => {}
        }
    }
}

#[test]
fn unmapped_core_identity_and_missing_transaction_refused() {
    let n = native();
    let mut app_bytes = n.app.clone(); let mut app = data(&mut app_bytes);
    let mut luid = 0u64;
    let mut unmapped = Filter { layer: Layer::ConnectV4, priority: 100, action: Action::Core { identity: [4; 32] } };
    assert!(n.conditions(&unmapped, &mut app, &mut luid).is_err());
    unmapped.action = Action::Core { identity: [3; 32] };
    assert!(n.conditions(&unmapped, &mut app, &mut luid).is_ok());
    assert!(n.require_transaction().is_err());
    // Drop sees a null engine and invokes no Windows API.
}