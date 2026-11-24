use super::*;

fn policy(tun: Option<u64>) -> Policy { Policy { core_identity: [7; 32], tun_luid: tun } }

#[test]
fn permits_and_block_at_every_layer() {
    let filters = policy(None).compile().unwrap();
    assert_eq!(filters.len(), 16);
    for layer in LAYERS {
        let at: Vec<&Filter> = filters.iter().filter(|f| f.layer == layer).collect();
        assert_eq!(at.len(), 4);
        for kind in [Action::Loopback, Action::Core { identity: [7; 32] }] {
            assert!(at.iter().any(|f| f.action == kind && f.priority == PERMIT), "{layer:?} {kind:?}");
        }
        let dhcp = if layer.is_v4() { (67, 68) } else { (547, 546) };
        assert!(at.iter().any(|f| f.action == Action::Dhcp { remote_port: dhcp.0, local_port: dhcp.1 }
            && f.priority == PERMIT), "{layer:?} dhcp");
        let block = at.iter().find(|f| f.action.is_block()).unwrap();
        assert_eq!(block.priority, BLOCK);
        assert!(at.iter().filter(|f| !f.action.is_block()).all(|f| f.priority > block.priority));
    }
    assert!(BLOCK < PERMIT);
}

#[test]
fn tun_permits_only_with_luid_and_only_once_per_layer() {
    let sealed = policy(None).compile().unwrap();
    assert!(!sealed.iter().any(|f| matches!(f.action, Action::Tun { .. })));
    let open = policy(Some(0x1234_5678_9abc)).compile().unwrap();
    assert_eq!(open.len(), 20);
    for layer in LAYERS {
        let tun: Vec<&Filter> = open.iter()
            .filter(|f| f.layer == layer && matches!(f.action, Action::Tun { .. })).collect();
        assert_eq!(tun.len(), 1);
        assert_eq!(tun[0].action, Action::Tun { luid: 0x1234_5678_9abc });
        assert_eq!(tun[0].priority, PERMIT);
    }
    // Replacing the LUID never accumulates permits: each compile is a full set.
    let replaced = policy(Some(42)).compile().unwrap();
    assert_eq!(replaced.len(), open.len());
    assert!(!replaced.iter().any(|f| f.action == Action::Tun { luid: 0x1234_5678_9abc }));
}

#[test]
fn rejects_zero_identity_and_zero_luid() {
    let mut p = policy(None);
    p.core_identity = [0; 32];
    assert!(p.compile().is_err());
    assert!(policy(Some(0)).compile().is_err());
}

#[test]
fn canonical_round_trip() {
    for tun in [None, Some(77)] {
        let filters = policy(tun).compile().unwrap();
        assert_eq!(filters, policy(tun).compile().unwrap());
        let rebuilt = Policy::from_filters(&filters).unwrap();
        assert_eq!(rebuilt, policy(tun));
        assert_eq!(rebuilt.compile().unwrap(), filters);
    }
    let filters = policy(Some(77)).compile().unwrap();
    let mut reordered = filters.clone();
    reordered.swap(0, 1);
    assert_ne!(Policy::from_filters(&reordered).unwrap().compile().unwrap(), reordered);
    let mut partial = filters.clone();
    partial.remove(3);
    assert_ne!(Policy::from_filters(&partial).unwrap().compile().unwrap(), partial);
}

#[test]
fn from_filters_rejects_mixed_or_missing_identities() {
    let mut filters = policy(None).compile().unwrap();
    assert!(Policy::from_filters(&[]).is_err());
    if let Action::Core { identity } = &mut filters[1].action { *identity = [8; 32]; }
    assert!(Policy::from_filters(&filters).is_err());
    let mut filters = policy(Some(5)).compile().unwrap();
    if let Action::Tun { luid } = &mut filters[3].action { *luid = 6; }
    assert!(Policy::from_filters(&filters).is_err());
}