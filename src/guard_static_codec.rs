//! Bounded, versioned WFP metadata for the static store; not an authorization token.
use crate::{guard_controller::{Snapshot, State}, guard_policy::Policy};
pub fn encode(s: &Snapshot, owner: &[u8;32]) -> Result<Vec<u8>, &'static str> {
    super::validate(s)?;
    let mut b = b"AUPS0001".to_vec(); b.extend(owner); b.extend(s.generation.to_le_bytes());
    b.push(if s.state == State::Released { 0 } else { 1 });
    if s.state == State::Released {
        b.extend([0; 32]); b.push(0);
    } else {
        let policy = Policy::from_filters(&s.filters)?;
        b.extend(policy.core_identity);
        match policy.tun_luid {
            Some(luid) => { b.push(1); b.extend(luid.to_le_bytes()); }
            None => b.push(0),
        }
    }
    Ok(b)
}
pub fn decode(b: &[u8], owner: &[u8;32]) -> Result<Snapshot, &'static str> {
    if b.len() < 82 || b.len() > 4096 || &b[..8] != b"AUPS0001" || &b[8..40] != owner {
        return Err("unknown ownership metadata");
    }
    let generation = u64::from_le_bytes(b[40..48].try_into().unwrap());
    let identity: [u8; 32] = b[49..81].try_into().unwrap();
    let s = match b[48] {
        0 => {
            if identity != [0; 32] || b[81] != 0 || b.len() != 82 { return Err("released metadata shape"); }
            Snapshot { generation, state: State::Released, filters: vec![] }
        }
        1 => {
            let tun = match b[81] {
                0 => { if b.len() != 82 { return Err("metadata trailing bytes"); } None }
                1 => {
                    if b.len() != 90 { return Err("metadata length"); }
                    Some(u64::from_le_bytes(b[82..90].try_into().unwrap()))
                }
                _ => return Err("metadata tun flag"),
            };
            Snapshot { generation, state: State::Sealed,
                filters: Policy { core_identity: identity, tun_luid: tun }.compile()? }
        }
        _ => return Err("metadata state"),
    };
    if encode(&s, owner)? != b { return Err("noncanonical metadata"); }
    Ok(s)
}
#[cfg(test)] mod tests {
    use super::*;
    fn sealed(tun: Option<u64>) -> Snapshot {
        Snapshot { generation: u64::MAX, state: State::Sealed,
            filters: Policy { core_identity: [3; 32], tun_luid: tun }.compile().unwrap() }
    }
    #[test]
    fn sealed_roundtrip_with_and_without_tun() {
        for tun in [None, Some(0xdead_beef_cafe)] {
            let s = sealed(tun);
            let b = encode(&s, &[2; 32]).unwrap();
            assert_eq!(decode(&b, &[2; 32]).unwrap(), s);
            for n in 0..b.len() { assert!(decode(&b[..n], &[2; 32]).is_err()); }
            let mut extra = b.clone(); extra.push(0);
            assert!(decode(&extra, &[2; 32]).is_err());
            assert!(decode(&b, &[9; 32]).is_err());
        }
    }
    #[test]
    fn released_roundtrip_and_invalid_state() {
        let s = Snapshot { generation: 9, state: State::Released, filters: vec![] };
        let b = encode(&s, &[1; 32]).unwrap();
        assert_eq!(b.len(), 82);
        assert_eq!(decode(&b, &[1; 32]).unwrap(), s);
        for n in 0..b.len() { assert!(decode(&b[..n], &[1; 32]).is_err()); }
        for value in [2, 255] {
            let mut bad = b.clone(); bad[48] = value;
            assert!(decode(&bad, &[1; 32]).is_err());
        }
        let mut bad = b.clone(); bad[81] = 1;
        assert!(decode(&bad, &[1; 32]).is_err());
        let mut bad = b; bad[49] = 1;
        assert!(decode(&bad, &[1; 32]).is_err());
    }
    #[test]
    fn corrupt_sealed_metadata_rejected() {
        let b = encode(&sealed(Some(7)), &[2; 32]).unwrap();
        let mut bad = b.clone(); bad[81] = 2;
        assert!(decode(&bad, &[2; 32]).is_err());
        let mut bad = b.clone(); bad.truncate(89);
        assert!(decode(&bad, &[2; 32]).is_err());
        let mut bad = b.clone(); bad[49..81].fill(0);
        assert!(decode(&bad, &[2; 32]).is_err());
        let sealed_no_tun = encode(&sealed(None), &[2; 32]).unwrap();
        let mut bad = sealed_no_tun; bad[81] = 1;
        assert!(decode(&bad, &[2; 32]).is_err());
    }
}