use super::*;
use crate::guard_policy::Action;
use std::{rc::Rc, cell::RefCell};
#[derive(Clone)]
struct Mock { disk: Rc<RefCell<Option<Inventory>>>, pending: Option<Option<Inventory>>, fail: Option<&'static str>, foreign: bool }
impl DurableBackend for Mock {
    fn begin(&mut self) -> Result<(), &'static str> { self.pending = Some(self.disk.borrow().clone()); Ok(()) }
    fn inspect(&mut self) -> Result<Inventory, &'static str> {
        if self.foreign { return Err("foreign collision"); }
        self.pending.as_ref().unwrap().clone().ok_or("namespace absent")
    }
    fn replace(&mut self, _: &Inventory, next: &Snapshot) -> Result<(), &'static str> {
        if self.fail == Some("replace") || self.fail == Some("abort") { return Err("replace"); }
        self.pending = Some(Some(Inventory { snapshot: next.clone(), ids: (1..=next.filters.len() as u64).collect() })); Ok(())
    }
    fn destroy(&mut self, _: &Inventory) -> Result<(), &'static str> {
        if self.fail == Some("destroy") { return Err("destroy"); }
        self.pending = Some(None); Ok(())
    }
    fn commit(&mut self) -> Result<(), &'static str> {
        *self.disk.borrow_mut() = self.pending.take().unwrap();
        if self.fail == Some("commit") { Err("lost ack") } else { Ok(()) }
    }
    fn abort(&mut self) -> Result<(), &'static str> {
        if self.fail == Some("abort") { return Err("abort"); } self.pending = None; Ok(())
    }
}
fn fixture() -> Mock {
    Mock { disk: Rc::new(RefCell::new(Some(Inventory { snapshot: Snapshot { generation: 0,
        state: State::Released, filters: vec![] }, ids: vec![] }))), pending: None, fail: None, foreign: false }
}
fn sealed() -> Snapshot {
    Snapshot { generation: 1, state: State::Sealed,
        filters: Policy { core_identity: [1; 32], tun_luid: None }.compile().unwrap() }
}
fn peer() -> PeerEvidence { PeerEvidence { elevated: true, protected_install: true, core_verified: true } }
#[test]
fn restart_and_explicit_release() {
    let m = fixture(); let mut d = Durable::reopen(m.clone()); d.replace_owned(0, &sealed()).unwrap(); drop(d);
    let mut d = Durable::reopen(m.clone()); assert_eq!(d.inspect_owned().unwrap(), sealed());
    assert!(d.release_authorized(&peer(), 0, true).is_err());
    assert!(d.release_authorized(&peer(), 1, false).is_err());
    d.release_authorized(&peer(), 1, true).unwrap();
    assert_eq!(Durable::reopen(m).inspect_owned().unwrap().generation, 2);
}
#[test]
fn lost_ack_reconciles_only_after_reopen() {
    let mut m = fixture(); m.fail = Some("commit"); let mut d = Durable::reopen(m.clone());
    assert!(d.replace_owned(0, &sealed()).is_err()); assert!(d.inspect_owned().is_err());
    m.fail = None; assert_eq!(Durable::reopen(m).inspect_owned().unwrap(), sealed());
}
#[test]
fn rollback_and_abort_failure() {
    for fail in ["replace", "abort"] {
        let mut m = fixture(); m.fail = Some(fail); let mut d = Durable::reopen(m.clone());
        assert!(d.replace_owned(0, &sealed()).is_err());
        assert_eq!(m.disk.borrow().as_ref().unwrap().snapshot.generation, 0);
        assert_eq!(d.uncertain, fail == "abort");
    }
}
#[test]
fn foreign_and_corrupt_inventory_never_released() {
    let mut m = fixture(); m.foreign = true;
    assert!(Durable::reopen(m.clone()).release_authorized(&peer(), 0, true).is_err());
    assert_eq!(m.disk.borrow().as_ref().unwrap().snapshot.generation, 0);
    m.foreign = false;
    m.disk.borrow_mut().as_mut().unwrap().snapshot = sealed();
    m.disk.borrow_mut().as_mut().unwrap().snapshot.filters.remove(0);
    assert!(Durable::reopen(m).inspect_owned().is_err());
}
#[test]
fn every_identity_gate_refuses_release() {
    for field in 0..3 {
        let m = fixture(); let mut p = peer();
        match field { 0 => p.elevated = false, 1 => p.protected_install = false, _ => p.core_verified = false }
        assert!(Durable::reopen(m.clone()).release_authorized(&p, 0, true).is_err());
        assert_eq!(m.disk.borrow().as_ref().unwrap().snapshot.generation, 0);
    }
    if !crate::elevate::is_elevated() {
        assert!(readiness().is_err());
        #[cfg(windows)]
        assert!(native::Native::open().is_err());
    }
}
#[test]
fn destroy_removes_whole_namespace_only_when_authorized() {
    let m = fixture();
    let mut d = Durable::reopen(m.clone()); d.replace_owned(0, &sealed()).unwrap();
    assert!(d.destroy_authorized(&peer(), 0, true).is_err());
    assert!(d.destroy_authorized(&peer(), 1, false).is_err());
    let mut bad = peer(); bad.elevated = false;
    assert!(d.destroy_authorized(&bad, 1, true).is_err());
    d.destroy_authorized(&peer(), 1, true).unwrap();
    assert!(m.disk.borrow().is_none());
    assert!(Durable::reopen(m).inspect_owned().is_err());
}
#[test]
fn destroy_lost_ack_quarantines_until_reopen() {
    let mut m = fixture(); m.fail = Some("commit");
    let mut d = Durable::reopen(m.clone());
    assert!(d.destroy_authorized(&peer(), 0, true).is_err());
    assert!(d.inspect_owned().is_err());
    assert!(d.destroy_authorized(&peer(), 0, true).is_err());
    m.fail = None;
    assert!(Durable::reopen(m).inspect_owned().is_err());
}
#[test]
fn validate_rejects_noncanonical_snapshots() {
    let mut s = sealed();
    s.filters.swap(0, 1);
    assert!(validate(&s).is_err());
    let mut s = sealed();
    s.filters.retain(|f| !matches!(f.action, Action::Core { .. }));
    assert!(validate(&s).is_err());
    let mut s = Snapshot { generation: 1, state: State::Released, filters: vec![] };
    s.filters = sealed().filters;
    assert!(validate(&s).is_err());
    assert!(validate(&Snapshot { generation: 0, state: State::Released, filters: vec![] }).is_ok());
    assert!(validate(&sealed()).is_ok());
}