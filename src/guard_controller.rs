//! Serialized service controller. Adapters must provide atomic, durable replacement.
use crate::guard_policy::{Filter, Policy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Released, Sealed }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot { pub generation: u64, pub state: State, pub filters: Vec<Filter> }
/// Only the service adapter may implement this boundary. Snapshot and owned WFP
/// objects must commit together, not as a separate JSON journal followed by WFP.
pub trait Store {
    fn inspect_owned(&mut self) -> Result<Snapshot, &'static str>;
    fn replace_owned(&mut self, expected: u64, next: &Snapshot) -> Result<(), &'static str>;
}
/// Not deserialized from IPC. Transport obtains evidence from Windows handles.
#[derive(Clone, Debug)]
pub struct PeerEvidence {
    pub local: bool,
    pub token_verified: bool,
    pub image_verified: bool,
    pub protected_install: bool,
    pub owner_matches: bool,
    pub process_alive: bool,
}
impl PeerEvidence {
    fn authorize(&self) -> Result<(), &'static str> {
        if self.local && self.token_verified && self.image_verified && self.protected_install
            && self.owner_matches && self.process_alive { Ok(()) }
        else { Err("unverified client") }
    }
}
pub struct Controller<S: Store> { store: S, snapshot: Snapshot, healthy: bool }
impl<S: Store> Controller<S> {
    pub fn recover(mut store: S) -> Result<Self, &'static str> {
        // Inspection never installs policy; no auto-arm on installation or startup.
        let snapshot = store.inspect_owned()?;
        if (snapshot.state == State::Released && !snapshot.filters.is_empty())
            || (snapshot.state == State::Sealed && snapshot.filters.is_empty()) {
            return Err("owned policy inconsistent: explicit administrative recovery required");
        }
        Ok(Self { store, snapshot, healthy: true })
    }
    pub fn status(&self) -> (&Snapshot, bool) { (&self.snapshot, self.healthy) }
    pub fn arm(&mut self, peer: &PeerEvidence, generation: u64, policy: &Policy) -> Result<(), &'static str> {
        peer.authorize()?;
        let filters = policy.compile()?;
        self.change(generation, State::Sealed, filters)
    }
    pub fn release(&mut self, peer: &PeerEvidence, generation: u64) -> Result<(), &'static str> {
        peer.authorize()?;
        self.change(generation, State::Released, vec![])
    }
    fn change(&mut self, expected: u64, state: State, filters: Vec<Filter>) -> Result<(), &'static str> {
        if !self.healthy { return Err("commit outcome uncertain: reopen and reconcile"); }
        if expected != self.snapshot.generation { return Err("stale generation"); }
        let generation = expected.checked_add(1).ok_or("generation exhausted")?;
        let next = Snapshot { generation, state, filters };
        // An error may mean lost commit acknowledgement. Never report release,
        // automatically retry, or overwrite the previous state on uncertainty.
        if let Err(error) = self.store.replace_owned(expected, &next) {
            self.healthy = false;
            return Err(error);
        }
        self.snapshot = next;
        Ok(())
    }
    // No Drop release, GUI heartbeat expiry, disconnect release or SCM-stop release.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard_policy::{Endpoint, Protocol};
    use std::{cell::RefCell, rc::Rc};
    #[derive(Clone)]
    struct Mock { disk: Rc<RefCell<Snapshot>>, fail: bool }
    impl Store for Mock {
        fn inspect_owned(&mut self) -> Result<Snapshot, &'static str> { Ok(self.disk.borrow().clone()) }
        fn replace_owned(&mut self, expected: u64, next: &Snapshot) -> Result<(), &'static str> {
            if self.fail { return Err("mock commit failure"); }
            if self.disk.borrow().generation != expected { return Err("conflict"); }
            *self.disk.borrow_mut() = next.clone(); Ok(())
        }
    }
    fn fixture() -> (Mock, PeerEvidence, Policy) {
        (Mock { disk: Rc::new(RefCell::new(Snapshot { generation: 0, state: State::Released, filters: vec![] })), fail: false },
         PeerEvidence { local: true, token_verified: true, image_verified: true, protected_install: true,
            owner_matches: true, process_alive: true },
         Policy { core_identity: [1; 32], endpoints: vec![Endpoint {
            address: "203.0.113.1:443".parse().unwrap(), protocol: Protocol::Tcp }] })
    }
    #[test]
    fn survives_controller_drop_and_requires_explicit_current_release() {
        let (store, peer, policy) = fixture();
        let mut c = Controller::recover(store.clone()).unwrap();
        assert_eq!(c.status().0.state, State::Released);
        c.arm(&peer, 0, &policy).unwrap(); drop(c);
        let mut recovered = Controller::recover(store).unwrap();
        assert_eq!(recovered.status().0.state, State::Sealed);
        assert!(recovered.release(&peer, 0).is_err());
        recovered.release(&peer, 1).unwrap();
        assert_eq!(recovered.status().0.state, State::Released);
    }
    #[test]
    fn authentication_failure_never_changes_store() {
        let (store, peer, policy) = fixture();
        for field in 0..6 {
            let mut p = peer.clone();
            match field { 0 => p.local = false, 1 => p.token_verified = false, 2 => p.image_verified = false,
                3 => p.protected_install = false, 4 => p.owner_matches = false, _ => p.process_alive = false }
            let mut c = Controller::recover(store.clone()).unwrap();
            assert!(c.arm(&p, 0, &policy).is_err());
            assert!(c.release(&p, 0).is_err());
            assert_eq!(store.disk.borrow().generation, 0);
        }
    }
    #[test]
    fn failed_install_does_not_arm_and_unknown_outcome_requires_recovery() {
        let (mut store, peer, policy) = fixture(); store.fail = true;
        let mut c = Controller::recover(store.clone()).unwrap();
        assert!(c.arm(&peer, 0, &policy).is_err());
        assert_eq!(store.disk.borrow().state, State::Released);
        assert!(!c.status().1);
        assert!(c.release(&peer, 0).is_err());
    }
    #[test]
    fn failed_release_never_claims_unblocked() {
        let (store, peer, policy) = fixture();
        let mut c = Controller::recover(store.clone()).unwrap(); c.arm(&peer, 0, &policy).unwrap();
        let mut failing = store.clone(); failing.fail = true;
        let mut c = Controller::recover(failing).unwrap();
        assert!(c.release(&peer, 1).is_err());
        assert_eq!(c.status().0.state, State::Sealed);
        assert_eq!(store.disk.borrow().state, State::Sealed);
    }
}
