use super::*;
use crate::guard_policy::{Endpoint, Protocol};
#[derive(Default)]
struct Mock {
    live: Vec<u64>, pending: Option<Vec<u64>>, serial: u64,
    fail: Option<&'static str>, calls: Vec<&'static str>,
}
impl Mock {
    fn call(&mut self, name: &'static str) -> Result<(), &'static str> {
        self.calls.push(name);
        if self.fail == Some(name) { Err(name) } else { Ok(()) }
    }
}
impl Backend for Mock {
    fn begin(&mut self) -> Result<(), &'static str> {
        self.call("begin")?; self.pending = Some(self.live.clone()); Ok(())
    }
    fn add(&mut self, _: &Filter) -> Result<u64, &'static str> {
        self.call("add")?; self.serial += 1;
        self.pending.as_mut().unwrap().push(self.serial); Ok(self.serial)
    }
    fn delete(&mut self, id: u64) -> Result<(), &'static str> {
        self.call("delete")?;
        self.pending.as_mut().unwrap().retain(|x| *x != id); Ok(())
    }
    fn commit(&mut self) -> Result<(), &'static str> {
        // Simulate committed but lost acknowledgement, the dangerous RPC case.
        self.live = self.pending.take().unwrap(); self.call("commit")
    }
    fn abort(&mut self) -> Result<(), &'static str> {
        self.call("abort")?; self.pending = None; Ok(())
    }
}
fn sealed(generation: u64) -> Snapshot {
    Snapshot { generation, state: State::Sealed, filters: Policy {
        core_identity: [1; 32], endpoints: vec![Endpoint {
            address: "203.0.113.1:443".parse().unwrap(), protocol: Protocol::Tcp }],
    }.compile().unwrap() }
}
#[test]
fn replaces_and_releases_only_at_commit() {
    let mut a = Adapter::new_session(Mock::default());
    a.replace_owned(0, &sealed(1)).unwrap();
    let old = a.backend.live.clone();
    a.replace_owned(1, &sealed(2)).unwrap();
    assert_eq!(a.backend.live.len(), 5);
    assert!(old.iter().all(|id| !a.backend.live.contains(id)));
    a.replace_owned(2, &Snapshot { generation: 3, state: State::Released, filters: vec![] }).unwrap();
    assert!(a.backend.live.is_empty());
    assert_eq!(a.inspect_owned().unwrap().generation, 3);
}
#[test]
fn add_delete_and_begin_failure_preserve_previous_policy() {
    for failure in ["begin", "add", "delete"] {
        let mut a = Adapter::new_session(Mock::default());
        a.replace_owned(0, &sealed(1)).unwrap();
        let old = a.backend.live.clone(); a.backend.fail = Some(failure);
        assert!(a.replace_owned(1, &sealed(2)).is_err());
        assert_eq!(a.backend.live, old);
        assert_eq!(a.inspect_owned().unwrap().generation, 1);
        assert!(!a.uncertain);
    }
}
#[test]
fn lost_commit_ack_quarantines_without_claiming_release_or_retry() {
    let mut a = Adapter::new_session(Mock::default());
    a.replace_owned(0, &sealed(1)).unwrap(); a.backend.fail = Some("commit");
    assert!(a.replace_owned(1, &Snapshot { generation: 2, state: State::Released, filters: vec![] }).is_err());
    assert!(a.backend.live.is_empty());
    assert_eq!(a.snapshot.state, State::Sealed);
    assert!(a.inspect_owned().is_err());
    let count = a.backend.calls.len();
    assert!(a.replace_owned(1, &sealed(2)).is_err());
    assert_eq!(a.backend.calls.len(), count);
}
#[test]
fn abort_failure_is_uncertain() {
    struct Failing;
    impl Backend for Failing {
        fn begin(&mut self) -> Result<(), &'static str> { Ok(()) }
        fn add(&mut self, _: &Filter) -> Result<u64, &'static str> { Err("add") }
        fn delete(&mut self, _: u64) -> Result<(), &'static str> { unreachable!() }
        fn commit(&mut self) -> Result<(), &'static str> { unreachable!() }
        fn abort(&mut self) -> Result<(), &'static str> { Err("abort") }
    }
    let mut a = Adapter::new_session(Failing);
    assert!(a.replace_owned(0, &sealed(1)).is_err());
    assert!(a.inspect_owned().is_err());
}
#[test]
fn invalid_generation_and_incomplete_policy_do_not_touch_backend() {
    let mut a = Adapter::new_session(Mock::default());
    assert!(a.replace_owned(1, &sealed(2)).is_err());
    let mut next = sealed(1); next.filters.remove(0);
    assert!(a.replace_owned(0, &next).is_err());
    assert!(a.backend.calls.is_empty());
}
