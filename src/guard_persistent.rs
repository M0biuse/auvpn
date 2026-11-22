//! Durable store boundary: metadata and filters must share one BFE transaction.
//! No automatic release on restart, transport loss, stop, or Drop.
use crate::{guard_controller::{Snapshot, State, Store, PeerEvidence}, guard_policy::{Policy, Action}};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory { pub snapshot: Snapshot, pub ids: Vec<u64> }
/// Implementations must validate provider, sublayer, ACLs, flags and actual filter
/// conditions, not trust display names, numeric IDs or metadata alone.
pub trait DurableBackend {
    fn begin(&mut self) -> Result<(), &'static str>;
    fn inspect(&mut self) -> Result<Inventory, &'static str>;
    fn replace(&mut self, old: &Inventory, next: &Snapshot) -> Result<(), &'static str>;
    fn commit(&mut self) -> Result<(), &'static str>;
    fn abort(&mut self) -> Result<(), &'static str>;
}
pub fn validate(snapshot: &Snapshot) -> Result<(), &'static str> {
    if snapshot.state == State::Released {
        return if snapshot.filters.is_empty() { Ok(()) } else { Err("released policy contains filters") };
    }
    let mut identity = None;
    let mut endpoints = vec![];
    for f in &snapshot.filters {
        if let Action::CoreEndpoint { identity: id, endpoint } = &f.action {
            if identity.is_some_and(|v| v != *id) { return Err("mixed identities"); }
            identity = Some(*id); endpoints.push(endpoint.clone());
        }
    }
    let policy = Policy { core_identity: identity.ok_or("missing core identity")?, endpoints };
    if policy.compile()? != snapshot.filters { return Err("noncanonical policy"); }
    Ok(())
}
pub struct Durable<B> { backend: B, uncertain: bool }
impl<B: DurableBackend> Durable<B> {
    pub fn reopen(backend: B) -> Self { Self { backend, uncertain: false } }
    fn rollback(&mut self) -> Result<(), &'static str> {
        if self.backend.abort().is_err() { self.uncertain = true; return Err("rollback uncertain: reopen required"); }
        Ok(())
    }
    /// Explicit administrative recovery uses the same validated inventory and CAS.
    /// It never treats malformed ownership as permission to delete objects.
    pub fn release_authorized(&mut self, peer: &PeerEvidence, generation: u64,
        confirmed_persistent_network_loss: bool) -> Result<(), &'static str> {
        if !(peer.local && peer.token_verified && peer.image_verified && peer.protected_install
            && peer.owner_matches && peer.process_alive && confirmed_persistent_network_loss) {
            return Err("release authorization incomplete");
        }
        let next = Snapshot { generation: generation.checked_add(1).ok_or("generation exhausted")?,
            state: State::Released, filters: vec![] };
        self.replace_owned(generation, &next)
    }
}
impl<B: DurableBackend> Store for Durable<B> {
    fn inspect_owned(&mut self) -> Result<Snapshot, &'static str> {
        if self.uncertain { return Err("outcome uncertain: reopen required"); }
        self.backend.begin()?;
        let result = self.backend.inspect().and_then(|i| { validate(&i.snapshot)?; Ok(i.snapshot) });
        self.rollback()?;
        result
    }
    fn replace_owned(&mut self, expected: u64, next: &Snapshot) -> Result<(), &'static str> {
        if self.uncertain { return Err("outcome uncertain: reopen required"); }
        validate(next)?;
        if expected.checked_add(1) != Some(next.generation) { return Err("invalid generation"); }
        self.backend.begin()?;
        let result = (|| {
            let old = self.backend.inspect()?;
            validate(&old.snapshot)?;
            if old.snapshot.generation != expected { return Err("stale generation"); }
            self.backend.replace(&old, next)
        })();
        if let Err(e) = result { self.rollback()?; return Err(e); }
        if let Err(e) = self.backend.commit() {
            self.uncertain = true; let _ = self.backend.abort(); return Err(e);
        }
        Ok(())
    }
}
/// No public success constructor: installation attestation is not implemented.
/// In particular neither SCM arguments nor pipe payloads can enable deployment.
pub fn readiness() -> Result<(), &'static str> {
    Err("guard not deployment-ready: protected install/client/core attestation, BFE restart enforcement and administrative recovery require live validation")
}
#[cfg(windows)]
#[path = "guard_persistent_native.rs"]
pub mod native;
#[cfg(test)]
#[path = "guard_persistent_tests.rs"]
mod tests;
