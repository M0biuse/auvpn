//! Explicitly opened, session-scoped WFP adapter. Never opened by tests or SCM startup.
//! Not durable: closing/crashing the owner removes policy. Deployment remains gated.
use crate::{guard_controller::{Snapshot, State, Store}, guard_policy::{Action, Filter, Policy}};

pub trait Backend {
    fn begin(&mut self) -> Result<(), &'static str>;
    fn add(&mut self, filter: &Filter) -> Result<u64, &'static str>;
    fn delete(&mut self, id: u64) -> Result<(), &'static str>;
    fn commit(&mut self) -> Result<(), &'static str>;
    fn abort(&mut self) -> Result<(), &'static str>;
}

/// Implements the controller boundary within one engine lifetime only.
/// No disk journal, restart reconciliation, or durable Store guarantee.
pub struct Adapter<B: Backend> {
    backend: B,
    snapshot: Snapshot,
    ids: Vec<u64>,
    uncertain: bool,
}
impl<B: Backend> Adapter<B> {
    /// Backend must be a fresh, exclusively owned session with no filters.
    pub fn new_session(backend: B) -> Self {
        Self { backend, snapshot: Snapshot { generation: 0, state: State::Released,
            filters: vec![] }, ids: vec![], uncertain: false }
    }
    fn validate(next: &Snapshot) -> Result<(), &'static str> {
        if next.state == State::Released {
            return if next.filters.is_empty() { Ok(()) } else { Err("released snapshot has filters") };
        }
        let mut identity = None;
        let mut endpoints = vec![];
        for filter in &next.filters {
            if let Action::CoreEndpoint { identity: id, endpoint } = &filter.action {
                if identity.is_some_and(|previous| previous != *id) { return Err("mixed core identities"); }
                identity = Some(*id);
                endpoints.push(endpoint.clone());
            }
        }
        let policy = Policy { core_identity: identity.ok_or("missing core identity")?, endpoints };
        if policy.compile()? != next.filters { return Err("noncanonical policy filters"); }
        Ok(())
    }
}
impl<B: Backend> Store for Adapter<B> {
    fn inspect_owned(&mut self) -> Result<Snapshot, &'static str> {
        if self.uncertain { return Err("WFP outcome uncertain: session cannot be reconciled"); }
        Ok(self.snapshot.clone())
    }
    fn replace_owned(&mut self, expected: u64, next: &Snapshot) -> Result<(), &'static str> {
        if self.uncertain { return Err("WFP backend quarantined"); }
        if expected != self.snapshot.generation || expected.checked_add(1) != Some(next.generation) {
            return Err("stale or invalid generation");
        }
        Self::validate(next)?;
        self.backend.begin()?;
        let mut ids = vec![];
        let result = (|| {
            // Add before delete; both sets become visible only on successful commit.
            for filter in &next.filters { ids.push(self.backend.add(filter)?); }
            for id in &self.ids { self.backend.delete(*id)?; }
            Ok(())
        })();
        if let Err(error) = result {
            if self.backend.abort().is_err() {
                self.uncertain = true;
                return Err("WFP replacement failed and rollback uncertain");
            }
            return Err(error);
        }
        if let Err(error) = self.backend.commit() {
            // RPC errors may lose the acknowledgement; abort cannot prove no commit.
            self.uncertain = true;
            let _ = self.backend.abort();
            return Err(error);
        }
        self.ids = ids;
        self.snapshot = next.clone();
        Ok(())
    }
}

#[cfg(windows)]
#[path = "guard_wfp_native.rs"]
pub mod native;
#[cfg(test)]
#[path = "guard_wfp_tests.rs"]
mod tests;
