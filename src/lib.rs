//! Static WFP kill-switch kernel: policy, controller and static BFE store.
//! No Windows service, no SCM, no IPC. Objects survive process exit and are
//! removed by BFE on stop/shutdown; explicit release restores networking.
pub mod elevate;
pub mod guard_policy;
pub mod guard_controller;
pub mod guard_static;

/// Real local attestation (elevation + protected install + core identity).
/// This gate must not be replaced by a preference, environment variable or IPC claim.
pub fn require_guard_backend() -> Result<(), &'static str> {
    guard_static::readiness()
}

#[cfg(test)]
mod tests {
    #[test]
    fn backend_requires_elevation() {
        if !crate::elevate::is_elevated() {
            assert!(super::require_guard_backend().is_err());
        }
    }
}