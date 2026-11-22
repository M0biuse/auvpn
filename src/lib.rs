//! Policy kernel and Windows SCM/IPC host. Session WFP adapter is not deployment-enabled.
pub mod guard_wfp;
pub mod guard_persistent;
pub mod guard_policy;
pub mod guard_controller;
pub mod guard_protocol;
pub mod guard_dispatch;
#[cfg(windows)]
pub mod guard_pipe;
#[cfg(windows)]
pub mod guard_scm;

/// This gate must not be replaced by a preference, environment variable or IPC claim.
/// Deployment requires a reviewed Windows transport, SCM host and WFP adapter.
pub fn require_guard_backend() -> Result<(), &'static str> {
    guard_persistent::readiness()
}

#[cfg(test)]
mod tests {
    #[test]
    fn deployment_gate_is_closed() {
        assert!(super::require_guard_backend().is_err());
    }
}
