//! The probe rules — shared with the elevated helper service.
//!
//! The verdict rules and the probe order live in the `auvpn-antidpi` package:
//! the service runs the probes, the app only shows the outcome, and both must
//! agree on what a PASS means.

pub use auvpn_antidpi::probe::*;
