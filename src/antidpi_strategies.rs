//! The strategy catalogue — shared with the elevated helper service.
//!
//! The catalogue and its rules live in the `auvpn-antidpi` package so that
//! the app and the service can never drift apart: both read the same ids,
//! the same argument vectors and the same labels.

pub use auvpn_antidpi::strategies::*;
