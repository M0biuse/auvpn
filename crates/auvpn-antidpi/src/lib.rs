//! The shared anti-DPI core.
//!
//! Three pure pieces that both the app and the elevated helper service need:
//!
//! * [`strategies`] — the catalogue of bypass strategies;
//! * [`probe`] — the verdict rules and the probe order;
//! * [`protocol`] — the line protocol of the named pipe.
//!
//! Nothing here touches the network, the clock or the file system, so every
//! rule can be unit-tested without a Windows host.

pub mod probe;
pub mod protocol;
pub mod strategies;
