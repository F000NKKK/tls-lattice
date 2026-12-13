//! Public TLS facade with independently selectable cryptographic backends.
#![forbid(unsafe_code)]

pub use tls_lattice_model as model;
pub use tls_lattice_platform as platform;

#[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc"))]
pub use tls_lattice_backend_rustls as rustls;
