//! Credential references, certificates and rotation metadata.
//!
//! No-key-material rule: this module holds references only. It never
//! stores, prints or routes a real key value, and no repository file
//! ever holds one. A reference names an environment variable or a file;
//! the secret itself stays outside the repository.

/// The no-key-material contract, stated once for callers and tests.
pub const CONTRACT: &str = "never key material";
