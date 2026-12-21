//! caik: Keys for the cai family — credential references, certificates and
//! rotation metadata; never key material.
//!
//! The crate describes which credential a run needs (by kind, tier and
//! reference name) and how a certificate is rotated. It never stores,
//! prints or routes real key material: a reference names an environment
//! variable or a file, never a secret value, and no repository file ever
//! holds a key.

pub mod keys;

pub use keys::{
    CONTRACT, DueEntry, Holder, KeyError, KeyKind, KeyRef, OverdueEntry, Registry, Rotation,
    RotationReport, RotationStatus, civil_from_days, days_from_civil, format_date, parse_date,
    today_utc,
};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
