//! The authorization seam: the opaque [`Scope`], [`EraseCapability`], [`MaintenanceCapability`],
//! and the full sans-IO identity, session, token, OIDC, elevation, audit, envelope-sealing,
//! SSRF egress, YAML installation config, and authorization service core (design section 4,
//! contracts C01, C02, C08).
//!
//! * [`Scope`]: organization, principal, policy epoch, a [`VisibilityFingerprint`] and the project/action and
//!   named-source reader grants. Its fields are private, it has no decoding path, and nothing outside this crate can
//!   build one: no storage, query or workflow interface takes an org or project ID or a grant without it.
//! * [`EraseCapability`] and [`MaintenanceCapability`]: what the deletion and maintenance entry points take instead of a
//!   bare predicate. Only this crate issues them.
//! * [`testing`] (feature `testing`): issuance for tests. It exists only when the feature is enabled, and the feature
//!   may be enabled only through a dev-dependency edge (`cargo xtask deps check`).
//!
//! This crate is a core: it never reads the clock, draws ambient randomness, touches files or sockets
//! (`cargo xtask lint-seams`).

pub mod audit;
mod capability;
pub mod config;
pub mod egress;
pub mod elevation;
mod encoding;
pub mod oidc;
pub mod password;
mod scope;
pub mod seal;
pub mod service;
pub mod session;
#[cfg(feature = "testing")]
pub mod testing;
pub mod token;

pub use capability::{EraseCapability, MaintenanceCapability};
pub use scope::{
    InvalidSourceName, Permission, PolicyEpoch, Scope, SourceName, VisibilityFingerprint,
};
