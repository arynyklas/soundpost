//! The authorization seam: the opaque [`Scope`] and the [`EraseCapability`] and [`MaintenanceCapability`] that storage
//! and the query paths require (design section 4, contracts C02).
//!
//! This is the minimal seam of Phase 1. It fixes the types and the trust boundary that storage consumes; the real
//! issuance path (sessions, tokens, OIDC, policy epochs from the control group, elevation) is Phase 3.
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

mod capability;
mod scope;
#[cfg(feature = "testing")]
pub mod testing;

pub use capability::{EraseCapability, MaintenanceCapability};
pub use scope::{
    InvalidSourceName, Permission, PolicyEpoch, Scope, SourceName, VisibilityFingerprint,
};
