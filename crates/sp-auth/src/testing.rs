//! Issuance for tests (feature `testing`). The module exists only with the feature, and the feature is enabled only by
//! a dev-dependency edge: `cargo xtask deps check` fails when any non-dev edge, forwarded feature or default feature
//! enables it. The real issuance path (sessions, tokens, OIDC) is Phase 3.
//!
//! Every function takes the entitlements explicitly: there is no wildcard form.

use sp_model::Id;

use crate::capability::{EraseCapability, MaintenanceCapability};
use crate::scope::{Permission, PolicyEpoch, Scope, SourceName};

/// A scope of `principal` in `org` at `policy_epoch` holding exactly the given project/action grants and named-source
/// reader grants.
pub fn issue_scope(
    org: Id,
    principal: Id,
    policy_epoch: PolicyEpoch,
    grants: &[(Id, Permission)],
    sources: &[(Id, SourceName)],
) -> Scope {
    Scope::issue(
        org,
        principal,
        policy_epoch,
        grants.iter().copied(),
        sources.iter().cloned(),
    )
}

/// An erase capability of `principal` for the data of `org`.
pub fn issue_erase(org: Id, principal: Id, policy_epoch: PolicyEpoch) -> EraseCapability {
    EraseCapability::issue(org, principal, policy_epoch)
}

/// A maintenance capability of the service principal `principal`.
pub fn issue_maintenance(principal: Id) -> MaintenanceCapability {
    MaintenanceCapability::issue(principal)
}
