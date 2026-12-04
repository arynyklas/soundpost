//! Capabilities for the entry points that are not an organization's reads: deletion and maintenance.
//!
//! Such an entry point takes a capability that only this crate can issue, never a bare predicate or a flag the caller
//! sets. Like a scope, a capability has private fields and a private constructor:
//!
//! ```compile_fail,E0451
//! use sp_auth::{EraseCapability, PolicyEpoch};
//! use sp_model::Id;
//! let id = Id::from_bytes([1; 16]).unwrap();
//! let _ = EraseCapability { org: id, principal: id, policy_epoch: PolicyEpoch::new(1) };
//! ```
//!
//! ```compile_fail,E0624
//! use sp_auth::{EraseCapability, PolicyEpoch};
//! use sp_model::Id;
//! let id = Id::from_bytes([1; 16]).unwrap();
//! let _ = EraseCapability::issue(id, id, PolicyEpoch::new(1));
//! ```
//!
//! ```compile_fail,E0451
//! use sp_auth::MaintenanceCapability;
//! use sp_model::Id;
//! let id = Id::from_bytes([1; 16]).unwrap();
//! let _ = MaintenanceCapability { principal: id };
//! ```
//!
//! ```compile_fail,E0624
//! use sp_auth::MaintenanceCapability;
//! use sp_model::Id;
//! let _ = MaintenanceCapability::issue(Id::from_bytes([1; 16]).unwrap());
//! ```
//!
//! ```compile_fail,E0277
//! // C02-7: EraseCapability must never implement serde::Deserialize.
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<sp_auth::EraseCapability>();
//! ```
//!
//! ```compile_fail,E0277
//! // C02-7: MaintenanceCapability must never implement serde::Deserialize.
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<sp_auth::MaintenanceCapability>();
//! ```
//!
//! ```
//! // C02-7 positive control: a Deserialize type satisfies the same bound.
//! #[derive(serde::Deserialize)]
//! struct ControlCapabilityDto {
//!     ok: bool,
//! }
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<ControlCapabilityDto>();
//! ```

use sp_model::Id;

use crate::scope::PolicyEpoch;

/// The right to deny and erase data of one organization (the deny fence and the erase of the storage engine).
#[derive(Debug)]
pub struct EraseCapability {
    org: Id,
    principal: Id,
    policy_epoch: PolicyEpoch,
}

impl EraseCapability {
    pub(crate) fn issue(org: Id, principal: Id, policy_epoch: PolicyEpoch) -> EraseCapability {
        EraseCapability {
            org,
            principal,
            policy_epoch,
        }
    }

    /// The organization whose data it covers: an entry point refuses a predicate of another organization.
    pub fn org(&self) -> Id {
        self.org
    }

    /// The principal it was issued to, for the audit record.
    pub fn principal(&self) -> Id {
        self.principal
    }

    /// The policy epoch of the organization when it was issued.
    pub fn policy_epoch(&self) -> PolicyEpoch {
        self.policy_epoch
    }
}

/// The right to run node maintenance (compaction, scrubbing, generation changes) that is not on behalf of an
/// organization's reads.
#[derive(Debug)]
pub struct MaintenanceCapability {
    principal: Id,
}

impl MaintenanceCapability {
    pub(crate) fn issue(principal: Id) -> MaintenanceCapability {
        MaintenanceCapability { principal }
    }

    /// The service principal it was issued to, for the audit record.
    pub fn principal(&self) -> Id {
        self.principal
    }
}
