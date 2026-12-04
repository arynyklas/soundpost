//! The scope: who is asking, in which organization, under which policy epoch, and what that principal may see.
//!
//! A [`Scope`] has private fields and no way to be decoded, parsed, defaulted or converted from anything, and its only
//! constructor is private to this crate, so no other crate can make one (the compile-fail doctests below are the proof;
//! `tests/scope.rs` adds structural checks of the sources). There is no wildcard: a project is allowed only through a
//! grant that names that project and that action, and organization membership alone grants no project data.
//!
//! ```compile_fail
//! use sp_auth::testing::issue_scope;
//! use sp_auth::{PolicyEpoch, Scope};
//! use sp_model::Id;
//! // every field is named with a value of its type, so the only thing wrong with the literal is that the fields are
//! // private to the crate
//! let id = Id::from_bytes([1; 16]).unwrap();
//! let held = issue_scope(id, id, PolicyEpoch::new(1), &[], &[]);
//! let _ = Scope {
//!     org: held.org(),
//!     principal: held.principal(),
//!     policy_epoch: held.policy_epoch(),
//!     fingerprint: held.fingerprint(),
//!     grants: Default::default(),
//!     sources: Default::default(),
//!     elevation_audit: None,
//!     lease_deadline: None,
//!     org_admin: false,
//! };
//! ```
//!
//! ```compile_fail,E0624
//! use sp_auth::{Permission, PolicyEpoch, Scope};
//! use sp_model::Id;
//! // the constructor is private to the crate
//! let id = Id::from_bytes([1; 16]).unwrap();
//! let _ = Scope::issue(
//!     id,
//!     id,
//!     PolicyEpoch::new(1),
//!     Vec::<(Id, Permission)>::new(),
//!     Vec::<(Id, sp_auth::SourceName)>::new(),
//! );
//! ```
//!
//! ```compile_fail,E0277
//! use sp_auth::Scope;
//! // a scope cannot be parsed from text (nor decoded from telemetry)
//! let _: Scope = "org=1;principal=2".parse::<Scope>().unwrap();
//! ```
//!
//! ```compile_fail,E0599
//! use sp_auth::Scope;
//! // there is no default scope and no wildcard scope
//! let _ = Scope::default();
//! ```
//!
//! ```compile_fail,E0423
//! use sp_auth::VisibilityFingerprint;
//! // a fingerprint cannot be written down either: it is computed from the entitlements
//! let _ = VisibilityFingerprint([0u8; 32]);
//! ```
//!
//! ```compile_fail,E0277
//! // C02-7: Scope must never implement serde::Deserialize even with serde in sp-auth.
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<sp_auth::Scope>();
//! ```
//!
//! ```compile_fail,E0277
//! // C02-7: VisibilityFingerprint must never implement serde::Deserialize.
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<sp_auth::VisibilityFingerprint>();
//! ```
//!
//! ```
//! // C02-7 positive control: a normal Deserialize type satisfies the exact same bound.
//! #[derive(serde::Deserialize)]
//! struct Control {
//!     value: u8,
//! }
//! fn assert_deserialize<T: serde::de::DeserializeOwned>() {}
//! assert_deserialize::<Control>();
//! assert_deserialize::<sp_auth::config::InstallConfig>();
//! ```
//!
//! # The visibility fingerprint
//!
//! The fingerprint is SHA-256 over this byte string (all integers big endian), computed by this crate when the scope is
//! issued and never taken from a caller:
//!
//! ```text
//! "sp-auth/visibility-fingerprint/v1"
//! org (16 bytes)  principal (16 bytes)
//! number of project grants (u64), then each (project (16), permission code (1)), sorted by project, then code
//! number of source grants (u64), then each (project (16), name length (u32), name), sorted by project, then name
//! ```
//!
//! Every project/action grant and every named-source reader grant is part of the input, so a change of any entitlement
//! changes the fingerprint, and two principals never share one (the principal and the org are in the input, and the
//! lengths and counts make the encoding unambiguous). The policy epoch is not in the input: caches key the org, the
//! fingerprint and the epoch separately (contract C02), and the epoch moves on every grant or revocation of the org.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use sp_model::{Id, sha256};
use sp_sim::Mono;

/// The permissions of design section 4.
///
/// There is no implication between them: `org.admin` and `instance.admin` do not stand for any other permission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Permission {
    TelemetryRead,
    TelemetryIngest,
    RawRead,
    ArtifactsRead,
    ArtifactsWrite,
    ReplayRead,
    ProfilesRead,
    IssuesWrite,
    IncidentsWrite,
    RulesWrite,
    PolicyWrite,
    OrgAdmin,
    InstanceAdmin,
}

impl Permission {
    /// Every permission, in declaration order.
    pub const ALL: [Permission; 13] = [
        Permission::TelemetryRead,
        Permission::TelemetryIngest,
        Permission::RawRead,
        Permission::ArtifactsRead,
        Permission::ArtifactsWrite,
        Permission::ReplayRead,
        Permission::ProfilesRead,
        Permission::IssuesWrite,
        Permission::IncidentsWrite,
        Permission::RulesWrite,
        Permission::PolicyWrite,
        Permission::OrgAdmin,
        Permission::InstanceAdmin,
    ];

    /// The canonical wire/policy string of this permission (design section 4).
    pub const fn as_str(self) -> &'static str {
        match self {
            Permission::TelemetryRead => "telemetry.read",
            Permission::TelemetryIngest => "telemetry.ingest",
            Permission::RawRead => "raw.read",
            Permission::ArtifactsRead => "artifacts.read",
            Permission::ArtifactsWrite => "artifacts.write",
            Permission::ReplayRead => "replay.read",
            Permission::ProfilesRead => "profiles.read",
            Permission::IssuesWrite => "issues.write",
            Permission::IncidentsWrite => "incidents.write",
            Permission::RulesWrite => "rules.write",
            Permission::PolicyWrite => "policy.write",
            Permission::OrgAdmin => "org.admin",
            Permission::InstanceAdmin => "instance.admin",
        }
    }

    /// Parses a canonical permission name.
    pub fn parse(name: &str) -> Option<Permission> {
        match name {
            "telemetry.read" => Some(Permission::TelemetryRead),
            "telemetry.ingest" => Some(Permission::TelemetryIngest),
            "raw.read" => Some(Permission::RawRead),
            "artifacts.read" => Some(Permission::ArtifactsRead),
            "artifacts.write" => Some(Permission::ArtifactsWrite),
            "replay.read" => Some(Permission::ReplayRead),
            "profiles.read" => Some(Permission::ProfilesRead),
            "issues.write" => Some(Permission::IssuesWrite),
            "incidents.write" => Some(Permission::IncidentsWrite),
            "rules.write" => Some(Permission::RulesWrite),
            "policy.write" => Some(Permission::PolicyWrite),
            "org.admin" => Some(Permission::OrgAdmin),
            "instance.admin" => Some(Permission::InstanceAdmin),
            _ => None,
        }
    }

    /// The byte of this permission in the fingerprint input. The values are part of the encoding.
    const fn code(self) -> u8 {
        match self {
            Permission::TelemetryRead => 0,
            Permission::TelemetryIngest => 1,
            Permission::RawRead => 2,
            Permission::ArtifactsRead => 3,
            Permission::ArtifactsWrite => 4,
            Permission::ReplayRead => 5,
            Permission::ProfilesRead => 6,
            Permission::IssuesWrite => 7,
            Permission::IncidentsWrite => 8,
            Permission::RulesWrite => 9,
            Permission::PolicyWrite => 10,
            Permission::OrgAdmin => 11,
            Permission::InstanceAdmin => 12,
        }
    }
}

/// The policy epoch of an organization: it increases on every grant or revocation, and a result is current only when
/// the epoch it was computed under is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyEpoch(u64);

impl PolicyEpoch {
    pub const fn new(epoch: u64) -> PolicyEpoch {
        PolicyEpoch(epoch)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The longest source name, in bytes.
const MAX_SOURCE_NAME: usize = 128;

/// The name of a restricted raw source, within a project (design section 5: a named `restricted_raw` source policy).
///
/// A name is 1 to 128 printable ASCII characters without spaces. The seam only needs a value that is compared and
/// hashed exactly; the source policy of a later phase owns what a valid name is beyond that.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceName(String);

/// A source name that is empty, longer than 128 bytes or not printable ASCII without spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSourceName;

impl fmt::Display for InvalidSourceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a source name is 1 to 128 printable ASCII characters without spaces")
    }
}

impl core::error::Error for InvalidSourceName {}

impl SourceName {
    pub fn new(name: &str) -> Result<SourceName, InvalidSourceName> {
        if name.is_empty()
            || name.len() > MAX_SOURCE_NAME
            || !name.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(InvalidSourceName);
        }
        Ok(SourceName(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The identity of what a principal may see: a digest over the org, the principal and every effective project/action
/// and named-source reader entitlement (the encoding is in the module documentation). Caches, cursors, live replays and
/// exports bind it, so two principals with different entitlements never share a cached result.
///
/// It can be made only by issuing a [`Scope`]; it is read from [`Scope::fingerprint`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VisibilityFingerprint([u8; 32]);

impl VisibilityFingerprint {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for VisibilityFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for VisibilityFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VisibilityFingerprint({self})")
    }
}

const FINGERPRINT_DOMAIN: &[u8] = b"sp-auth/visibility-fingerprint/v1";
const ELEVATED_FINGERPRINT_DOMAIN: &[u8] = b"sp-auth/visibility-fingerprint/v1/elevated";

type Grants = BTreeMap<Id, BTreeSet<Permission>>;
type Sources = BTreeMap<Id, BTreeSet<SourceName>>;

fn fingerprint(
    org: Id,
    principal: Id,
    grants: &Grants,
    sources: &Sources,
) -> VisibilityFingerprint {
    let mut input = Vec::new();
    input.extend_from_slice(FINGERPRINT_DOMAIN);
    input.extend_from_slice(org.as_bytes());
    input.extend_from_slice(principal.as_bytes());
    let count = |n: usize| {
        u64::try_from(n)
            .expect("a count fits in 64 bits")
            .to_be_bytes()
    };
    input.extend_from_slice(&count(grants.values().map(BTreeSet::len).sum()));
    for (project, actions) in grants {
        for action in actions {
            input.extend_from_slice(project.as_bytes());
            input.push(action.code());
        }
    }
    input.extend_from_slice(&count(sources.values().map(BTreeSet::len).sum()));
    for (project, names) in sources {
        for name in names {
            input.extend_from_slice(project.as_bytes());
            let length = u32::try_from(name.0.len()).expect("a source name is at most 128 bytes");
            input.extend_from_slice(&length.to_be_bytes());
            input.extend_from_slice(name.0.as_bytes());
        }
    }
    VisibilityFingerprint(sha256(&input))
}

/// The authorization context of one principal in one organization.
///
/// Storage and query interfaces take a `&Scope` and ask it; they never take an org or project ID, a grant or a
/// predicate from the caller in its place.
#[derive(Clone, Debug)]
pub struct Scope {
    org: Id,
    principal: Id,
    policy_epoch: PolicyEpoch,
    fingerprint: VisibilityFingerprint,
    grants: Grants,
    sources: Sources,
    elevation_audit: Option<Id>,
    lease_deadline: Option<Mono>,
    org_admin: bool,
}

impl Scope {
    /// Issues a scope for the given entitlements. Only this crate calls it (`pub(crate)`): production issuance goes
    /// through [`crate::service::AuthService`] and tests go through `testing`. The fingerprint is computed here from
    /// exactly the entitlements the scope keeps, in any order and with repeats, so it cannot disagree with them.
    pub(crate) fn issue(
        org: Id,
        principal: Id,
        policy_epoch: PolicyEpoch,
        grants: impl IntoIterator<Item = (Id, Permission)>,
        sources: impl IntoIterator<Item = (Id, SourceName)>,
    ) -> Scope {
        let mut granted = Grants::new();
        for (project, action) in grants {
            granted.entry(project).or_default().insert(action);
        }
        let mut readable = Sources::new();
        for (project, name) in sources {
            readable.entry(project).or_default().insert(name);
        }
        Scope {
            org,
            principal,
            policy_epoch,
            fingerprint: fingerprint(org, principal, &granted, &readable),
            grants: granted,
            sources: readable,
            elevation_audit: None,
            lease_deadline: None,
            org_admin: false,
        }
    }

    pub(crate) fn with_lease(mut self, deadline: Mono) -> Scope {
        self.lease_deadline = Some(deadline);
        self
    }

    pub(crate) fn with_org_admin(mut self) -> Scope {
        self.org_admin = true;
        self
    }

    pub(crate) fn with_elevation_audit(mut self, audit_id: Id) -> Scope {
        let mut input = Vec::with_capacity(ELEVATED_FINGERPRINT_DOMAIN.len() + 16 + 32);
        input.extend_from_slice(ELEVATED_FINGERPRINT_DOMAIN);
        input.extend_from_slice(audit_id.as_bytes());
        input.extend_from_slice(self.fingerprint.as_bytes());
        self.fingerprint = VisibilityFingerprint(sha256(&input));
        self.elevation_audit = Some(audit_id);
        self
    }

    pub(crate) fn refresh_lease(&mut self, deadline: Mono) {
        self.lease_deadline = Some(deadline);
    }

    pub fn org(&self) -> Id {
        self.org
    }

    pub fn principal(&self) -> Id {
        self.principal
    }

    /// The policy epoch the scope was issued under.
    pub fn policy_epoch(&self) -> PolicyEpoch {
        self.policy_epoch
    }

    pub fn fingerprint(&self) -> VisibilityFingerprint {
        self.fingerprint
    }

    /// The committed audit ID when this scope was issued under an `instance.admin` elevation.
    pub fn elevation_audit(&self) -> Option<Id> {
        self.elevation_audit
    }

    /// Reports whether this scope was issued via instance-admin elevation.
    pub fn is_elevated(&self) -> bool {
        self.elevation_audit.is_some()
    }

    /// Reports whether this scope carries organization-administrator authority (`org.admin`).
    ///
    /// Per design section 4, `org.admin` does NOT imply any other project permission (`allows`).
    pub fn is_org_admin(&self) -> bool {
        self.org_admin
    }

    /// The monotonic compute lease deadline (`<= 5 s` per C02-4), if lease-tracked.
    pub fn lease_deadline(&self) -> Option<Mono> {
        self.lease_deadline
    }

    /// Reports whether the compute lease is still valid at `now`.
    pub fn lease_valid(&self, now: Mono) -> bool {
        self.lease_deadline.is_none_or(|deadline| now < deadline)
    }

    /// Returns all `(project, permission)` grants held by this scope in deterministic order.
    pub(crate) fn granted_entries(&self) -> Vec<(Id, Permission)> {
        let mut out = Vec::new();
        for (&project, actions) in &self.grants {
            for &action in actions {
                out.push((project, action));
            }
        }
        out
    }

    /// Whether the scope holds exactly this action on exactly this project. Organization membership grants nothing, no
    /// permission implies another, and a project the scope has no grant for allows nothing.
    pub fn allows(&self, project: Id, action: Permission) -> bool {
        self.grants
            .get(&project)
            .is_some_and(|actions| actions.contains(&action))
    }

    /// Whether the scope may read the named restricted source of the project: `raw.read` on the project and the reader
    /// grant of that source, both.
    pub fn allows_source(&self, project: Id, source: &SourceName) -> bool {
        self.allows(project, Permission::RawRead)
            && self
                .sources
                .get(&project)
                .is_some_and(|names| names.contains(source))
    }
}
