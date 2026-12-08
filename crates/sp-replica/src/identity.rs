//! Member identity, format/layout version guard, amnesia refusal (`D3-5`, D86), and node-local
//! layout guard (`O12-1`, `C05-14`) (Task 2.14).
//!
//! This module is a sans-IO core scanned by `cargo xtask lint-seams`.
//!
//! # Guarantees
//!
//! 1. **Durable member incarnation:** A node writes its [`MemberIdentity`] (`"SPID"` v1 with
//!    CRC-32C) atomically when creating its first write domain.
//! 2. **Incompatible format/layout refusal (`D3-5`):** Any member presenting an unknown
//!    `format_version` or `layout_version` is refused at open and handshake and NEVER votes.
//! 3. **No amnesia voter (`D3-5`, D86):** A voter started over an empty, shorter, or foreign
//!    state (wrong cluster, node, or incarnation) is refused with a typed [`IdentityRefusal`]
//!    directing the operator to `replace-node or restore` and NEVER votes.
//! 4. **Bootstrapping learner admission (Task 2.5):** A bootstrapping learner with an empty disk
//!    IS admitted when authorized by the control membership record ([`ControlMembership`]), never
//!    solely by a snapshot `ConfState`, and cannot vote until promoted.
//! 5. **Ordinary lag is not refusal (Task 2.5):** A valid voter whose durable log lags behind the
//!    leader's commit is admitted normally.
//! 6. **Local layout never replicated (`O12-1`, `C05-14`):** [`LocalLayoutState::publish_cas`]
//!    updates node-local layout by compare-and-swap on revision with no leader term or quorum
//!    read, and [`validate_replicated_payload`] refuses local layout artifacts from Raft entries.

use core::fmt;
use std::collections::BTreeMap;
use std::path::Path;

use raft::eraftpb::{Message, MessageType};
use sp_model::{Cause, Fault, Id, InvalidReason, Stage};
use sp_sim::{Disk, DiskError};

use crate::net::wire::{Handshake, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, crc32c};
use crate::snapshot::{ControlMembership, MemberRole};

/// File name of the durable node identity record stored in the node's first domain.
pub const MEMBER_IDENTITY_FILE: &str = "MEMBER_ID";

/// Four-byte magic starting every encoded [`MemberIdentity`] (`"SPID"`).
pub const MEMBER_IDENTITY_MAGIC: [u8; 4] = *b"SPID";

/// Binary format version of [`MemberIdentity`].
pub const MEMBER_IDENTITY_VERSION: u16 = 1;

/// Maximum UTF-8 byte length of a `storage_identity` label.
pub const MAX_STORAGE_IDENTITY_LEN: usize = 128;

// ------------------------------------------------------------------------------------------------
// Durable MemberIdentity (`MEMBER_ID`)
// ------------------------------------------------------------------------------------------------

/// Durable identity of a server node persisted with its first write domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberIdentity {
    pub format_version: u16,
    pub layout_version: u16,
    pub cluster_id: Id,
    pub node_id: u64,
    pub incarnation: u64,
    pub storage_identity: String,
}

/// Errors building, encoding, decoding, or loading a [`MemberIdentity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    InvalidNodeId,
    InvalidIncarnation,
    InvalidStorageIdentity,
    BadMagic,
    UnsupportedVersion(u16),
    UnsupportedFormatVersion(u16),
    UnsupportedLayoutVersion(u16),
    Truncated,
    TrailingBytes,
    ChecksumMismatch,
    ZeroClusterId,
    Io(DiskError),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNodeId => write!(f, "member node_id must be nonzero"),
            Self::InvalidIncarnation => write!(f, "member incarnation must be nonzero"),
            Self::InvalidStorageIdentity => {
                write!(
                    f,
                    "storage_identity must be non-empty ASCII (<= {MAX_STORAGE_IDENTITY_LEN} bytes)"
                )
            }
            Self::BadMagic => write!(f, "bad MEMBER_ID magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported MEMBER_ID record version {v}"),
            Self::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported member format_version {v}")
            }
            Self::UnsupportedLayoutVersion(v) => {
                write!(f, "unsupported member layout_version {v}")
            }
            Self::Truncated => write!(f, "truncated MEMBER_ID record"),
            Self::TrailingBytes => write!(f, "trailing bytes in MEMBER_ID record"),
            Self::ChecksumMismatch => write!(f, "MEMBER_ID CRC-32C checksum mismatch"),
            Self::ZeroClusterId => write!(f, "MEMBER_ID cluster_id must be nonzero"),
            Self::Io(e) => write!(f, "MEMBER_ID disk I/O error: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

fn is_valid_storage_identity(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= MAX_STORAGE_IDENTITY_LEN
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

impl MemberIdentity {
    /// Builds a v1 [`MemberIdentity`] validating all required fields.
    pub fn new(
        cluster_id: Id,
        node_id: u64,
        incarnation: u64,
        storage_identity: impl Into<String>,
    ) -> Result<MemberIdentity, IdentityError> {
        if node_id == 0 {
            return Err(IdentityError::InvalidNodeId);
        }
        if incarnation == 0 {
            return Err(IdentityError::InvalidIncarnation);
        }
        let storage_identity = storage_identity.into();
        if !is_valid_storage_identity(&storage_identity) {
            return Err(IdentityError::InvalidStorageIdentity);
        }
        Ok(MemberIdentity {
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
            cluster_id,
            node_id,
            incarnation,
            storage_identity,
        })
    }

    /// Encodes `self` into its canonical `"SPID"` v1 binary form with trailing CRC-32C.
    ///
    /// Layout (little-endian):
    /// - `0..4`: magic `"SPID"`
    /// - `4..6`: record version (`1`)
    /// - `6..8`: `format_version` (`u16`)
    /// - `8..10`: `layout_version` (`u16`)
    /// - `10..12`: `storage_identity_len` (`u16`)
    /// - `12..28`: `cluster_id` (16 bytes)
    /// - `28..36`: `node_id` (`u64`)
    /// - `36..44`: `incarnation` (`u64`)
    /// - `44..44+len`: `storage_identity` bytes
    /// - `..+4`: `crc32c` over all preceding bytes
    pub fn encode(&self) -> Result<Vec<u8>, IdentityError> {
        if self.node_id == 0 {
            return Err(IdentityError::InvalidNodeId);
        }
        if self.incarnation == 0 {
            return Err(IdentityError::InvalidIncarnation);
        }
        if !is_valid_storage_identity(&self.storage_identity) {
            return Err(IdentityError::InvalidStorageIdentity);
        }
        let slen = self.storage_identity.len() as u16;
        let mut out = Vec::with_capacity(48 + self.storage_identity.len());
        out.extend_from_slice(&MEMBER_IDENTITY_MAGIC);
        out.extend_from_slice(&MEMBER_IDENTITY_VERSION.to_le_bytes());
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.extend_from_slice(&self.layout_version.to_le_bytes());
        out.extend_from_slice(&slen.to_le_bytes());
        out.extend_from_slice(self.cluster_id.as_bytes());
        out.extend_from_slice(&self.node_id.to_le_bytes());
        out.extend_from_slice(&self.incarnation.to_le_bytes());
        out.extend_from_slice(self.storage_identity.as_bytes());
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Strictly decodes and validates a `"SPID"` v1 [`MemberIdentity`].
    pub fn decode(bytes: &[u8]) -> Result<MemberIdentity, IdentityError> {
        if bytes.len() < 48 {
            return Err(IdentityError::Truncated);
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(tail.try_into().expect("4 bytes"));
        if crc32c(body) != want_crc {
            return Err(IdentityError::ChecksumMismatch);
        }
        if body[0..4] != MEMBER_IDENTITY_MAGIC {
            return Err(IdentityError::BadMagic);
        }
        let rec_ver = u16::from_le_bytes([body[4], body[5]]);
        if rec_ver != MEMBER_IDENTITY_VERSION {
            return Err(IdentityError::UnsupportedVersion(rec_ver));
        }
        let format_version = u16::from_le_bytes([body[6], body[7]]);
        if format_version != PEER_WIRE_VERSION_V1 {
            return Err(IdentityError::UnsupportedFormatVersion(format_version));
        }
        let layout_version = u16::from_le_bytes([body[8], body[9]]);
        if layout_version != PEER_LAYOUT_VERSION_V1 {
            return Err(IdentityError::UnsupportedLayoutVersion(layout_version));
        }
        let slen = u16::from_le_bytes([body[10], body[11]]) as usize;
        if slen == 0 || slen > MAX_STORAGE_IDENTITY_LEN {
            return Err(IdentityError::InvalidStorageIdentity);
        }
        let expected_body_len = 44 + slen;
        if body.len() < expected_body_len {
            return Err(IdentityError::Truncated);
        }
        if body.len() > expected_body_len {
            return Err(IdentityError::TrailingBytes);
        }
        let mut cid = [0u8; 16];
        cid.copy_from_slice(&body[12..28]);
        let cluster_id = Id::from_bytes(cid).map_err(|_| IdentityError::ZeroClusterId)?;
        let node_id = u64::from_le_bytes(body[28..36].try_into().expect("8 bytes"));
        if node_id == 0 {
            return Err(IdentityError::InvalidNodeId);
        }
        let incarnation = u64::from_le_bytes(body[36..44].try_into().expect("8 bytes"));
        if incarnation == 0 {
            return Err(IdentityError::InvalidIncarnation);
        }
        let sbytes = &body[44..expected_body_len];
        let storage_identity =
            std::str::from_utf8(sbytes).map_err(|_| IdentityError::InvalidStorageIdentity)?;
        if !is_valid_storage_identity(storage_identity) {
            return Err(IdentityError::InvalidStorageIdentity);
        }
        Ok(MemberIdentity {
            format_version,
            layout_version,
            cluster_id,
            node_id,
            incarnation,
            storage_identity: storage_identity.to_owned(),
        })
    }

    /// Persists this identity atomically into `<dir>/MEMBER_ID` on `disk` (write temp, sync file,
    /// rename, sync dir).
    pub fn create_in_disk<D: Disk>(&self, disk: &mut D, dir: &Path) -> Result<(), IdentityError> {
        let encoded = self.encode()?;
        let tmp = dir.join("MEMBER_ID.tmp");
        let dst = dir.join(MEMBER_IDENTITY_FILE);
        let _ = disk.remove(&tmp);
        let f = disk.create(&tmp).map_err(IdentityError::Io)?;
        disk.write_all_at(f, 0, &encoded)
            .map_err(IdentityError::Io)?;
        disk.sync_data(f).map_err(IdentityError::Io)?;
        disk.rename(&tmp, &dst).map_err(IdentityError::Io)?;
        disk.sync_dir(dir).map_err(IdentityError::Io)?;
        Ok(())
    }

    /// Loads `<dir>/MEMBER_ID` from `disk`, returning `Ok(None)` if absent.
    pub fn load_from_disk<D: Disk>(
        disk: &mut D,
        dir: &Path,
    ) -> Result<Option<MemberIdentity>, IdentityError> {
        let path = dir.join(MEMBER_IDENTITY_FILE);
        match disk.open(&path) {
            Ok(f) => {
                let len = disk.len(f).map_err(IdentityError::Io)? as usize;
                let mut buf = vec![0u8; len];
                if len > 0 {
                    disk.read_exact_at(f, 0, &mut buf)
                        .map_err(IdentityError::Io)?;
                }
                Ok(Some(MemberIdentity::decode(&buf)?))
            }
            Err(DiskError::NotFound) => Ok(None),
            Err(e) => Err(IdentityError::Io(e)),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Member Open / Handshake Admission Guard (`D3-5`, D86)
// ------------------------------------------------------------------------------------------------

/// Observed durable disk state of a member attempting to open or complete handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskStateKind {
    /// Valid durable state for this `(cluster_id, node_id, incarnation)`. Ordinary lag behind
    /// leader commit is represented here and is NEVER refused.
    Valid {
        term: u64,
        last_index: u64,
        commit_index: u64,
        applied_index: u64,
    },
    /// Empty or wiped disk with no prior durable Raft WAL / state.
    Empty,
    /// Shorter/truncated durable state than required by the member's certified history.
    Shorter {
        observed_last_index: u64,
        required_min_index: u64,
    },
    /// Durable state belonging to another cluster, another node, or another incarnation.
    Foreign {
        found_cluster_id: Id,
        found_node_id: u64,
        found_incarnation: u64,
    },
    /// Unreadable or corrupt durable state.
    Corrupt(String),
}

/// Complete open/handshake verification input for a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberOpenCheck {
    pub expected_cluster_id: Id,
    pub raft_id: u64,
    pub node_id: u64,
    pub incarnation: u64,
    pub format_version: u16,
    pub layout_version: u16,
    pub disk_state: DiskStateKind,
}

/// Operator recovery directive embedded in every typed [`IdentityRefusal`] (D86).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Operator must run `replace-node` or `restore` from a verified backup (D86).
    ReplaceNodeOrRestore,
    /// Operator must align binary format/layout version or restore compatible state.
    UpgradeOrRestore,
}

/// Typed refusal returned when a member cannot safely open or participate in voting (`D3-5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRefusal {
    UnsupportedFormatVersion {
        raft_id: u64,
        found: u16,
        supported: u16,
        action: RecoveryAction,
    },
    UnsupportedLayoutVersion {
        raft_id: u64,
        found: u16,
        supported: u16,
        action: RecoveryAction,
    },
    UnauthorizedMember {
        raft_id: u64,
        node_id: u64,
        incarnation: u64,
        action: RecoveryAction,
    },
    IncarnationMismatch {
        raft_id: u64,
        expected: u64,
        got: u64,
        action: RecoveryAction,
    },
    AmnesiacVoterEmptyState {
        raft_id: u64,
        node_id: u64,
        incarnation: u64,
        action: RecoveryAction,
    },
    AmnesiacVoterShorterState {
        raft_id: u64,
        observed_last_index: u64,
        required_min_index: u64,
        action: RecoveryAction,
    },
    ForeignState {
        raft_id: u64,
        expected_cluster: Id,
        found_cluster: Id,
        expected_node: u64,
        found_node: u64,
        expected_incarnation: u64,
        found_incarnation: u64,
        action: RecoveryAction,
    },
    CorruptState {
        raft_id: u64,
        detail: String,
        action: RecoveryAction,
    },
}

impl IdentityRefusal {
    /// A refused member is NEVER allowed to vote (`D3-5`).
    pub const fn can_vote(&self) -> bool {
        false
    }

    pub const fn recovery_action(&self) -> RecoveryAction {
        match self {
            Self::UnsupportedFormatVersion { action, .. }
            | Self::UnsupportedLayoutVersion { action, .. }
            | Self::UnauthorizedMember { action, .. }
            | Self::IncarnationMismatch { action, .. }
            | Self::AmnesiacVoterEmptyState { action, .. }
            | Self::AmnesiacVoterShorterState { action, .. }
            | Self::ForeignState { action, .. }
            | Self::CorruptState { action, .. } => *action,
        }
    }
}

impl fmt::Display for IdentityRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormatVersion {
                raft_id,
                found,
                supported,
                ..
            } => write!(
                f,
                "refused member {raft_id}: unsupported format version {found} (supported {supported}); upgrade or restore"
            ),
            Self::UnsupportedLayoutVersion {
                raft_id,
                found,
                supported,
                ..
            } => write!(
                f,
                "refused member {raft_id}: unsupported layout version {found} (supported {supported}); upgrade or restore"
            ),
            Self::UnauthorizedMember {
                raft_id,
                node_id,
                incarnation,
                ..
            } => write!(
                f,
                "refused member {raft_id} (node={node_id}, incarnation={incarnation}): absent from control membership; run replace-node or restore"
            ),
            Self::IncarnationMismatch {
                raft_id,
                expected,
                got,
                ..
            } => write!(
                f,
                "refused member {raft_id}: incarnation mismatch (expected {expected}, got {got}); run replace-node or restore"
            ),
            Self::AmnesiacVoterEmptyState {
                raft_id,
                node_id,
                incarnation,
                ..
            } => write!(
                f,
                "refused voter {raft_id} (node={node_id}, incarnation={incarnation}) over empty state (amnesia hazard, never votes); run replace-node or restore"
            ),
            Self::AmnesiacVoterShorterState {
                raft_id,
                observed_last_index,
                required_min_index,
                ..
            } => write!(
                f,
                "refused member {raft_id}: durable state shorter than certified history (observed {observed_last_index} < required {required_min_index}); run replace-node or restore"
            ),
            Self::ForeignState {
                raft_id,
                expected_cluster,
                found_cluster,
                expected_node,
                found_node,
                expected_incarnation,
                found_incarnation,
                ..
            } => write!(
                f,
                "refused member {raft_id}: foreign disk state (cluster {found_cluster} vs {expected_cluster}, node {found_node} vs {expected_node}, inc {found_incarnation} vs {expected_incarnation}); run replace-node or restore"
            ),
            Self::CorruptState {
                raft_id, detail, ..
            } => write!(
                f,
                "refused member {raft_id}: unverifiable/corrupt state ({detail}); run replace-node or restore"
            ),
        }
    }
}

impl std::error::Error for IdentityRefusal {}

impl From<IdentityRefusal> for Fault {
    fn from(refusal: IdentityRefusal) -> Fault {
        let cause = match refusal {
            IdentityRefusal::UnsupportedFormatVersion { .. }
            | IdentityRefusal::UnsupportedLayoutVersion { .. } => Cause::Unsupported,
            IdentityRefusal::CorruptState { .. } => Cause::Corrupt,
            _ => Cause::FailedClosed,
        };
        Fault::at(Stage::NotCommitted, cause)
    }
}

/// Result of admitting a member after open/handshake checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// Active voting member with valid state (including ordinary lag); permitted to vote.
    AdmittedVoter {
        raft_id: u64,
        node_id: u64,
        incarnation: u64,
    },
    /// Bootstrapping learner authorized by control membership record; may NOT vote until promoted.
    BootstrappingLearner {
        raft_id: u64,
        node_id: u64,
        incarnation: u64,
    },
}

impl AdmissionOutcome {
    /// True iff this admitted member is permitted to cast Raft votes.
    pub const fn may_vote(self) -> bool {
        matches!(self, AdmissionOutcome::AdmittedVoter { .. })
    }
}

/// Verifies whether a member may safely open or participate under `membership` (`D3-5`, D86,
/// Task 2.5 amendments).
pub fn verify_member_open(
    check: &MemberOpenCheck,
    membership: &ControlMembership,
) -> Result<AdmissionOutcome, IdentityRefusal> {
    if check.format_version != PEER_WIRE_VERSION_V1 {
        return Err(IdentityRefusal::UnsupportedFormatVersion {
            raft_id: check.raft_id,
            found: check.format_version,
            supported: PEER_WIRE_VERSION_V1,
            action: RecoveryAction::UpgradeOrRestore,
        });
    }
    if check.layout_version != PEER_LAYOUT_VERSION_V1 {
        return Err(IdentityRefusal::UnsupportedLayoutVersion {
            raft_id: check.raft_id,
            found: check.layout_version,
            supported: PEER_LAYOUT_VERSION_V1,
            action: RecoveryAction::UpgradeOrRestore,
        });
    }
    let Some(record) = membership.get(check.raft_id) else {
        return Err(IdentityRefusal::UnauthorizedMember {
            raft_id: check.raft_id,
            node_id: check.node_id,
            incarnation: check.incarnation,
            action: RecoveryAction::ReplaceNodeOrRestore,
        });
    };
    if record.format_version != PEER_WIRE_VERSION_V1 {
        return Err(IdentityRefusal::UnsupportedFormatVersion {
            raft_id: check.raft_id,
            found: record.format_version,
            supported: PEER_WIRE_VERSION_V1,
            action: RecoveryAction::UpgradeOrRestore,
        });
    }
    if record.layout_version != PEER_LAYOUT_VERSION_V1 {
        return Err(IdentityRefusal::UnsupportedLayoutVersion {
            raft_id: check.raft_id,
            found: record.layout_version,
            supported: PEER_LAYOUT_VERSION_V1,
            action: RecoveryAction::UpgradeOrRestore,
        });
    }
    if record.node_id != check.node_id {
        return Err(IdentityRefusal::ForeignState {
            raft_id: check.raft_id,
            expected_cluster: check.expected_cluster_id,
            found_cluster: check.expected_cluster_id,
            expected_node: record.node_id,
            found_node: check.node_id,
            expected_incarnation: record.incarnation,
            found_incarnation: check.incarnation,
            action: RecoveryAction::ReplaceNodeOrRestore,
        });
    }
    if record.incarnation != check.incarnation {
        return Err(IdentityRefusal::IncarnationMismatch {
            raft_id: check.raft_id,
            expected: record.incarnation,
            got: check.incarnation,
            action: RecoveryAction::ReplaceNodeOrRestore,
        });
    }

    match &check.disk_state {
        DiskStateKind::Foreign {
            found_cluster_id,
            found_node_id,
            found_incarnation,
        } => Err(IdentityRefusal::ForeignState {
            raft_id: check.raft_id,
            expected_cluster: check.expected_cluster_id,
            found_cluster: *found_cluster_id,
            expected_node: check.node_id,
            found_node: *found_node_id,
            expected_incarnation: check.incarnation,
            found_incarnation: *found_incarnation,
            action: RecoveryAction::ReplaceNodeOrRestore,
        }),
        DiskStateKind::Corrupt(detail) => Err(IdentityRefusal::CorruptState {
            raft_id: check.raft_id,
            detail: detail.clone(),
            action: RecoveryAction::ReplaceNodeOrRestore,
        }),
        DiskStateKind::Shorter {
            observed_last_index,
            required_min_index,
        } => Err(IdentityRefusal::AmnesiacVoterShorterState {
            raft_id: check.raft_id,
            observed_last_index: *observed_last_index,
            required_min_index: *required_min_index,
            action: RecoveryAction::ReplaceNodeOrRestore,
        }),
        DiskStateKind::Empty => match record.role {
            MemberRole::BootstrappingLearner => Ok(AdmissionOutcome::BootstrappingLearner {
                raft_id: check.raft_id,
                node_id: check.node_id,
                incarnation: check.incarnation,
            }),
            MemberRole::Voter => Err(IdentityRefusal::AmnesiacVoterEmptyState {
                raft_id: check.raft_id,
                node_id: check.node_id,
                incarnation: check.incarnation,
                action: RecoveryAction::ReplaceNodeOrRestore,
            }),
        },
        DiskStateKind::Valid {
            last_index,
            commit_index,
            applied_index,
            ..
        } => {
            if *applied_index > *commit_index || *commit_index > *last_index {
                return Err(IdentityRefusal::CorruptState {
                    raft_id: check.raft_id,
                    detail: format!(
                        "inconsistent disk indices: applied={applied_index} commit={commit_index} last={last_index}"
                    ),
                    action: RecoveryAction::ReplaceNodeOrRestore,
                });
            }
            // Ordinary lag is NOT refused (`Membership.tla`: `RefusedMemberNeverVotes`).
            match record.role {
                MemberRole::Voter => Ok(AdmissionOutcome::AdmittedVoter {
                    raft_id: check.raft_id,
                    node_id: check.node_id,
                    incarnation: check.incarnation,
                }),
                MemberRole::BootstrappingLearner => Ok(AdmissionOutcome::BootstrappingLearner {
                    raft_id: check.raft_id,
                    node_id: check.node_id,
                    incarnation: check.incarnation,
                }),
            }
        }
    }
}

/// Verifies a `peer-v1` [`Handshake`] against control membership and observed disk state (`D3-5`).
pub fn verify_peer_handshake(
    hs: &Handshake,
    raft_id: u64,
    membership: &ControlMembership,
    disk_state: &DiskStateKind,
    expected_cluster_id: Id,
) -> Result<AdmissionOutcome, IdentityRefusal> {
    let check = MemberOpenCheck {
        expected_cluster_id,
        raft_id,
        node_id: hs.node_id,
        incarnation: hs.incarnation,
        format_version: hs.format_version,
        layout_version: hs.layout_version,
        disk_state: disk_state.clone(),
    };
    verify_member_open(&check, membership)
}

/// Per-group sans-IO admission gate enforcing `RefusedMemberNeverVotes` and `NoAmnesiaVoter`.
#[derive(Clone, Debug, Default)]
pub struct IdentityGate {
    admitted: BTreeMap<u64, AdmissionOutcome>,
    refused: BTreeMap<u64, IdentityRefusal>,
    dropped_messages: u64,
    dropped_vote_messages: u64,
}

impl IdentityGate {
    pub fn new() -> IdentityGate {
        IdentityGate::default()
    }

    /// Evaluates `check` against `membership`, recording admission or refusal for `check.raft_id`.
    pub fn admit_or_refuse(
        &mut self,
        check: &MemberOpenCheck,
        membership: &ControlMembership,
    ) -> Result<AdmissionOutcome, IdentityRefusal> {
        match verify_member_open(check, membership) {
            Ok(outcome) => {
                self.refused.remove(&check.raft_id);
                self.admitted.insert(check.raft_id, outcome);
                Ok(outcome)
            }
            Err(refusal) => {
                self.admitted.remove(&check.raft_id);
                self.refused.insert(check.raft_id, refusal.clone());
                Err(refusal)
            }
        }
    }

    /// Explicitly marks `raft_id` refused (e.g. after detecting a disk wipe / amnesia fault).
    pub fn mark_refused(&mut self, raft_id: u64, refusal: IdentityRefusal) {
        self.admitted.remove(&raft_id);
        self.refused.insert(raft_id, refusal);
    }

    pub fn is_admitted(&self, raft_id: u64) -> bool {
        self.admitted.contains_key(&raft_id)
    }

    pub fn is_refused(&self, raft_id: u64) -> bool {
        self.refused.contains_key(&raft_id)
    }

    pub fn may_vote(&self, raft_id: u64) -> bool {
        self.admitted.get(&raft_id).is_some_and(|a| a.may_vote())
    }

    /// Filters a Raft peer message **fail-closed**: returns `false` (and counts the drop) if
    /// either endpoint is refused, if either endpoint has not yet been admitted, or if a
    /// vote/pre-vote message involves any member without `may_vote() == true` (`D3-5`).
    pub fn filter_message(&mut self, msg: &Message) -> bool {
        let is_vote = matches!(
            msg.get_msg_type(),
            MessageType::MsgRequestVote
                | MessageType::MsgRequestVoteResponse
                | MessageType::MsgRequestPreVote
                | MessageType::MsgRequestPreVoteResponse
        );
        if self.refused.contains_key(&msg.from) || self.refused.contains_key(&msg.to) {
            self.dropped_messages = self.dropped_messages.saturating_add(1);
            if is_vote {
                self.dropped_vote_messages = self.dropped_vote_messages.saturating_add(1);
            }
            return false;
        }
        let allowed = if is_vote {
            self.may_vote(msg.from) && self.may_vote(msg.to)
        } else {
            self.is_admitted(msg.from) && self.is_admitted(msg.to)
        };
        if !allowed {
            self.dropped_messages = self.dropped_messages.saturating_add(1);
            if is_vote {
                self.dropped_vote_messages = self.dropped_vote_messages.saturating_add(1);
            }
            return false;
        }
        true
    }

    pub fn dropped_messages(&self) -> u64 {
        self.dropped_messages
    }

    pub fn dropped_vote_messages(&self) -> u64 {
        self.dropped_vote_messages
    }
}

// ------------------------------------------------------------------------------------------------
// Node-Local Layout CAS & Replication Guard (`O12-1`, `C05-14`)
// ------------------------------------------------------------------------------------------------

/// Well-known node-local layout prefixes (`sp-durablefs/src/generation.rs` and `MEMBER_ID`) that
/// MUST NEVER enter a replicated Raft log (`O12-1`, `C05-5`).
///
/// Distinct from valid replicated data-group entry headers (`SPBE`, `SPDN`, `SPCF`).
const FORBIDDEN_LAYOUT_MARKERS: [(&str, &[u8]); 7] = [
    ("SPGC", b"SPGC"),           // sp-durablefs CURRENT
    ("SPGR", b"SPGR"),           // sp-durablefs GenerationRoot
    ("SPGM", b"SPGM"),           // sp-durablefs MANIFEST segment
    ("SPVR", b"SPVR"),           // sp-durablefs VERIFIED record
    ("SPID", b"SPID"),           // sp-replica MEMBER_ID
    ("CURRENT", b"CURRENT\0"),   // explicit textual marker
    ("VERIFIED", b"VERIFIED\0"), // explicit textual marker
];

/// Errors from node-local layout compare-and-swap or replicated-payload guard (`O12-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutCasError {
    /// Expected revision did not match the node's current local layout revision.
    StaleRevision { expected: u64, actual: u64 },
    /// Refused an attempt to replicate node-local layout bytes through Raft.
    ReplicatedLayoutForbidden { marker: &'static str },
}

impl fmt::Display for LayoutCasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleRevision { expected, actual } => write!(
                f,
                "local layout CAS conflict: expected revision {expected}, actual {actual}"
            ),
            Self::ReplicatedLayoutForbidden { marker } => write!(
                f,
                "refused to replicate node-local layout payload starting with `{marker}` (O12-1)"
            ),
        }
    }
}

impl std::error::Error for LayoutCasError {}

impl From<LayoutCasError> for Fault {
    fn from(err: LayoutCasError) -> Fault {
        match err {
            LayoutCasError::StaleRevision { .. } => Fault::at(Stage::NotCommitted, Cause::Conflict),
            LayoutCasError::ReplicatedLayoutForbidden { .. } => {
                Fault::at(Stage::NotCommitted, Cause::Invalid(InvalidReason::Batch))
            }
        }
    }
}

/// Refuses any Raft proposal payload carrying node-local layout metadata (`SPGR` generation root,
/// `SPMS` manifest segment, `CURRENT`, `VERIFIED`) so node-local layout is never replicated
/// (`O12-1`, `LocalLayoutNeverReplicated`).
pub fn validate_replicated_payload(payload: &[u8]) -> Result<(), LayoutCasError> {
    for (name, prefix) in FORBIDDEN_LAYOUT_MARKERS {
        if payload.starts_with(prefix) {
            return Err(LayoutCasError::ReplicatedLayoutForbidden { marker: name });
        }
    }
    Ok(())
}

/// Node-local layout revision state updated purely by local compare-and-swap with NO leader term
/// and NO quorum read (`O12-1`, `C05-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalLayoutState {
    pub node_id: u64,
    revision: u64,
    generation_digest: [u8; 32],
    publishes: u64,
}

impl LocalLayoutState {
    pub fn new(node_id: u64, initial_digest: [u8; 32]) -> LocalLayoutState {
        LocalLayoutState {
            node_id,
            revision: 1,
            generation_digest: initial_digest,
            publishes: 0,
        }
    }

    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub const fn generation_digest(&self) -> [u8; 32] {
        self.generation_digest
    }

    pub const fn publishes(&self) -> u64 {
        self.publishes
    }

    /// Publishes a new local generation digest by compare-and-swap on `expected_revision`.
    /// Requires NO Raft leader term, NO quorum read, and NO group lock (`O12-1`, `C05-14`).
    pub fn publish_cas(
        &mut self,
        expected_revision: u64,
        new_digest: [u8; 32],
    ) -> Result<u64, LayoutCasError> {
        if expected_revision != self.revision {
            return Err(LayoutCasError::StaleRevision {
                expected: expected_revision,
                actual: self.revision,
            });
        }
        self.revision = self.revision.saturating_add(1);
        self.generation_digest = new_digest;
        self.publishes = self.publishes.saturating_add(1);
        Ok(self.revision)
    }
}
