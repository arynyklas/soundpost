//! Cluster placement table, rendezvous voter selection, never-reused Raft ID allocation, and
//! PR-9 layout-intent types (Task 2.14, consumed by Task 2.17).
//!
//! # Invariants enforced (`D3-1`, `D3-4`, `D3-8`, R-42 `G-P2-16`)
//!
//! 1. **65 fixed groups:** 1 control group ([`GroupKind::Control`], ID `65`) and 64 fixed virtual
//!    data slots ([`GroupKind::Slot`], IDs `1..=64`).
//! 2. **Fixed slot identity (`D3-4`):** [`slot_for_key`] delegates directly to
//!    [`RouteSlot::owner`]. Replica moves change only group membership via joint consensus and
//!    NEVER rehash accepted records.
//! 3. **Strict three-domain, unique-storage placement (`D3-8`, R-42):** Every group's 3 voters
//!    (both placement intent and applied membership) MUST sit on:
//!    - 3 distinct `node_id`s,
//!    - 3 distinct non-empty declared `failure_domain` labels, AND
//!    - 3 distinct non-empty physical `storage_identity` values (refusing duplicate physical
//!      storage across voters even when `node_id`s differ).
//! 4. **Placement intent vs. applied membership:** [`GroupLayout::intent_voters`] records control's
//!    desired placement separately from [`GroupLayout::applied_voters`], which changes only when a
//!    Raft joint membership transition applies.
//! 5. **Monotonic never-reused Raft IDs:** Every `(node_id, member_incarnation)` joining a group
//!    receives a fresh monotonically allocated [`RaftId`] that is never recycled.
//! 6. **Zero node-local paths:** No local filesystem paths, generation roots, or manifests enter
//!    this table (`C05-5`, `O12-1`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use sp_model::{Cause, Fault, Id, InvalidReason, ROUTE_SLOTS, RouteSlot, Signal, Stage, sha256};

/// Number of fixed virtual data slots (contract C03, design §3).
pub const DATA_SLOTS: usize = ROUTE_SLOTS as usize;

/// Required voter count per replicated group in distributed mode.
pub const VOTERS_PER_GROUP: usize = 3;

/// Total replicated groups in distributed mode: 1 control group + 64 fixed data slots.
pub const TOTAL_GROUPS: usize = 1 + DATA_SLOTS;

/// Nonzero numeric group ID of the control group (`1..=64` are data slots `0..64`).
pub const CONTROL_GROUP_ID: u64 = (DATA_SLOTS as u64) + 1;

/// Physical node identifier (nonzero).
pub type NodeId = u64;

/// Monotonically allocated, never-reused Raft member ID (nonzero).
pub type RaftId = u64;

/// Durable node/member incarnation number (nonzero, strictly increasing across replacements).
pub type Incarnation = u64;

/// Identifies one of the 65 replicated groups in distributed mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupKind {
    Control,
    Slot(RouteSlot),
}

impl GroupKind {
    /// Nonzero numeric group ID matching WAL / `ReplicaCore` group IDs (`1..=64` for slots, `65`
    /// for control).
    pub const fn group_id(self) -> u64 {
        match self {
            GroupKind::Control => CONTROL_GROUP_ID,
            GroupKind::Slot(slot) => (slot.get() as u64) + 1,
        }
    }

    /// Parses a numeric group ID (`1..=64` -> `Slot(0..64)`, `65` -> `Control`).
    pub fn from_group_id(id: u64) -> Option<GroupKind> {
        if id == CONTROL_GROUP_ID {
            Some(GroupKind::Control)
        } else if (1..=DATA_SLOTS as u64).contains(&id) {
            RouteSlot::new((id - 1) as u16).ok().map(GroupKind::Slot)
        } else {
            None
        }
    }

    /// All 65 groups in canonical deterministic order (`Control`, then `Slot(0)..Slot(63)`).
    pub fn all() -> Vec<GroupKind> {
        let mut out = Vec::with_capacity(TOTAL_GROUPS);
        out.push(GroupKind::Control);
        for s in 0..ROUTE_SLOTS {
            out.push(GroupKind::Slot(
                RouteSlot::new(s).expect("valid route slot"),
            ));
        }
        out
    }
}

/// Control-plane registration record of one server node.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeRecord {
    pub node_id: NodeId,
    pub incarnation: Incarnation,
    /// Declared failure-domain label (e.g. rack, host, or AZ; must be non-empty).
    pub failure_domain: String,
    /// Physical storage/device identity (must be non-empty and unique across voters, `D3-8`).
    pub storage_identity: String,
    pub format_version: u16,
    pub layout_version: u16,
    /// When true, the node is being drained and excluded from new placement intent.
    pub drained: bool,
    /// Observed node health for placement/transfer eligibility.
    pub healthy: bool,
}

impl NodeRecord {
    /// Builds an active, healthy v1 `NodeRecord`.
    pub fn new(
        node_id: NodeId,
        incarnation: Incarnation,
        failure_domain: impl Into<String>,
        storage_identity: impl Into<String>,
    ) -> NodeRecord {
        NodeRecord {
            node_id,
            incarnation,
            failure_domain: failure_domain.into(),
            storage_identity: storage_identity.into(),
            format_version: 1,
            layout_version: 1,
            drained: false,
            healthy: true,
        }
    }

    fn validate_fields(&self) -> Result<(), LayoutError> {
        if self.node_id == 0 {
            return Err(LayoutError::InvalidNodeId);
        }
        if self.incarnation == 0 {
            return Err(LayoutError::InvalidIncarnation);
        }
        if self.failure_domain.trim().is_empty() {
            return Err(LayoutError::EmptyFailureDomain {
                node_id: self.node_id,
            });
        }
        if self.storage_identity.trim().is_empty() {
            return Err(LayoutError::EmptyStorageIdentity {
                node_id: self.node_id,
            });
        }
        Ok(())
    }
}

/// One never-reused Raft member allocation binding a `RaftId` to `(node_id, incarnation)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberAllocation {
    pub raft_id: RaftId,
    pub node_id: NodeId,
    pub incarnation: Incarnation,
}

/// Per-group placement record separating desired placement intent from actual applied Raft
/// membership (Task 2.5 & Task 2.14 amendments, PR-9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupLayout {
    pub group: GroupKind,
    /// Desired 3 voter physical nodes selected by rendezvous placement or explicit `SetLayout`.
    pub intent_voters: Vec<NodeId>,
    /// Actual 3 Raft voter members currently applied in this group's Raft configuration.
    pub applied_voters: Vec<MemberAllocation>,
    /// Bootstrapping learners authorized by control membership while catching up.
    pub bootstrapping_learners: Vec<MemberAllocation>,
    /// Monotonically incremented whenever intent or applied membership updates for this group.
    pub layout_revision: u64,
}

/// D112 PR-9 layout-intent command shapes (command framework and apply live in Task 2.17;
/// never carries node-local file paths, `C05-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutCommand {
    AddNode(NodeRecord),
    RemoveNode {
        node_id: NodeId,
    },
    ReplaceNode {
        node_id: NodeId,
        new_incarnation: Incarnation,
        storage_identity: String,
        failure_domain: String,
    },
    SetLayout {
        group: GroupKind,
        voters: Vec<NodeId>,
    },
}

/// Typed errors returned by placement validation and [`LayoutTable`] transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutError {
    InvalidNodeId,
    InvalidIncarnation,
    EmptyFailureDomain {
        node_id: NodeId,
    },
    EmptyStorageIdentity {
        node_id: NodeId,
    },
    DuplicateNodeId(NodeId),
    DuplicateStorageIdentity {
        storage_identity: String,
        existing_node: NodeId,
        new_node: NodeId,
    },
    InsufficientNodes {
        have: usize,
        need: usize,
    },
    InsufficientFailureDomains {
        have: usize,
        need: usize,
    },
    InsufficientStorageIdentities {
        have: usize,
        need: usize,
    },
    DuplicateVoterNode {
        group: GroupKind,
        node_id: NodeId,
    },
    DuplicateVoterFailureDomain {
        group: GroupKind,
        failure_domain: String,
    },
    DuplicateVoterStorageIdentity {
        group: GroupKind,
        storage_identity: String,
    },
    UnknownNode(NodeId),
    IncarnationNotMonotonic {
        node_id: NodeId,
        previous: Incarnation,
        got: Incarnation,
    },
    RaftIdExhausted,
    WrongVoterCount {
        group: GroupKind,
        got: usize,
        need: usize,
    },
    NotInActiveMembers {
        group: GroupKind,
        raft_id: RaftId,
    },
    InvalidReplacement {
        reason: String,
    },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNodeId => write!(f, "node_id must be nonzero"),
            Self::InvalidIncarnation => write!(f, "member incarnation must be nonzero"),
            Self::EmptyFailureDomain { node_id } => {
                write!(f, "node {node_id} declared an empty failure_domain")
            }
            Self::EmptyStorageIdentity { node_id } => {
                write!(f, "node {node_id} declared an empty storage_identity")
            }
            Self::DuplicateNodeId(id) => write!(f, "duplicate node_id {id}"),
            Self::DuplicateStorageIdentity {
                storage_identity,
                existing_node,
                new_node,
            } => write!(
                f,
                "duplicate physical storage_identity `{storage_identity}` shared by node {existing_node} and node {new_node} (D3-8)"
            ),
            Self::InsufficientNodes { have, need } => {
                write!(f, "insufficient eligible nodes: have {have}, need {need}")
            }
            Self::InsufficientFailureDomains { have, need } => write!(
                f,
                "insufficient distinct failure domains: have {have}, need {need} (D3-8)"
            ),
            Self::InsufficientStorageIdentities { have, need } => write!(
                f,
                "insufficient distinct physical storage identities: have {have}, need {need} (D3-8)"
            ),
            Self::DuplicateVoterNode { group, node_id } => {
                write!(f, "group {group:?} places two voters on node {node_id}")
            }
            Self::DuplicateVoterFailureDomain {
                group,
                failure_domain,
            } => write!(
                f,
                "group {group:?} places two voters in failure domain `{failure_domain}` (D3-8)"
            ),
            Self::DuplicateVoterStorageIdentity {
                group,
                storage_identity,
            } => write!(
                f,
                "group {group:?} places two voters on physical storage_identity `{storage_identity}` (D3-8)"
            ),
            Self::UnknownNode(id) => write!(f, "unknown node {id}"),
            Self::IncarnationNotMonotonic {
                node_id,
                previous,
                got,
            } => write!(
                f,
                "node {node_id} incarnation {got} is not strictly greater than previous {previous}"
            ),
            Self::RaftIdExhausted => write!(f, "monotonic RaftId space exhausted"),
            Self::WrongVoterCount { group, got, need } => {
                write!(f, "group {group:?} requires {need} voters, got {got}")
            }
            Self::NotInActiveMembers { group, raft_id } => {
                write!(f, "raft_id {raft_id} is not an active voter of {group:?}")
            }
            Self::InvalidReplacement { reason } => write!(f, "invalid replacement: {reason}"),
        }
    }
}

impl std::error::Error for LayoutError {}

impl LayoutError {
    pub fn to_cause(&self) -> Cause {
        match self {
            LayoutError::DuplicateNodeId(_)
            | LayoutError::DuplicateStorageIdentity { .. }
            | LayoutError::IncarnationNotMonotonic { .. } => Cause::Conflict,
            _ => Cause::Invalid(InvalidReason::Route),
        }
    }
}

impl From<LayoutError> for Fault {
    fn from(err: LayoutError) -> Fault {
        Fault::at(Stage::NotCommitted, err.to_cause())
    }
}

/// Fixed slot identity hash for any accepted record (`D3-4`: never changes when replicas move).
pub fn slot_for_key(org: &Id, project: &Id, signal: Signal, owner_key: &[u8]) -> RouteSlot {
    RouteSlot::owner(org, project, signal, owner_key)
}

/// Deterministic Highest-Random-Weight (rendezvous) score for `(group, node_id)`.
fn rendezvous_score(group: GroupKind, node_id: NodeId) -> [u8; 32] {
    let mut input = [0u8; 28];
    input[0..12].copy_from_slice(b"sp-layout-v1");
    input[12..20].copy_from_slice(&group.group_id().to_le_bytes());
    input[20..28].copy_from_slice(&node_id.to_le_bytes());
    sha256(&input)
}

/// Deterministically selects three voters for `group` via rendezvous hashing over eligible
/// (non-drained) `candidates`, enforcing:
/// 1. 3 distinct `node_id`s,
/// 2. 3 distinct declared `failure_domain` labels (`D3-8`), and
/// 3. 3 distinct physical `storage_identity` values (`D3-8`).
pub fn select_three_voters(
    group: GroupKind,
    candidates: &[NodeRecord],
) -> Result<[NodeId; VOTERS_PER_GROUP], LayoutError> {
    let mut seen_ids = BTreeSet::new();
    let mut eligible: Vec<&NodeRecord> = Vec::new();
    for node in candidates {
        node.validate_fields()?;
        if !seen_ids.insert(node.node_id) {
            return Err(LayoutError::DuplicateNodeId(node.node_id));
        }
        if !node.drained {
            eligible.push(node);
        }
    }

    if eligible.len() < VOTERS_PER_GROUP {
        return Err(LayoutError::InsufficientNodes {
            have: eligible.len(),
            need: VOTERS_PER_GROUP,
        });
    }

    let domains: BTreeSet<&str> = eligible.iter().map(|n| n.failure_domain.as_str()).collect();
    if domains.len() < VOTERS_PER_GROUP {
        return Err(LayoutError::InsufficientFailureDomains {
            have: domains.len(),
            need: VOTERS_PER_GROUP,
        });
    }

    let storages: BTreeSet<&str> = eligible
        .iter()
        .map(|n| n.storage_identity.as_str())
        .collect();
    if storages.len() < VOTERS_PER_GROUP {
        return Err(LayoutError::InsufficientStorageIdentities {
            have: storages.len(),
            need: VOTERS_PER_GROUP,
        });
    }

    // Rank candidates by descending rendezvous score, breaking ties by ascending node_id.
    let mut ranked: Vec<([u8; 32], &NodeRecord)> = eligible
        .into_iter()
        .map(|n| (rendezvous_score(group, n.node_id), n))
        .collect();
    ranked.sort_by(|(sa, na), (sb, nb)| sb.cmp(sa).then_with(|| na.node_id.cmp(&nb.node_id)));

    // Find the lexicographically highest-ranked triple `(i < j < k)` satisfying all 3 uniqueness
    // invariants simultaneously (handles arbitrary domain/storage pairings without greedy dead-ends).
    let n = ranked.len();
    for i in 0..n {
        let a = ranked[i].1;
        for j in (i + 1)..n {
            let b = ranked[j].1;
            if a.failure_domain == b.failure_domain || a.storage_identity == b.storage_identity {
                continue;
            }
            for item in ranked.iter().skip(j + 1) {
                let c = item.1;
                if c.failure_domain == a.failure_domain
                    || c.failure_domain == b.failure_domain
                    || c.storage_identity == a.storage_identity
                    || c.storage_identity == b.storage_identity
                {
                    continue;
                }
                return Ok([a.node_id, b.node_id, c.node_id]);
            }
        }
    }

    Err(LayoutError::InvalidReplacement {
        reason: "no triple of eligible nodes satisfies 3 distinct failure domains and 3 unique storage_identity values simultaneously (D3-8)".to_owned(),
    })
}

/// Bounded concurrent group-rebuild scheduler for a `replace-node` plan (Task 2.14, `D7.2-10`).
///
/// Guarantees at most `max_concurrent_installs` group rebuilds (snapshot install + joint
/// promotion) are in flight simultaneously across the lost node's hosted groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaceNodeScheduler {
    max_concurrent_installs: usize,
    pending: Vec<(GroupKind, RaftId, MemberAllocation)>,
    in_flight: BTreeMap<GroupKind, (RaftId, MemberAllocation)>,
    completed: BTreeSet<GroupKind>,
    peak_in_flight: usize,
}

impl ReplaceNodeScheduler {
    pub fn new(
        plan: Vec<(GroupKind, RaftId, MemberAllocation)>,
        max_concurrent_installs: usize,
    ) -> Result<ReplaceNodeScheduler, LayoutError> {
        if max_concurrent_installs == 0 {
            return Err(LayoutError::InvalidReplacement {
                reason: "max_concurrent_installs must be >= 1".to_owned(),
            });
        }
        Ok(ReplaceNodeScheduler {
            max_concurrent_installs,
            pending: plan,
            in_flight: BTreeMap::new(),
            completed: BTreeSet::new(),
            peak_in_flight: 0,
        })
    }

    /// Admits up to the remaining concurrency budget of pending group rebuilds.
    pub fn next_batch(&mut self) -> Vec<(GroupKind, RaftId, MemberAllocation)> {
        let mut started = Vec::new();
        while self.in_flight.len() < self.max_concurrent_installs && !self.pending.is_empty() {
            let item = self.pending.remove(0);
            self.in_flight.insert(item.0, (item.1, item.2.clone()));
            self.peak_in_flight = self.peak_in_flight.max(self.in_flight.len());
            started.push(item);
        }
        started
    }

    /// Marks `group` completed, freeing one concurrency slot.
    pub fn complete(&mut self, group: GroupKind) -> bool {
        if self.in_flight.remove(&group).is_some() {
            self.completed.insert(group);
            true
        } else {
            false
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn completed_count(&self) -> usize {
        self.completed.len()
    }

    pub fn peak_in_flight(&self) -> usize {
        self.peak_in_flight
    }

    pub fn is_finished(&self) -> bool {
        self.pending.is_empty() && self.in_flight.is_empty()
    }
}

/// Control-plane layout table holding placement intent, actual applied membership, node registry,
/// and the monotonic never-reused `RaftId` allocator across all 65 groups (1 control + 64 slots).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutTable {
    next_raft_id: RaftId,
    nodes: BTreeMap<NodeId, NodeRecord>,
    allocated_raft_ids: BTreeMap<RaftId, (NodeId, Incarnation, GroupKind)>,
    allocated_members: BTreeSet<(GroupKind, NodeId, Incarnation)>,
    retired_raft_ids: BTreeSet<RaftId>,
    groups: BTreeMap<GroupKind, GroupLayout>,
    table_revision: u64,
}

impl LayoutTable {
    /// Bootstraps a fresh 65-group layout table from `nodes`, validating distinct `node_id`s,
    /// distinct physical `storage_identity` across all nodes (`D3-8`), and at least 3 distinct
    /// failure domains (`D3-8`).
    pub fn bootstrap(nodes: Vec<NodeRecord>) -> Result<LayoutTable, LayoutError> {
        let mut node_map: BTreeMap<NodeId, NodeRecord> = BTreeMap::new();
        let mut storage_owners: BTreeMap<String, NodeId> = BTreeMap::new();
        for node in nodes {
            node.validate_fields()?;
            if node_map.contains_key(&node.node_id) {
                return Err(LayoutError::DuplicateNodeId(node.node_id));
            }
            if let Some(&existing_node) = storage_owners.get(&node.storage_identity) {
                return Err(LayoutError::DuplicateStorageIdentity {
                    storage_identity: node.storage_identity,
                    existing_node,
                    new_node: node.node_id,
                });
            }
            storage_owners.insert(node.storage_identity.clone(), node.node_id);
            node_map.insert(node.node_id, node);
        }

        let candidates: Vec<NodeRecord> = node_map.values().cloned().collect();
        let mut table = LayoutTable {
            next_raft_id: 1,
            nodes: node_map,
            allocated_raft_ids: BTreeMap::new(),
            allocated_members: BTreeSet::new(),
            retired_raft_ids: BTreeSet::new(),
            groups: BTreeMap::new(),
            table_revision: 1,
        };

        for group in GroupKind::all() {
            let chosen = select_three_voters(group, &candidates)?;
            let mut applied = Vec::with_capacity(VOTERS_PER_GROUP);
            for node_id in chosen {
                let inc = table.nodes[&node_id].incarnation;
                let alloc = table.allocate_raft_id(group, node_id, inc)?;
                applied.push(alloc);
            }
            table.groups.insert(
                group,
                GroupLayout {
                    group,
                    intent_voters: chosen.to_vec(),
                    applied_voters: applied,
                    bootstrapping_learners: Vec::new(),
                    layout_revision: 1,
                },
            );
        }

        table.validate_invariants()?;
        Ok(table)
    }

    fn allocate_raft_id(
        &mut self,
        group: GroupKind,
        node_id: NodeId,
        incarnation: Incarnation,
    ) -> Result<MemberAllocation, LayoutError> {
        if self
            .allocated_members
            .contains(&(group, node_id, incarnation))
        {
            return Err(LayoutError::InvalidReplacement {
                reason: format!(
                    "(node_id={node_id}, incarnation={incarnation}) already allocated a RaftId in {group:?}"
                ),
            });
        }
        let raft_id = self.next_raft_id;
        self.next_raft_id = self
            .next_raft_id
            .checked_add(1)
            .ok_or(LayoutError::RaftIdExhausted)?;
        self.allocated_raft_ids
            .insert(raft_id, (node_id, incarnation, group));
        self.allocated_members.insert((group, node_id, incarnation));
        Ok(MemberAllocation {
            raft_id,
            node_id,
            incarnation,
        })
    }

    fn validate_voter_node_set(
        &self,
        group: GroupKind,
        node_ids: &[NodeId],
    ) -> Result<(), LayoutError> {
        if node_ids.len() != VOTERS_PER_GROUP {
            return Err(LayoutError::WrongVoterCount {
                group,
                got: node_ids.len(),
                need: VOTERS_PER_GROUP,
            });
        }
        let mut seen_nodes = BTreeSet::new();
        let mut seen_domains = BTreeSet::new();
        let mut seen_storages = BTreeSet::new();
        for &nid in node_ids {
            if !seen_nodes.insert(nid) {
                return Err(LayoutError::DuplicateVoterNode {
                    group,
                    node_id: nid,
                });
            }
            let node = self.nodes.get(&nid).ok_or(LayoutError::UnknownNode(nid))?;
            if !seen_domains.insert(node.failure_domain.as_str()) {
                return Err(LayoutError::DuplicateVoterFailureDomain {
                    group,
                    failure_domain: node.failure_domain.clone(),
                });
            }
            if !seen_storages.insert(node.storage_identity.as_str()) {
                return Err(LayoutError::DuplicateVoterStorageIdentity {
                    group,
                    storage_identity: node.storage_identity.clone(),
                });
            }
        }
        Ok(())
    }

    /// Registers a new node, enforcing unique `node_id` and unique physical `storage_identity`
    /// (`D3-8`). Does NOT mutate applied membership or placement intent until
    /// [`LayoutTable::recompute_intent`] or [`LayoutTable::set_group_intent`] runs.
    pub fn register_node(&mut self, node: NodeRecord) -> Result<(), LayoutError> {
        node.validate_fields()?;
        if self.nodes.contains_key(&node.node_id) {
            return Err(LayoutError::DuplicateNodeId(node.node_id));
        }
        if let Some(existing) = self
            .nodes
            .values()
            .find(|n| n.storage_identity == node.storage_identity)
        {
            return Err(LayoutError::DuplicateStorageIdentity {
                storage_identity: node.storage_identity,
                existing_node: existing.node_id,
                new_node: node.node_id,
            });
        }
        self.nodes.insert(node.node_id, node);
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(())
    }

    /// Removes an idle node from the registry (`RemoveNode` PR-9). Refuses if `node_id` is still
    /// referenced by any group's `applied_voters`, `intent_voters`, or `bootstrapping_learners`,
    /// or if removing it would leave fewer than 3 nodes or 3 failure domains.
    pub fn remove_node(&mut self, node_id: NodeId) -> Result<(), LayoutError> {
        if !self.nodes.contains_key(&node_id) {
            return Err(LayoutError::UnknownNode(node_id));
        }
        for (&gk, gl) in &self.groups {
            if gl.applied_voters.iter().any(|m| m.node_id == node_id)
                || gl.intent_voters.contains(&node_id)
                || gl
                    .bootstrapping_learners
                    .iter()
                    .any(|m| m.node_id == node_id)
            {
                return Err(LayoutError::InvalidReplacement {
                    reason: format!(
                        "cannot remove node {node_id}: still referenced by group {gk:?}"
                    ),
                });
            }
        }
        let remaining: Vec<NodeRecord> = self
            .nodes
            .values()
            .filter(|n| n.node_id != node_id)
            .cloned()
            .collect();
        select_three_voters(GroupKind::Control, &remaining)?;
        self.nodes.remove(&node_id);
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(())
    }

    /// Marks `node_id` drained (or active) for future placement intent recomputations.
    pub fn set_node_drained(&mut self, node_id: NodeId, drained: bool) -> Result<(), LayoutError> {
        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(LayoutError::UnknownNode(node_id))?;
        node.drained = drained;
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(())
    }

    /// Updates observed health of `node_id`.
    pub fn set_node_health(&mut self, node_id: NodeId, healthy: bool) -> Result<(), LayoutError> {
        let node = self
            .nodes
            .get_mut(&node_id)
            .ok_or(LayoutError::UnknownNode(node_id))?;
        node.healthy = healthy;
        Ok(())
    }

    /// Recomputes rendezvous **placement intent** across all 65 groups without modifying
    /// [`GroupLayout::applied_voters`]. Returns every group whose intent differs from its current
    /// applied voter node set.
    pub fn recompute_intent(&mut self) -> Result<Vec<GroupKind>, LayoutError> {
        let candidates: Vec<NodeRecord> = self.nodes.values().cloned().collect();
        let mut next_intents = BTreeMap::new();
        for group in GroupKind::all() {
            let chosen = select_three_voters(group, &candidates)?;
            next_intents.insert(group, chosen.to_vec());
        }
        let mut moved = Vec::new();
        for (group, intent) in next_intents {
            let gl = self.groups.get_mut(&group).expect("group exists");
            if gl.intent_voters != intent {
                gl.intent_voters = intent;
                gl.layout_revision = gl.layout_revision.saturating_add(1);
            }
            let applied_set: BTreeSet<NodeId> =
                gl.applied_voters.iter().map(|m| m.node_id).collect();
            let intent_set: BTreeSet<NodeId> = gl.intent_voters.iter().copied().collect();
            if applied_set != intent_set {
                moved.push(group);
            }
        }
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(moved)
    }

    /// Explicitly sets placement intent for one group (`SetLayout` PR-9), validating three
    /// distinct nodes, three distinct declared failure domains, and three unique physical storage
    /// identities (`D3-8`). Leaves [`GroupLayout::applied_voters`] unchanged until joint
    /// membership applies.
    pub fn set_group_intent(
        &mut self,
        group: GroupKind,
        target_nodes: Vec<NodeId>,
    ) -> Result<(), LayoutError> {
        self.validate_voter_node_set(group, &target_nodes)?;
        let gl = self.groups.get_mut(&group).expect("group exists");
        gl.intent_voters = target_nodes;
        gl.layout_revision = gl.layout_revision.saturating_add(1);
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(())
    }

    /// Allocates a fresh never-reused `RaftId` for a bootstrapping replacement learner on
    /// `target_node` that will replace `old_raft_id` in `group`, validating that the resulting
    /// 3-voter set preserves distinct nodes, failure domains, and physical storage identities.
    pub fn begin_replace_member(
        &mut self,
        group: GroupKind,
        old_raft_id: RaftId,
        target_node: NodeId,
    ) -> Result<MemberAllocation, LayoutError> {
        let gl = self.groups.get(&group).expect("group exists");
        if !gl.applied_voters.iter().any(|m| m.raft_id == old_raft_id) {
            return Err(LayoutError::NotInActiveMembers {
                group,
                raft_id: old_raft_id,
            });
        }
        let mut proposed_nodes: Vec<NodeId> = gl
            .applied_voters
            .iter()
            .filter(|m| m.raft_id != old_raft_id)
            .map(|m| m.node_id)
            .collect();
        proposed_nodes.push(target_node);
        self.validate_voter_node_set(group, &proposed_nodes)?;

        let inc = self
            .nodes
            .get(&target_node)
            .ok_or(LayoutError::UnknownNode(target_node))?
            .incarnation;
        let alloc = self.allocate_raft_id(group, target_node, inc)?;
        let gl_mut = self.groups.get_mut(&group).expect("group exists");
        gl_mut.bootstrapping_learners.push(alloc.clone());
        gl_mut.layout_revision = gl_mut.layout_revision.saturating_add(1);
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(alloc)
    }

    /// Starts a `replace-node` workflow for `lost_node`: advances its incarnation monotonically,
    /// binds its replacement physical `storage_identity` (verifying no collision with other nodes),
    /// and allocates a brand-new never-reused `RaftId` + bootstrapping learner record for **every**
    /// group currently hosting `lost_node`.
    pub fn begin_replace_node(
        &mut self,
        lost_node: NodeId,
        new_incarnation: Incarnation,
        new_storage_identity: String,
        new_failure_domain: Option<String>,
    ) -> Result<Vec<(GroupKind, RaftId, MemberAllocation)>, LayoutError> {
        if new_incarnation == 0 {
            return Err(LayoutError::InvalidIncarnation);
        }
        if new_storage_identity.trim().is_empty() {
            return Err(LayoutError::EmptyStorageIdentity { node_id: lost_node });
        }
        let old = self
            .nodes
            .get(&lost_node)
            .ok_or(LayoutError::UnknownNode(lost_node))?
            .clone();
        if new_incarnation <= old.incarnation {
            return Err(LayoutError::IncarnationNotMonotonic {
                node_id: lost_node,
                previous: old.incarnation,
                got: new_incarnation,
            });
        }
        if let Some(other) = self
            .nodes
            .values()
            .find(|n| n.node_id != lost_node && n.storage_identity == new_storage_identity)
        {
            return Err(LayoutError::DuplicateStorageIdentity {
                storage_identity: new_storage_identity,
                existing_node: other.node_id,
                new_node: lost_node,
            });
        }
        let target_domain = match new_failure_domain {
            Some(d) => {
                if d.trim().is_empty() {
                    return Err(LayoutError::EmptyFailureDomain { node_id: lost_node });
                }
                d
            }
            None => old.failure_domain.clone(),
        };

        // Ensure the replacement failure domain does not collide with any peer voter in ANY group's
        // `applied_voters` OR `intent_voters` referencing `lost_node` (`D3-8`).
        let hosted: Vec<(GroupKind, RaftId)> = self
            .groups
            .iter()
            .filter_map(|(&gk, gl)| {
                gl.applied_voters
                    .iter()
                    .find(|m| m.node_id == lost_node)
                    .map(|m| (gk, m.raft_id))
            })
            .collect();
        for (&gk, gl) in &self.groups {
            if gl.applied_voters.iter().any(|m| m.node_id == lost_node) {
                for peer in gl.applied_voters.iter().filter(|m| m.node_id != lost_node) {
                    if self.nodes[&peer.node_id].failure_domain == target_domain {
                        return Err(LayoutError::DuplicateVoterFailureDomain {
                            group: gk,
                            failure_domain: target_domain,
                        });
                    }
                }
            }
            if gl.intent_voters.contains(&lost_node) {
                for &peer_nid in gl.intent_voters.iter().filter(|&&nid| nid != lost_node) {
                    if self.nodes[&peer_nid].failure_domain == target_domain {
                        return Err(LayoutError::DuplicateVoterFailureDomain {
                            group: gk,
                            failure_domain: target_domain,
                        });
                    }
                }
            }
        }

        // Commit updated node record and allocate fresh never-reused RaftIds for every hosted group.
        let rec = self.nodes.get_mut(&lost_node).expect("exists");
        rec.incarnation = new_incarnation;
        rec.storage_identity = new_storage_identity;
        rec.failure_domain = target_domain;
        rec.healthy = true;

        let mut plan = Vec::with_capacity(hosted.len());
        for (gk, old_raft_id) in hosted {
            let alloc = self.allocate_raft_id(gk, lost_node, new_incarnation)?;
            let gl = self.groups.get_mut(&gk).expect("exists");
            // Supersede any stale bootstrapping learner for an earlier incarnation of `lost_node`.
            for stale in gl
                .bootstrapping_learners
                .iter()
                .filter(|l| l.node_id == lost_node)
            {
                self.retired_raft_ids.insert(stale.raft_id);
            }
            gl.bootstrapping_learners.retain(|l| l.node_id != lost_node);
            gl.bootstrapping_learners.push(alloc.clone());
            gl.layout_revision = gl.layout_revision.saturating_add(1);
            plan.push((gk, old_raft_id, alloc));
        }
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(plan)
    }

    /// Records the newly applied Raft voter set for `group` after a joint membership transition
    /// completes, validating distinct nodes, failure domains, storage identities, and valid
    /// non-retired allocated `RaftId`s.
    pub fn record_applied_membership(
        &mut self,
        group: GroupKind,
        applied_voters: Vec<MemberAllocation>,
    ) -> Result<(), LayoutError> {
        let node_ids: Vec<NodeId> = applied_voters.iter().map(|m| m.node_id).collect();
        self.validate_voter_node_set(group, &node_ids)?;
        for m in &applied_voters {
            if self.retired_raft_ids.contains(&m.raft_id) {
                return Err(LayoutError::InvalidReplacement {
                    reason: format!(
                        "raft_id {} was already retired and cannot be reused",
                        m.raft_id
                    ),
                });
            }
            match self.allocated_raft_ids.get(&m.raft_id) {
                Some(&(nid, inc, gk))
                    if nid == m.node_id && inc == m.incarnation && gk == group => {}
                _ => {
                    return Err(LayoutError::InvalidReplacement {
                        reason: format!(
                            "raft_id {} was not allocated for ({}, inc={}, {group:?})",
                            m.raft_id, m.node_id, m.incarnation
                        ),
                    });
                }
            }
        }
        let promoted_ids: BTreeSet<RaftId> = applied_voters.iter().map(|m| m.raft_id).collect();
        let gl = self.groups.get_mut(&group).expect("group exists");
        for old in &gl.applied_voters {
            if !promoted_ids.contains(&old.raft_id) {
                self.retired_raft_ids.insert(old.raft_id);
            }
        }
        gl.applied_voters = applied_voters;
        gl.bootstrapping_learners
            .retain(|l| !promoted_ids.contains(&l.raft_id));
        gl.layout_revision = gl.layout_revision.saturating_add(1);
        self.table_revision = self.table_revision.saturating_add(1);
        Ok(())
    }

    pub fn group(&self, group: GroupKind) -> Option<&GroupLayout> {
        self.groups.get(&group)
    }

    pub fn groups(&self) -> &BTreeMap<GroupKind, GroupLayout> {
        &self.groups
    }

    pub fn nodes(&self) -> &BTreeMap<NodeId, NodeRecord> {
        &self.nodes
    }

    pub fn next_raft_id(&self) -> RaftId {
        self.next_raft_id
    }

    pub fn allocated_raft_ids(&self) -> &BTreeMap<RaftId, (NodeId, Incarnation, GroupKind)> {
        &self.allocated_raft_ids
    }

    pub fn table_revision(&self) -> u64 {
        self.table_revision
    }

    pub fn is_raft_id_retired(&self, raft_id: RaftId) -> bool {
        self.retired_raft_ids.contains(&raft_id)
    }

    /// Reconstructs a validated [`LayoutTable`] from durable per-record control storage or a
    /// control snapshot.
    pub fn from_parts(
        next_raft_id: RaftId,
        nodes: BTreeMap<NodeId, NodeRecord>,
        allocated_raft_ids: BTreeMap<RaftId, (NodeId, Incarnation, GroupKind)>,
        retired_raft_ids: BTreeSet<RaftId>,
        groups: BTreeMap<GroupKind, GroupLayout>,
        table_revision: u64,
    ) -> Result<LayoutTable, LayoutError> {
        let mut allocated_members = BTreeSet::new();
        for &(nid, inc, gk) in allocated_raft_ids.values() {
            allocated_members.insert((gk, nid, inc));
        }
        let table = LayoutTable {
            next_raft_id,
            nodes,
            allocated_raft_ids,
            allocated_members,
            retired_raft_ids,
            groups,
            table_revision,
        };
        table.validate_invariants()?;
        Ok(table)
    }

    /// Verifies every placement invariant across all 65 groups (`D3-1`, `D3-8`).
    pub fn validate_invariants(&self) -> Result<(), LayoutError> {
        if self.groups.len() != TOTAL_GROUPS {
            return Err(LayoutError::InvalidReplacement {
                reason: format!(
                    "layout table holds {} groups, expected {TOTAL_GROUPS}",
                    self.groups.len()
                ),
            });
        }
        for group in GroupKind::all() {
            let gl = self
                .groups
                .get(&group)
                .ok_or_else(|| LayoutError::InvalidReplacement {
                    reason: format!("missing group {group:?}"),
                })?;
            self.validate_voter_node_set(group, &gl.intent_voters)?;
            let applied_nodes: Vec<NodeId> = gl.applied_voters.iter().map(|m| m.node_id).collect();
            self.validate_voter_node_set(group, &applied_nodes)?;
        }
        for &rid in self.allocated_raft_ids.keys() {
            if rid == 0 || rid >= self.next_raft_id {
                return Err(LayoutError::InvalidReplacement {
                    reason: format!(
                        "allocated raft_id {rid} out of range 1..{}",
                        self.next_raft_id
                    ),
                });
            }
        }
        Ok(())
    }
}
