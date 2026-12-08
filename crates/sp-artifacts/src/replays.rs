// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Closed session replay chunk validation, admission ordering, append-only digest-sealed
//! checkpoint index, receipt lookup pinning, and release-fenced streaming reconstruction
//! (`C07-3`, `D10.1-1`, `O2-1`, `O6-6`, `O48-1`, `O76-1`, `O100-1`, `P-replay-1..7`, `R07-1`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sp_auth::{Permission, Scope};
use sp_model::{
    Cause, ClockDomain, ClockStamp, Code, Cursor, Fault, Id, InvalidReason, MAX_REPLAY_COORD,
    MAX_REPLAY_EVENTS, MAX_REPLAY_NODE_ID, MAX_REPLAY_NODES, MAX_REPLAY_SEQUENCE, MaskedEvent,
    MaskedNode, REPLAY_RECORDER_VERSION, ReplayChunk, format_canonical_i64, format_canonical_u64,
    format_hash_hex, parse_canonical_i64, parse_canonical_u64, parse_hash_hex, sha256,
};

/// Maximum canonical JSON size of one replay chunk (128 KiB, `P-replay-1`).
pub const MAX_CHUNK_BYTES: usize = 128 << 10;
/// Maximum checkpoints in one replay's immutable index (`P-replay-4`).
pub const MAX_CHECKPOINTS: usize = 1024;
/// Maximum chunk bodies buffered at once during streaming read (`P-replay-6`).
pub const READ_BATCH: usize = 8;
/// Retention deadline coalescing slack (1 minute in nanoseconds).
pub const RETAIN_COALESCE_NS: i64 = 60_000_000_000;
/// Grace period after group deadline before expired index sweep (24 hours in nanoseconds).
pub const SWEEP_GRACE_NS: i64 = 24 * 3600 * 1_000_000_000;
/// Maximum alternate conflicting chunks tracked per sequence during read planning.
const MAX_ALTERNATES: usize = 4;

/// Policy marker for `O48-1`: no incremental replay-index mask is built unless installations
/// approach the measured production profile.
pub const INCREMENTAL_INDEX_MASK_BUILT: bool = false;

/// Allowed masked DOM tag vocabulary (`docs/protocol/replay-v1.md`, `O2-1`, `P-replay-1`).
pub const ALLOWED_NODE_TAGS: &[&str] = &[
    "div", "span", "p", "button", "input", "section", "canvas", "masked",
];

/// Allowed masked replay event kind vocabulary (`docs/protocol/replay-v1.md`, `O2-1`, `P-replay-1`).
pub const ALLOWED_EVENT_KINDS: &[&str] = &[
    "pointer",
    "scroll",
    "resize",
    "mutation",
    "checkpoint",
    "gap",
];

// ------------------------------------------------------------------------------------------------
// Recorder capability & subtree invariants (`O100-1`, `O76-1`, `R07-1`, `P-replay-7`)
// ------------------------------------------------------------------------------------------------

/// Recorder capability record capturing head-load order and late-start status (`O100-1`, `R07-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayCapabilityRecord {
    pub opt_in_enabled: bool,
    pub pre_buffer_masking: bool,
    pub screenshots_enabled: bool,
    pub canvas_capture_enabled: bool,
    pub network_bodies_enabled: bool,
    pub loaded_first_in_head: bool,
    pub late_start: bool,
    pub late_start_reason: Option<String>,
    pub recorder_version: String,
}

impl ReplayCapabilityRecord {
    /// Returns `true` only when the recorder opted in, masks pre-buffer, carries no default
    /// raw media, loaded first in `<head>`, and did not start late (`O100-1`, `R07-1`).
    pub fn claims_full_coverage(&self) -> bool {
        self.opt_in_enabled
            && self.pre_buffer_masking
            && self.loaded_first_in_head
            && !self.late_start
            && self.late_start_reason.is_none()
            && self.recorder_version == REPLAY_RECORDER_VERSION
    }

    /// Returns `true` when privacy defaults hold: explicit opt-in, pre-buffer masking, and no
    /// screenshots, canvas contents, or network bodies (`R07-1`).
    pub fn privacy_defaults_hold(&self) -> bool {
        self.opt_in_enabled
            && self.pre_buffer_masking
            && !self.screenshots_enabled
            && !self.canvas_capture_enabled
            && !self.network_bodies_enabled
    }

    /// Validates that a late start always carries a non-empty named reason (`O100-1`).
    pub fn validate(&self) -> Result<(), Fault> {
        if self.late_start
            && self
                .late_start_reason
                .as_deref()
                .is_none_or(|r| r.is_empty())
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if !self.loaded_first_in_head && !self.late_start {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        Ok(())
    }
}

/// Checks `O76-1`: an appended subtree in a recorder v1 delta records each node ID once and
/// never duplicates an appended node within the same delta.
pub fn verify_delta_appends_subtree_once(chunk: &ReplayChunk) -> Result<(), Fault> {
    if chunk.recorder_version != REPLAY_RECORDER_VERSION {
        return Err(Fault::from(Cause::Unsupported));
    }
    let mut seen = BTreeSet::new();
    for node in &chunk.nodes {
        if !seen.insert(node.id) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Closed Chunk Validation & Canonical Hash (`O2-1`, `P-replay-1`)
// ------------------------------------------------------------------------------------------------

/// Serializes `chunk` into the exact canonical JSON form of `docs/protocol/replay-v1.md`
/// (sorted keys, no insignificant whitespace, decimal-string integers).
pub fn canonical_chunk_json(chunk: &ReplayChunk) -> Result<Vec<u8>, Fault> {
    use serde_json::{Map, Value};
    let mut obj = Map::new();
    obj.insert(
        "capture_policy_revision".to_owned(),
        Value::String(format_canonical_u64(chunk.capture_policy_revision)),
    );
    obj.insert(
        "checkpoint_hash".to_owned(),
        Value::String(format_hash_hex(&chunk.checkpoint_hash)),
    );
    obj.insert(
        "checkpoint_sequence".to_owned(),
        Value::String(format_canonical_u64(chunk.checkpoint_sequence)),
    );
    obj.insert("clock".to_owned(), clock_to_json(&chunk.clock));
    let events: Vec<Value> = chunk
        .events
        .iter()
        .map(|e| {
            let mut m = Map::new();
            m.insert(
                "at_ns".to_owned(),
                Value::String(format_canonical_u64(e.at_ns)),
            );
            m.insert("kind".to_owned(), Value::String(e.kind.clone()));
            m.insert(
                "node".to_owned(),
                Value::String(format_canonical_u64(u64::from(
                    e.target_node_id.unwrap_or(0),
                ))),
            );
            m.insert("x".to_owned(), Value::Number(e.x.unwrap_or(0).into()));
            m.insert("y".to_owned(), Value::Number(e.y.unwrap_or(0).into()));
            Value::Object(m)
        })
        .collect();
    obj.insert("events".to_owned(), Value::Array(events));
    obj.insert("gap".to_owned(), Value::Bool(chunk.gap));
    obj.insert(
        "loss".to_owned(),
        Value::String(format_canonical_u64(chunk.loss)),
    );
    let nodes: Vec<Value> = chunk
        .nodes
        .iter()
        .map(|n| {
            let mut m = Map::new();
            m.insert("class".to_owned(), Value::String(n.class.clone()));
            m.insert(
                "id".to_owned(),
                Value::String(format_canonical_u64(u64::from(n.id))),
            );
            m.insert(
                "parent".to_owned(),
                Value::String(format_canonical_u64(u64::from(n.parent))),
            );
            m.insert("tag".to_owned(), Value::String(n.tag.clone()));
            m.insert("text".to_owned(), Value::String(n.text.clone()));
            Value::Object(m)
        })
        .collect();
    obj.insert("nodes".to_owned(), Value::Array(nodes));
    obj.insert(
        "previous_hash".to_owned(),
        Value::String(format_hash_hex(&chunk.previous_hash)),
    );
    obj.insert(
        "recorder_version".to_owned(),
        Value::String(chunk.recorder_version.clone()),
    );
    obj.insert(
        "replay_id".to_owned(),
        Value::String(chunk.replay_id.to_string()),
    );
    obj.insert(
        "sequence".to_owned(),
        Value::String(format_canonical_u64(chunk.sequence)),
    );
    obj.insert(
        "session_id".to_owned(),
        Value::String(chunk.session_id.to_string()),
    );
    let raw = serde_json::to_vec(&Value::Object(obj))
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    sp_model::canonicalize(&raw)
}

fn clock_to_json(c: &ClockStamp) -> serde_json::Value {
    use serde_json::{Map, Value};
    let mut dom = Map::new();
    match &c.domain {
        ClockDomain::HostMonotonic { host } => {
            dom.insert("host".to_owned(), Value::String(host.to_string()));
        }
        ClockDomain::BootMonotonic { host, boot } => {
            dom.insert("boot".to_owned(), Value::String(boot.to_string()));
            dom.insert("host".to_owned(), Value::String(host.to_string()));
        }
        ClockDomain::RuntimeMonotonic {
            host,
            boot,
            runtime,
        } => {
            dom.insert("boot".to_owned(), Value::String(boot.to_string()));
            dom.insert("host".to_owned(), Value::String(host.to_string()));
            dom.insert("runtime".to_owned(), Value::String(runtime.to_string()));
        }
        ClockDomain::WallUnixNs => {}
    }
    let mut m = Map::new();
    m.insert("domain".to_owned(), Value::Object(dom));
    m.insert(
        "mono_ns".to_owned(),
        Value::String(format_canonical_u64(c.mono_ns)),
    );
    m.insert(
        "uncertainty_ns".to_owned(),
        Value::String(format_canonical_u64(c.uncertainty_ns)),
    );
    m.insert(
        "wall_ns".to_owned(),
        Value::String(format_canonical_i64(c.wall_ns)),
    );
    Value::Object(m)
}

/// Computes `SHA-256(canonical_json(chunk))` (`P-replay-1`).
pub fn chunk_hash(chunk: &ReplayChunk) -> Result<[u8; 32], Fault> {
    let canonical = canonical_chunk_json(chunk)?;
    Ok(sha256(&canonical))
}

/// Stateless closed-format validation of a [`ReplayChunk`] (`O2-1`, `P-replay-1`).
pub fn validate_chunk(chunk: &ReplayChunk) -> Result<(), Fault> {
    if chunk.recorder_version != REPLAY_RECORDER_VERSION {
        return Err(Fault::from(Cause::Unsupported));
    }
    if chunk.capture_policy_revision == 0 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if chunk.sequence == 0
        || chunk.sequence > MAX_REPLAY_SEQUENCE
        || chunk.checkpoint_sequence == 0
        || chunk.checkpoint_sequence > chunk.sequence
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let zero = [0u8; 32];
    if (chunk.sequence == 1) != (chunk.previous_hash == zero) {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if chunk.checkpoint_sequence == chunk.sequence {
        if chunk.checkpoint_hash != chunk.previous_hash {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    } else if chunk.checkpoint_hash == zero {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if chunk.sequence == 1 && chunk.checkpoint_sequence != 1 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if chunk.clock.wall_ns <= 0 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    match &chunk.clock.domain {
        ClockDomain::RuntimeMonotonic { .. } => {}
        _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch))),
    }
    if chunk.nodes.len() > MAX_REPLAY_NODES || chunk.events.len() > MAX_REPLAY_EVENTS {
        return Err(Fault::from(Cause::TooLarge));
    }
    let mut ids = BTreeSet::new();
    for n in &chunk.nodes {
        if n.id == 0
            || n.id > MAX_REPLAY_NODE_ID
            || n.parent > MAX_REPLAY_NODE_ID
            || n.parent == n.id
            || !ALLOWED_NODE_TAGS.contains(&n.tag.as_str())
            || (!n.text.is_empty() && n.text != "[masked]")
            || (!n.class.is_empty() && n.class != "masked")
            || !ids.insert(n.id)
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    for e in &chunk.events {
        if !ALLOWED_EVENT_KINDS.contains(&e.kind.as_str()) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if let Some(tid) = e.target_node_id
            && tid > MAX_REPLAY_NODE_ID
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if let Some(x) = e.x
            && !(-MAX_REPLAY_COORD..=MAX_REPLAY_COORD).contains(&x)
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if let Some(y) = e.y
            && !(-MAX_REPLAY_COORD..=MAX_REPLAY_COORD).contains(&y)
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    let raw = canonical_chunk_json(chunk)?;
    if raw.len() > MAX_CHUNK_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }
    Ok(())
}

/// Strictly decodes and validates a wire replay chunk JSON payload (`O2-1`, `P-replay-1`).
///
/// - Oversized input (`> 128 KiB`) is refused as `TooLarge` before decoding.
/// - Duplicate keys, unknown fields (`html`, `css`, `url`, `attributes`, `canvas`, `body`, etc.),
///   lone surrogates, or malformed numbers are refused as `Invalid`.
/// - Unsupported `recorder_version` is refused as `Unsupported`.
pub fn validate_chunk_json(raw: &[u8]) -> Result<ReplayChunk, Fault> {
    if raw.len() > MAX_CHUNK_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }
    sp_model::validate(raw)?;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireNode {
        id: String,
        parent: String,
        tag: String,
        #[serde(default)]
        class: String,
        #[serde(default)]
        text: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireEvent {
        at_ns: String,
        kind: String,
        node: String,
        x: i32,
        y: i32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireDomain {
        host: String,
        boot: String,
        runtime: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireClock {
        wall_ns: String,
        mono_ns: String,
        domain: WireDomain,
        uncertainty_ns: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireChunk {
        replay_id: String,
        session_id: String,
        recorder_version: String,
        sequence: String,
        previous_hash: String,
        checkpoint_sequence: String,
        checkpoint_hash: String,
        clock: WireClock,
        nodes: Vec<WireNode>,
        events: Vec<WireEvent>,
        loss: String,
        gap: bool,
        capture_policy_revision: String,
    }

    let wire: WireChunk = serde_json::from_slice(raw)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let replay_id: Id = wire.replay_id.parse()?;
    let session_id: Id = wire.session_id.parse()?;
    let host: Id = wire.clock.domain.host.parse()?;
    let boot: Id = wire.clock.domain.boot.parse()?;
    let runtime: Id = wire.clock.domain.runtime.parse()?;

    let mut events = Vec::with_capacity(wire.events.len());
    for e in wire.events {
        let node_u64 = parse_canonical_u64(&e.node)?;
        let node_u32 = u32::try_from(node_u64)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        events.push(MaskedEvent {
            at_ns: parse_canonical_u64(&e.at_ns)?,
            kind: e.kind,
            target_node_id: if node_u32 == 0 { None } else { Some(node_u32) },
            x: Some(e.x),
            y: Some(e.y),
        });
    }
    let mut nodes = Vec::with_capacity(wire.nodes.len());
    for n in wire.nodes {
        let id_u64 = parse_canonical_u64(&n.id)?;
        let parent_u64 = parse_canonical_u64(&n.parent)?;
        let id_u32 =
            u32::try_from(id_u64).map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let parent_u32 = u32::try_from(parent_u64)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        nodes.push(MaskedNode {
            id: id_u32,
            parent: parent_u32,
            tag: n.tag,
            class: n.class,
            text: n.text,
        });
    }

    let chunk = ReplayChunk {
        replay_id,
        session_id,
        recorder_version: wire.recorder_version,
        sequence: parse_canonical_u64(&wire.sequence)?,
        previous_hash: parse_hash_hex(&wire.previous_hash)?,
        checkpoint_sequence: parse_canonical_u64(&wire.checkpoint_sequence)?,
        checkpoint_hash: parse_hash_hex(&wire.checkpoint_hash)?,
        clock: ClockStamp {
            wall_ns: parse_canonical_i64(&wire.clock.wall_ns)?,
            mono_ns: parse_canonical_u64(&wire.clock.mono_ns)?,
            domain: ClockDomain::RuntimeMonotonic {
                host,
                boot,
                runtime,
            },
            uncertainty_ns: parse_canonical_u64(&wire.clock.uncertainty_ns)?,
        },
        nodes,
        events,
        loss: parse_canonical_u64(&wire.loss)?,
        gap: wire.gap,
        capture_policy_revision: parse_canonical_u64(&wire.capture_policy_revision)?,
    };
    validate_chunk(&chunk)?;
    Ok(chunk)
}

// ------------------------------------------------------------------------------------------------
// Append-Only Digest-Sealed Checkpoint Index (`P-replay-4`)
// ------------------------------------------------------------------------------------------------

/// One checkpoint entry pinned in a replay's immutable index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub sequence: u64,
    pub hash: [u8; 32],
}

/// Append-only checkpoint index of one replay (`<= 1024` checkpoints), sealed by `head`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayGroup {
    pub version: u32,
    pub project: String,
    pub replay: String,
    pub session: String,
    pub seq: u64,
    pub checkpoints: Vec<CheckpointEntry>,
    pub head: [u8; 32],
}

impl ReplayGroup {
    /// Computes the tamper-evident SHA-256 digest over the group with `head` zeroed.
    pub fn digest(&self) -> [u8; 32] {
        let mut copy = self.clone();
        copy.head = [0u8; 32];
        let raw = serde_json::to_vec(&copy).unwrap_or_default();
        let canonical = sp_model::canonicalize(&raw).unwrap_or(raw);
        sha256(&canonical)
    }

    /// Returns a map from checkpoint sequence to pinned chunk hash.
    pub fn checkpoint_hashes(&self) -> BTreeMap<u64, [u8; 32]> {
        self.checkpoints
            .iter()
            .map(|c| (c.sequence, c.hash))
            .collect()
    }
}

/// Pin record freezing `(seq, head)` and the group's latest retention deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayPin {
    pub seq: u64,
    pub head: [u8; 32],
    pub retain_until_ns: i64,
}

/// Covering deletion rule evaluated against a replay record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayDeletionRule {
    RetireOrg {
        org: Id,
    },
    RetireProject {
        org: Id,
        project: Id,
    },
    EntityReplay {
        org: Id,
        project: Id,
        replay: Id,
    },
    HistoricalRange {
        org: Id,
        project: Id,
        start_ns: i64,
        end_ns: i64,
    },
}

impl ReplayDeletionRule {
    pub fn covers(&self, org: Id, project: Id, replay: Id, wall_ns: i64) -> bool {
        match *self {
            ReplayDeletionRule::RetireOrg { org: o } => o == org,
            ReplayDeletionRule::RetireProject { org: o, project: p } => o == org && p == project,
            ReplayDeletionRule::EntityReplay {
                org: o,
                project: p,
                replay: r,
            } => o == org && p == project && r == replay,
            ReplayDeletionRule::HistoricalRange {
                org: o,
                project: p,
                start_ns,
                end_ns,
            } => o == org && p == project && wall_ns >= start_ns && wall_ns < end_ns,
        }
    }
}

/// Control state holding replay checkpoint indexes, pins, delete generations, and deletions.
#[derive(Clone, Debug, Default)]
pub struct ReplayControlState {
    pub groups: BTreeMap<(Id, Id, Id), ReplayGroup>,
    pub pins: BTreeMap<(Id, Id, Id), ReplayPin>,
    pub delete_generations: BTreeMap<Id, u64>,
    pub deletions: Vec<ReplayDeletionRule>,
    pub control_writes: u64,
}

impl ReplayControlState {
    /// Loads and verifies `(group, pin)` for `(org, project, replay)`.
    /// Any missing half, edit, digest mismatch, or rollback returns `Cause::Corrupt` (`P-replay-4`).
    pub fn load_verified(
        &self,
        org: Id,
        project: Id,
        replay: Id,
    ) -> Result<Option<(ReplayGroup, ReplayPin)>, Fault> {
        let key = (org, project, replay);
        match (self.groups.get(&key), self.pins.get(&key)) {
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => Err(Fault::from(Cause::Corrupt)),
            (Some(g), Some(p)) => {
                if g.version != 1
                    || g.project != project.to_string()
                    || g.replay != replay.to_string()
                    || g.checkpoints.len() > MAX_CHECKPOINTS
                    || g.head != g.digest()
                    || g.seq != p.seq
                    || g.head != p.head
                {
                    return Err(Fault::from(Cause::Corrupt));
                }
                for (i, c) in g.checkpoints.iter().enumerate() {
                    if c.sequence == 0
                        || c.sequence > MAX_REPLAY_SEQUENCE
                        || (i > 0 && c.sequence <= g.checkpoints[i - 1].sequence)
                    {
                        return Err(Fault::from(Cause::Corrupt));
                    }
                }
                Ok(Some((g.clone(), *p)))
            }
        }
    }

    /// Checks whether a chunk would be accepted by the immutable index (read-only).
    pub fn check_index(&self, org: Id, project: Id, chunk: &ReplayChunk) -> Result<(), Fault> {
        let hash = if chunk.checkpoint_sequence == chunk.sequence {
            chunk_hash(chunk)?
        } else {
            [0u8; 32]
        };
        let mut scratch = self.clone();
        let _ = scratch.apply_index(org, project, chunk, hash, 0, 0, false)?;
        Ok(())
    }

    /// Applies one chunk to the replay index. Returns `Ok(true)` if control state changed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_index(
        &mut self,
        org: Id,
        project: Id,
        chunk: &ReplayChunk,
        hash: [u8; 32],
        retain_until_ns: i64,
        now_ns: i64,
        commit: bool,
    ) -> Result<bool, Fault> {
        let existing = self.load_verified(org, project, chunk.replay_id)?;
        let (mut group, pin) = match existing {
            Some((g, p)) => (g, p),
            None => {
                // A delta cannot root an unindexed replay (P-replay-2).
                if chunk.checkpoint_sequence != chunk.sequence {
                    return Err(Fault::from(Cause::Conflict));
                }
                (
                    ReplayGroup {
                        version: 1,
                        project: project.to_string(),
                        replay: chunk.replay_id.to_string(),
                        session: chunk.session_id.to_string(),
                        seq: 0,
                        checkpoints: Vec::new(),
                        head: [0u8; 32],
                    },
                    ReplayPin {
                        seq: 0,
                        head: [0u8; 32],
                        retain_until_ns: 0,
                    },
                )
            }
        };

        let mut changed = group.seq == 0;
        if group.session != chunk.session_id.to_string() {
            return Err(Fault::from(Cause::Conflict));
        }

        if chunk.checkpoint_sequence == chunk.sequence {
            let seq = chunk.sequence;
            match group.checkpoints.binary_search_by_key(&seq, |c| c.sequence) {
                Ok(idx) => {
                    if group.checkpoints[idx].hash != hash {
                        return Err(Fault::from(Cause::Conflict));
                    }
                }
                Err(idx) => {
                    if group.checkpoints.len() >= MAX_CHECKPOINTS {
                        return Err(Fault::from(Cause::TooLarge));
                    }
                    group.checkpoints.insert(
                        idx,
                        CheckpointEntry {
                            sequence: seq,
                            hash,
                        },
                    );
                    changed = true;
                }
            }
        }

        let new_retain = pin.retain_until_ns.max(retain_until_ns);
        if !changed && new_retain.saturating_sub(pin.retain_until_ns) <= RETAIN_COALESCE_NS {
            return Ok(false);
        }

        if commit {
            let key = (org, project, chunk.replay_id);
            if changed {
                group.seq += 1;
                group.head = group.digest();
                self.groups.insert(key, group.clone());
            }
            self.pins.insert(
                key,
                ReplayPin {
                    seq: group.seq,
                    head: group.head,
                    retain_until_ns: new_retain,
                },
            );
            self.control_writes += 1;
            self.sweep_expired(org, project, now_ns);
        }
        Ok(true)
    }

    fn sweep_expired(&mut self, org: Id, project: Id, now_ns: i64) {
        if now_ns <= 0 {
            return;
        }
        let expired: Vec<(Id, Id, Id)> = self
            .pins
            .iter()
            .filter(|&(&(o, p, _), pin)| {
                o == org
                    && p == project
                    && pin.retain_until_ns.saturating_add(SWEEP_GRACE_NS) < now_ns
            })
            .take(32)
            .map(|(&k, _)| k)
            .collect();
        for key in expired {
            self.groups.remove(&key);
            self.pins.remove(&key);
        }
    }

    /// Retires a project immediately: forgets every replay index & pin for `(org, project)`,
    /// records a deletion rule, and bumps `delete_generations` (`P-replay-4`).
    pub fn retire_project(&mut self, org: Id, project: Id) {
        self.groups
            .retain(|&(o, p, _), _| !(o == org && p == project));
        self.pins
            .retain(|&(o, p, _), _| !(o == org && p == project));
        self.deletions
            .push(ReplayDeletionRule::RetireProject { org, project });
        *self.delete_generations.entry(org).or_insert(0) += 1;
    }

    /// Retires an org immediately: forgets every replay index & pin for `org` and bumps
    /// `delete_generations` (`P-replay-4`).
    pub fn retire_org(&mut self, org: Id) {
        self.groups.retain(|&(o, _, _), _| o != org);
        self.pins.retain(|&(o, _, _), _| o != org);
        self.deletions.push(ReplayDeletionRule::RetireOrg { org });
        *self.delete_generations.entry(org).or_insert(0) += 1;
    }

    /// Adds a covering deletion rule and advances `delete_generations` for `org`.
    pub fn add_deletion(&mut self, org: Id, rule: ReplayDeletionRule) {
        self.deletions.push(rule);
        *self.delete_generations.entry(org).or_insert(0) += 1;
    }

    /// Returns whether any active deletion covers `(org, project, replay, wall_ns)`.
    pub fn is_deleted(&self, org: Id, project: Id, replay: Id, wall_ns: i64) -> bool {
        self.deletions
            .iter()
            .any(|r| r.covers(org, project, replay, wall_ns))
    }

    /// Retention group deadline for a replay chunk (`P-replay-4`): a replay lives and dies with
    /// its root. Returns `0` when unindexed or covered by a deletion.
    pub fn latest_reference(
        &self,
        org: Id,
        project: Id,
        replay: Id,
        wall_ns: i64,
    ) -> Result<i64, Fault> {
        if self.is_deleted(org, project, replay, wall_ns) {
            return Ok(0);
        }
        match self.load_verified(org, project, replay)? {
            Some((_, pin)) => Ok(pin.retain_until_ns),
            None => Ok(0),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Stored-Chunk Check, Admission Ordering & Receipt Lookup (`P-replay-2`, `P-replay-3`, `O6-6`)
// ------------------------------------------------------------------------------------------------

/// One stored replay chunk row returned by storage scans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredReplayRow {
    pub project: Id,
    pub chunk: ReplayChunk,
}

/// Receipt returned for an admitted replay batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayBatchReceipt {
    pub batch_id: Id,
    pub cursor: Cursor,
    pub replay_deadline_ns: i64,
}

/// Seam traits for replay storage, control, and authorization.
pub trait ReplayAuthorizer: Send + Sync {
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault>;
    fn allowed_projects(&self, scope: &Scope, permission: Permission) -> Vec<Id>;
}

impl<T: ReplayAuthorizer> ReplayAuthorizer for Arc<T> {
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault> {
        (**self).revalidate(scope)
    }

    fn allowed_projects(&self, scope: &Scope, permission: Permission) -> Vec<Id> {
        (**self).allowed_projects(scope, permission)
    }
}

pub trait ReplayStorage: Send + Sync {
    /// Scans stored chunks for `replay_id` across `projects` in `[start_wall_ns, end_wall_ns)`.
    fn scan_chunks(
        &self,
        org: Id,
        projects: &[Id],
        replay_id: Id,
        start_wall_ns: i64,
        end_wall_ns: i64,
    ) -> Result<Vec<StoredReplayRow>, Fault>;

    /// Reserves admission quota for a batch (called ONLY after validation & preflight checks pass).
    fn reserve_quota(&self, org: Id, project: Id, batch_id: Id, bytes: u64) -> Result<(), Fault>;

    /// Durably appends a batch idempotently (retrying the same `batch_id` returns the original receipt).
    fn append_batch(
        &self,
        org: Id,
        project: Id,
        batch_id: Id,
        chunks: &[ReplayChunk],
        replay_deadline_ns: i64,
    ) -> Result<ReplayBatchReceipt, Fault>;

    /// Looks up a stored receipt and its persisted replay chunks (empty if erased/redacted).
    fn lookup_batch(
        &self,
        org: Id,
        project: Id,
        batch_id: Id,
    ) -> Result<Option<(ReplayBatchReceipt, Vec<ReplayChunk>)>, Fault>;
}

pub trait ReplayControlStore: Send + Sync {
    fn view<T>(&self, f: impl FnOnce(&ReplayControlState) -> Result<T, Fault>) -> Result<T, Fault>;
    fn update<T>(
        &self,
        f: impl FnOnce(&mut ReplayControlState) -> Result<T, Fault>,
    ) -> Result<T, Fault>;
}

/// In-memory thread-safe implementation of [`ReplayControlStore`] for production wiring & tests.
#[derive(Clone, Default)]
pub struct MemoryReplayControl {
    state: Arc<Mutex<ReplayControlState>>,
    fail_unavailable: Arc<Mutex<bool>>,
}

impl MemoryReplayControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        *self.fail_unavailable.lock().expect("lock") = unavailable;
    }

    pub fn with_state_mut<T>(&self, f: impl FnOnce(&mut ReplayControlState) -> T) -> T {
        let mut guard = self.state.lock().expect("lock");
        f(&mut guard)
    }
}

impl ReplayControlStore for MemoryReplayControl {
    fn view<T>(&self, f: impl FnOnce(&ReplayControlState) -> Result<T, Fault>) -> Result<T, Fault> {
        if *self.fail_unavailable.lock().expect("lock") {
            return Err(Fault::from(Cause::NoLeader));
        }
        let guard = self.state.lock().expect("lock");
        f(&guard)
    }

    fn update<T>(
        &self,
        f: impl FnOnce(&mut ReplayControlState) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        if *self.fail_unavailable.lock().expect("lock") {
            return Err(Fault::from(Cause::NoLeader));
        }
        let mut guard = self.state.lock().expect("lock");
        f(&mut guard)
    }
}

/// In-memory thread-safe implementation of [`ReplayStorage`] tracking quota charges, batches, and
/// scan counts (also supports fault injection for race & tampering tests).
#[derive(Clone, Default)]
pub struct MemoryReplayStorage {
    inner: Arc<Mutex<MemoryReplayStorageInner>>,
}

#[derive(Default)]
struct MemoryReplayStorageInner {
    rows: Vec<(Id, StoredReplayRow)>,
    batches: BTreeMap<(Id, Id, Id), (ReplayBatchReceipt, Vec<ReplayChunk>)>,
    quota_charges: BTreeMap<(Id, Id, Id), u64>,
    next_index: u64,
    group_id: Option<Id>,
    body_fetches: usize,
}

impl MemoryReplayStorage {
    pub fn new(group_id: Id) -> Self {
        let s = Self::default();
        s.inner.lock().expect("lock").group_id = Some(group_id);
        s
    }

    pub fn quota_reservation_count(&self) -> usize {
        self.inner.lock().expect("lock").quota_charges.len()
    }

    pub fn stored_row_count(&self) -> usize {
        self.inner.lock().expect("lock").rows.len()
    }

    pub fn body_fetch_count(&self) -> usize {
        self.inner.lock().expect("lock").body_fetches
    }

    /// Directly injects a stored row (simulating a pre-existing row or race condition).
    pub fn insert_raw_row(&self, org: Id, project: Id, chunk: ReplayChunk) {
        self.inner
            .lock()
            .expect("lock")
            .rows
            .push((org, StoredReplayRow { project, chunk }));
    }

    /// Mutates a stored chunk in place (simulating post-plan storage corruption for `P-replay-6`).
    pub fn tamper_stored_chunk(
        &self,
        replay_id: Id,
        sequence: u64,
        mut mutate: impl FnMut(&mut ReplayChunk),
    ) {
        let mut guard = self.inner.lock().expect("lock");
        for (_, row) in &mut guard.rows {
            if row.chunk.replay_id == replay_id && row.chunk.sequence == sequence {
                mutate(&mut row.chunk);
            }
        }
    }

    /// Erases stored chunk rows of a batch while keeping its receipt (simulating redacted/expired batch).
    pub fn erase_batch_chunks(&self, org: Id, project: Id, batch_id: Id) {
        let mut guard = self.inner.lock().expect("lock");
        if let Some((_, chunks)) = guard.batches.get_mut(&(org, project, batch_id)) {
            chunks.clear();
        }
    }
}

impl ReplayStorage for MemoryReplayStorage {
    fn scan_chunks(
        &self,
        org: Id,
        projects: &[Id],
        replay_id: Id,
        start_wall_ns: i64,
        end_wall_ns: i64,
    ) -> Result<Vec<StoredReplayRow>, Fault> {
        let mut guard = self.inner.lock().expect("lock");
        guard.body_fetches += 1;
        let out = guard
            .rows
            .iter()
            .filter(|(o, row)| {
                *o == org
                    && projects.contains(&row.project)
                    && row.chunk.replay_id == replay_id
                    && row.chunk.clock.wall_ns >= start_wall_ns
                    && row.chunk.clock.wall_ns < end_wall_ns
            })
            .map(|(_, r)| r.clone())
            .collect();
        Ok(out)
    }

    fn reserve_quota(&self, org: Id, project: Id, batch_id: Id, bytes: u64) -> Result<(), Fault> {
        let mut guard = self.inner.lock().expect("lock");
        guard
            .quota_charges
            .entry((org, project, batch_id))
            .or_insert(bytes);
        Ok(())
    }

    fn append_batch(
        &self,
        org: Id,
        project: Id,
        batch_id: Id,
        chunks: &[ReplayChunk],
        replay_deadline_ns: i64,
    ) -> Result<ReplayBatchReceipt, Fault> {
        let mut guard = self.inner.lock().expect("lock");
        let key = (org, project, batch_id);
        if let Some((existing, _)) = guard.batches.get(&key) {
            return Ok(existing.clone());
        }
        guard.next_index += 1;
        let group = guard
            .group_id
            .unwrap_or_else(|| Id::from_bytes([1u8; 16]).expect("nonzero"));
        let receipt = ReplayBatchReceipt {
            batch_id,
            cursor: Cursor {
                group,
                index: guard.next_index,
            },
            replay_deadline_ns,
        };
        for c in chunks {
            guard.rows.push((
                org,
                StoredReplayRow {
                    project,
                    chunk: c.clone(),
                },
            ));
        }
        guard
            .batches
            .insert(key, (receipt.clone(), chunks.to_vec()));
        Ok(receipt)
    }

    fn lookup_batch(
        &self,
        org: Id,
        project: Id,
        batch_id: Id,
    ) -> Result<Option<(ReplayBatchReceipt, Vec<ReplayChunk>)>, Fault> {
        let guard = self.inner.lock().expect("lock");
        Ok(guard.batches.get(&(org, project, batch_id)).cloned())
    }
}

// ------------------------------------------------------------------------------------------------
// Stream Events, Chain Planner, and Release-Fenced Reader (`C07-3`, `P-replay-5`, `P-replay-6`)
// ------------------------------------------------------------------------------------------------

/// Inclusive chunk sequence window (`0` means unbounded at that end).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    pub from: u64,
    pub to: u64,
}

/// Closed set of replay stream event kinds (`C07-3`, `P-replay-5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayEventKind {
    Checkpoint,
    Delta,
    Gap,
    Unsupported,
    Revoke,
    Error,
}

/// Closed gap / unsupported / revoke reason codes (`P-replay-5`, `P-replay-6`).
pub const REASON_MISSING_CHUNK: &str = "missing_chunk";
pub const REASON_HASH_MISMATCH: &str = "hash_mismatch";
pub const REASON_DEPENDENCY_MISMATCH: &str = "dependency_mismatch";
pub const REASON_RECORDER_GAP: &str = "recorder_gap";
pub const REASON_CONFLICTING_CHUNK: &str = "conflicting_chunk";
pub const REASON_INVALID_CHUNK: &str = "invalid_chunk";
pub const REASON_INDEX_MISMATCH: &str = "index_mismatch";
pub const REASON_NO_CHECKPOINT: &str = "no_checkpoint";
pub const REASON_RECORDER_VERSION: &str = "recorder_version";
pub const REASON_AUTHORITY_REVOKED: &str = "authority_revoked";
pub const REASON_DELETED: &str = "deleted";

/// Reports whether `reason` is allowed for `kind` under the closed replay vocabulary.
pub fn reason_allowed(kind: ReplayEventKind, reason: &str) -> bool {
    match kind {
        ReplayEventKind::Gap => matches!(
            reason,
            REASON_MISSING_CHUNK
                | REASON_HASH_MISMATCH
                | REASON_DEPENDENCY_MISMATCH
                | REASON_RECORDER_GAP
                | REASON_CONFLICTING_CHUNK
                | REASON_INVALID_CHUNK
                | REASON_INDEX_MISMATCH
                | REASON_NO_CHECKPOINT
        ),
        ReplayEventKind::Unsupported => reason == REASON_RECORDER_VERSION,
        ReplayEventKind::Revoke => reason == REASON_AUTHORITY_REVOKED || reason == REASON_DELETED,
        ReplayEventKind::Checkpoint | ReplayEventKind::Delta | ReplayEventKind::Error => {
            reason.is_empty()
        }
    }
}

/// One item yielded by [`ReplayStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayEvent {
    pub kind: ReplayEventKind,
    pub sequence: u64,
    pub through: u64,
    pub hash: [u8; 32],
    pub previous_hash: [u8; 32],
    pub checkpoint_sequence: u64,
    pub checkpoint_hash: [u8; 32],
    pub policy_revision: u64,
    pub clock: Option<ClockStamp>,
    pub loss: u64,
    pub reason: String,
    pub code: Option<Code>,
    pub chunk: Option<ReplayChunk>,
}

#[derive(Clone, Debug)]
struct ChunkMeta {
    seq: u64,
    cp: u64,
    hash: [u8; 32],
    previous: [u8; 32],
    cp_hash: [u8; 32],
    gap: bool,
    invalid: bool,
    unsupported: bool,
    conflict: bool,
    wall: i64,
    session: Id,
    clock: ClockStamp,
    policy: u64,
    loss: u64,
}

impl ChunkMeta {
    fn is_checkpoint(&self) -> bool {
        self.cp == self.seq
    }
}

#[derive(Clone, Debug)]
struct PlanStep {
    kind: ReplayEventKind,
    seq: u64,
    through: u64,
    reason: String,
}

fn meta_of(c: &ReplayChunk) -> Option<ChunkMeta> {
    if c.sequence == 0 || c.sequence > MAX_REPLAY_SEQUENCE {
        return None;
    }
    let mut m = ChunkMeta {
        seq: c.sequence,
        cp: c.checkpoint_sequence,
        hash: [0u8; 32],
        previous: c.previous_hash,
        cp_hash: c.checkpoint_hash,
        gap: c.gap,
        invalid: false,
        unsupported: false,
        conflict: false,
        wall: c.clock.wall_ns,
        session: c.session_id,
        clock: c.clock.clone(),
        policy: c.capture_policy_revision,
        loss: c.loss,
    };
    match validate_chunk(c) {
        Ok(()) => {}
        Err(f) if f.code() == Code::Unsupported => m.unsupported = true,
        Err(_) => m.invalid = true,
    }
    match chunk_hash(c) {
        Ok(h) => m.hash = h,
        Err(_) => m.invalid = true,
    }
    Some(m)
}

fn plan_steps(
    metas: &BTreeMap<u64, ChunkMeta>,
    max_seq: u64,
    indexed: &BTreeMap<u64, [u8; 32]>,
) -> Vec<PlanStep> {
    let mut out: Vec<PlanStep> = Vec::new();
    let mut gap: Option<PlanStep> = None;

    let close_gap = |out: &mut Vec<PlanStep>, gap: &mut Option<PlanStep>| {
        if let Some(g) = gap.take() {
            out.push(g);
        }
    };
    let open_gap = |gap: &mut Option<PlanStep>, seq: u64, reason: &str| {
        if let Some(g) = gap.as_mut() {
            g.through = seq;
        } else {
            *gap = Some(PlanStep {
                kind: ReplayEventKind::Gap,
                seq,
                through: seq,
                reason: reason.to_owned(),
            });
        }
    };

    let mut have = false;
    let mut last_hash = [0u8; 32];
    let mut cp_seq = 0u64;
    let mut cp_hash = [0u8; 32];

    for s in 1..=max_seq {
        let Some(m) = metas.get(&s) else {
            open_gap(&mut gap, s, REASON_MISSING_CHUNK);
            have = false;
            continue;
        };
        if m.conflict {
            open_gap(&mut gap, s, REASON_CONFLICTING_CHUNK);
            have = false;
            continue;
        }
        if m.invalid {
            open_gap(&mut gap, s, REASON_INVALID_CHUNK);
            have = false;
            continue;
        }
        if m.unsupported {
            close_gap(&mut out, &mut gap);
            out.push(PlanStep {
                kind: ReplayEventKind::Unsupported,
                seq: s,
                through: s,
                reason: REASON_RECORDER_VERSION.to_owned(),
            });
            have = false;
            continue;
        }
        if let Some(&want) = indexed.get(&s)
            && want != m.hash
        {
            open_gap(&mut gap, s, REASON_INDEX_MISMATCH);
            have = false;
            continue;
        }
        if m.is_checkpoint() {
            if s > 1
                && let Some(prev) = metas.get(&(s - 1))
                && !prev.conflict
                && !prev.invalid
                && !prev.unsupported
                && prev.hash != m.previous
            {
                open_gap(&mut gap, s, REASON_HASH_MISMATCH);
                have = false;
                continue;
            }
            close_gap(&mut out, &mut gap);
            if m.gap {
                out.push(PlanStep {
                    kind: ReplayEventKind::Gap,
                    seq: s,
                    through: s,
                    reason: REASON_RECORDER_GAP.to_owned(),
                });
            }
            out.push(PlanStep {
                kind: ReplayEventKind::Checkpoint,
                seq: s,
                through: s,
                reason: String::new(),
            });
            have = true;
            last_hash = m.hash;
            cp_seq = s;
            cp_hash = m.hash;
            continue;
        }
        if m.gap {
            open_gap(&mut gap, s, REASON_RECORDER_GAP);
            have = false;
        } else if !have {
            open_gap(&mut gap, s, REASON_NO_CHECKPOINT);
        } else if m.previous != last_hash {
            open_gap(&mut gap, s, REASON_HASH_MISMATCH);
            have = false;
        } else if m.cp != cp_seq || m.cp_hash != cp_hash {
            open_gap(&mut gap, s, REASON_DEPENDENCY_MISMATCH);
            have = false;
        } else {
            out.push(PlanStep {
                kind: ReplayEventKind::Delta,
                seq: s,
                through: s,
                reason: String::new(),
            });
            last_hash = m.hash;
        }
    }
    close_gap(&mut out, &mut gap);
    out
}

fn window_steps(
    steps: Vec<PlanStep>,
    metas: &BTreeMap<u64, ChunkMeta>,
    w: ReplayWindow,
) -> Vec<PlanStep> {
    let from = if w.from == 0 { 1 } else { w.from };
    let to = if w.to == 0 { MAX_REPLAY_SEQUENCE } else { w.to };
    let mut out: Vec<PlanStep> = Vec::new();
    for (i, st) in steps.iter().enumerate() {
        if st.through < from || st.seq > to {
            continue;
        }
        if out.is_empty()
            && st.kind == ReplayEventKind::Delta
            && let Some(meta) = metas.get(&st.seq)
            && meta.cp < from
            && let Some(j) = steps[..i]
                .iter()
                .position(|x| x.kind == ReplayEventKind::Checkpoint && x.seq == meta.cp)
        {
            out.extend(steps[j..i].iter().cloned());
        }
        out.push(st.clone());
    }
    out
}

fn is_transient(f: &Fault) -> bool {
    matches!(
        f.code(),
        Code::Unavailable | Code::Timeout | Code::Cancelled
    )
}

/// Complete replay admission, indexing, receipt lookup, and streaming read service.
pub struct ReplayService<S, A, C> {
    storage: S,
    authorizer: A,
    control: C,
}

impl<S, A, C> ReplayService<S, A, C>
where
    S: ReplayStorage,
    A: ReplayAuthorizer,
    C: ReplayControlStore,
{
    pub fn new(storage: S, authorizer: A, control: C) -> Self {
        Self {
            storage,
            authorizer,
            control,
        }
    }

    /// Runs the full 4-step admission order (`P-replay-2`, `P-replay-3`):
    /// 1. Validate chunk format & grant BEFORE durability/quota.
    /// 2. Check immutable index & stored chunks (`conflict` before quota reservation).
    /// 3. Reserve quota & durably append batch.
    /// 4. Record checkpoints idempotently with receipt's replay deadline (no ACK before step 4;
    ///    if replay deadline already passed on retry, return original receipt without index step).
    pub fn admit_batch(
        &self,
        scope: &Scope,
        project: Id,
        batch_id: Id,
        chunks: &[ReplayChunk],
        replay_deadline_ns: i64,
        now_ns: i64,
    ) -> Result<ReplayBatchReceipt, Fault> {
        if chunks.is_empty() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if !scope.allows(project, Permission::TelemetryIngest) {
            return Err(Fault::from(Cause::Forbidden));
        }
        self.authorizer.revalidate(scope)?;

        // Step 1: validate every chunk before any durability or quota reservation.
        let mut total_bytes: u64 = 0;
        for c in chunks {
            validate_chunk(c)?;
            total_bytes += canonical_chunk_json(c)?.len() as u64;
        }

        // Step 2: check immutable index and stored chunks before quota reservation.
        self.check_index_batch(scope, project, chunks)?;
        self.check_stored(scope, project, chunks)?;

        // Step 3: quota reservation + durable idempotent append.
        self.storage
            .reserve_quota(scope.org(), project, batch_id, total_bytes)?;
        let receipt = self.storage.append_batch(
            scope.org(),
            project,
            batch_id,
            chunks,
            replay_deadline_ns,
        )?;

        // If a retried batch's replay deadline has already passed, return original receipt
        // without an index step (P-replay-3).
        if receipt.replay_deadline_ns <= now_ns {
            return Ok(receipt);
        }

        // Step 4: idempotent checkpoint index record with receipt's replay deadline.
        // Order checkpoints before deltas so a batch whose later checkpoint roots a replay succeeds.
        let mut ordered: Vec<&ReplayChunk> = chunks.iter().collect();
        ordered.sort_by_key(|c| (c.replay_id, c.checkpoint_sequence != c.sequence, c.sequence));
        for c in ordered {
            self.record_scope(scope, project, c, receipt.replay_deadline_ns, now_ns)?;
        }
        Ok(receipt)
    }

    /// Checks a batch against the immutable checkpoint index without writing anything (`P-replay-2`).
    pub fn check_index_batch(
        &self,
        scope: &Scope,
        project: Id,
        chunks: &[ReplayChunk],
    ) -> Result<(), Fault> {
        // Group per replay to allow a batch whose checkpoint roots the replay even if a delta
        // appears alongside it.
        let mut by_replay: BTreeMap<Id, Vec<&ReplayChunk>> = BTreeMap::new();
        for c in chunks {
            by_replay.entry(c.replay_id).or_default().push(c);
        }
        self.control.view(|st| {
            for (&_rid, group_chunks) in &by_replay {
                let mut scratch = st.clone();
                // Process checkpoints first so a checkpoint in the same batch can root the replay.
                let mut ordered = group_chunks.clone();
                ordered.sort_by_key(|c| (c.checkpoint_sequence != c.sequence, c.sequence));
                for c in ordered {
                    let h = if c.checkpoint_sequence == c.sequence {
                        chunk_hash(c)?
                    } else {
                        [0u8; 32]
                    };
                    let _ = scratch.apply_index(scope.org(), project, c, h, 0, 0, true)?;
                }
            }
            Ok(())
        })
    }

    /// Checks a batch against stored chunks (and against itself) before reservation (`P-replay-2`).
    pub fn check_stored(
        &self,
        scope: &Scope,
        project: Id,
        chunks: &[ReplayChunk],
    ) -> Result<(), Fault> {
        if chunks.is_empty() {
            return Ok(());
        }
        self.authorizer.revalidate(scope)?;
        let mut by_replay: BTreeMap<Id, Vec<&ReplayChunk>> = BTreeMap::new();
        for c in chunks {
            by_replay.entry(c.replay_id).or_default().push(c);
        }
        for (replay_id, batch) in by_replay {
            let mut in_batch: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
            let mut batch_session: Option<Id> = None;
            for c in &batch {
                if let Some(prev_s) = batch_session {
                    if prev_s != c.session_id {
                        return Err(Fault::from(Cause::Conflict));
                    }
                } else {
                    batch_session = Some(c.session_id);
                }
                let h = chunk_hash(c)?;
                if let Some(&prev_h) = in_batch.get(&c.sequence)
                    && prev_h != h
                {
                    return Err(Fault::from(Cause::Conflict));
                }
                in_batch.insert(c.sequence, h);
            }

            let stored_rows =
                self.storage
                    .scan_chunks(scope.org(), &[project], replay_id, i64::MIN, i64::MAX)?;
            let mut stored_hashes: BTreeMap<u64, Vec<[u8; 32]>> = BTreeMap::new();
            let mut stored_sessions: Vec<Id> = Vec::new();
            for row in &stored_rows {
                if row.project != project {
                    continue;
                }
                if let Some(m) = meta_of(&row.chunk)
                    && !m.invalid
                {
                    if !stored_sessions.contains(&row.chunk.session_id)
                        && stored_sessions.len() < MAX_ALTERNATES + 1
                    {
                        stored_sessions.push(row.chunk.session_id);
                    }
                    let entry = stored_hashes.entry(m.seq).or_default();
                    if !entry.contains(&m.hash) && entry.len() < MAX_ALTERNATES + 1 {
                        entry.push(m.hash);
                    }
                }
            }

            let known = |seq: u64| -> Vec<[u8; 32]> {
                let mut hs = stored_hashes.get(&seq).cloned().unwrap_or_default();
                if let Some(&h) = in_batch.get(&seq)
                    && !hs.contains(&h)
                {
                    hs.push(h);
                }
                hs
            };

            for c in &batch {
                for &sess in &stored_sessions {
                    if sess != c.session_id {
                        return Err(Fault::from(Cause::Conflict));
                    }
                }
                let h = in_batch[&c.sequence];
                if let Some(hs) = stored_hashes.get(&c.sequence)
                    && !hs.is_empty()
                    && !hs.contains(&h)
                {
                    return Err(Fault::from(Cause::Conflict));
                }
                if c.checkpoint_sequence == c.sequence {
                    continue;
                }
                if c.checkpoint_sequence >= 1 && c.checkpoint_sequence < c.sequence {
                    let hs = known(c.checkpoint_sequence);
                    if !hs.is_empty() && !hs.contains(&c.checkpoint_hash) {
                        return Err(Fault::from(Cause::Conflict));
                    }
                }
                if c.sequence > 1 && !c.gap {
                    let hs = known(c.sequence - 1);
                    if !hs.is_empty() && !hs.contains(&c.previous_hash) {
                        return Err(Fault::from(Cause::Conflict));
                    }
                }
            }
        }
        Ok(())
    }

    /// Idempotent post-append checkpoint index record step (`P-replay-2`, `P-replay-3`).
    pub fn record_scope(
        &self,
        scope: &Scope,
        project: Id,
        chunk: &ReplayChunk,
        retain_until_ns: i64,
        now_ns: i64,
    ) -> Result<(), Fault> {
        validate_chunk(chunk)?;
        self.authorizer.revalidate(scope)?;
        if retain_until_ns <= now_ns {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let hash = if chunk.checkpoint_sequence == chunk.sequence {
            chunk_hash(chunk)?
        } else {
            [0u8; 32]
        };
        let needs_write = self.control.view(|st| {
            let mut scratch = st.clone();
            scratch.apply_index(
                scope.org(),
                project,
                chunk,
                hash,
                retain_until_ns,
                now_ns,
                false,
            )
        })?;
        if !needs_write {
            return Ok(());
        }
        self.control.update(|st| {
            let _ = st.apply_index(
                scope.org(),
                project,
                chunk,
                hash,
                retain_until_ns,
                now_ns,
                true,
            )?;
            Ok(())
        })
    }

    /// Receipt lookup that pins any replay checkpoints of the batch it answers for (`O6-6`).
    ///
    /// If the batch's replay deadline has not passed and its chunks are still stored, runs
    /// idempotent `record_scope` BEFORE returning the receipt; a race loser receives terminal
    /// `Conflict` instead of the receipt.
    pub fn lookup_receipt(
        &self,
        scope: &Scope,
        project: Id,
        batch_id: Id,
        now_ns: i64,
    ) -> Result<ReplayBatchReceipt, Fault> {
        if !scope.allows(project, Permission::TelemetryIngest) {
            return Err(Fault::from(Cause::Forbidden));
        }
        self.authorizer.revalidate(scope)?;
        let Some((receipt, chunks)) = self.storage.lookup_batch(scope.org(), project, batch_id)?
        else {
            return Err(Fault::from(Cause::NotFound));
        };
        if receipt.replay_deadline_ns > now_ns && !chunks.is_empty() {
            let mut ordered: Vec<&ReplayChunk> = chunks.iter().collect();
            ordered.sort_by_key(|c| (c.replay_id, c.checkpoint_sequence != c.sequence, c.sequence));
            for c in ordered {
                self.record_scope(scope, project, c, receipt.replay_deadline_ns, now_ns)?;
            }
        }
        Ok(receipt)
    }

    /// Opens an authorized, release-fenced, gap-aware replay stream (`C07-3`, `P-replay-5`, `P-replay-6`).
    ///
    /// Unauthorized, unknown, deleted, or ambiguous (present in > 1 project) replays all return
    /// an identical `Cause::NotFound`.
    pub fn read<'a>(
        &'a self,
        scope: Scope,
        replay_id: Id,
        window: ReplayWindow,
    ) -> Result<ReplayStream<'a, S, A, C>, Fault> {
        let hide = |err: Fault| -> Fault {
            if is_transient(&err) {
                err
            } else {
                Fault::from(Cause::NotFound)
            }
        };
        self.authorizer.revalidate(&scope).map_err(hide)?;
        let projects = self
            .authorizer
            .allowed_projects(&scope, Permission::ReplayRead);
        if projects.is_empty() {
            return Err(Fault::from(Cause::NotFound));
        }

        let generation = self
            .control
            .view(|st| Ok(*st.delete_generations.get(&scope.org()).unwrap_or(&0)))?;

        let rows = self
            .storage
            .scan_chunks(scope.org(), &projects, replay_id, i64::MIN, i64::MAX)
            .map_err(hide)?;

        let mut found_project: Option<Id> = None;
        let mut metas: BTreeMap<u64, ChunkMeta> = BTreeMap::new();
        let mut alts: BTreeMap<u64, Vec<ChunkMeta>> = BTreeMap::new();
        let mut max_seq = 0u64;
        let mut first_wall: Option<i64> = None;

        for row in &rows {
            if let Some(p) = found_project {
                if p != row.project {
                    // Same replay ID in more than one project is ambiguous -> NotFound (P-replay-5).
                    return Err(Fault::from(Cause::NotFound));
                }
            } else {
                found_project = Some(row.project);
            }
            let Some(m) = meta_of(&row.chunk) else {
                continue;
            };
            first_wall = Some(match first_wall {
                Some(w) => w.min(m.wall),
                None => m.wall,
            });
            max_seq = max_seq.max(m.seq);
            match metas.get_mut(&m.seq) {
                None => {
                    metas.insert(m.seq, m);
                }
                Some(have) if have.hash == m.hash => {}
                Some(have) => {
                    let alt_list = alts.entry(m.seq).or_default();
                    if alt_list.len() < MAX_ALTERNATES {
                        alt_list.push(m);
                    } else {
                        have.conflict = true;
                    }
                }
            }
        }

        let Some(project) = found_project else {
            return Err(Fault::from(Cause::NotFound));
        };
        if metas.is_empty() {
            return Err(Fault::from(Cause::NotFound));
        }

        // Revalidate again after scan so a revocation during scan opens no stream.
        self.authorizer.revalidate(&scope).map_err(hide)?;

        let wall0 = first_wall.unwrap_or(0);
        let group_opt = self.control.view(|st| {
            if st.is_deleted(scope.org(), project, replay_id, wall0) {
                return Err(Fault::from(Cause::NotFound));
            }
            Ok(st
                .load_verified(scope.org(), project, replay_id)?
                .map(|(g, _)| g))
        })?;

        if window.to != 0 && window.to < window.from {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let indexed = group_opt
            .as_ref()
            .map(ReplayGroup::checkpoint_hashes)
            .unwrap_or_default();

        // Settle competing chunks only via the immutable checkpoint index.
        for (seq, alt_list) in alts {
            let Some(want) = indexed.get(&seq).copied() else {
                if let Some(m) = metas.get_mut(&seq) {
                    m.conflict = true;
                }
                continue;
            };
            let have = metas.get(&seq).cloned().expect("seq exists");
            let mut matches = 0usize;
            let mut picked = have.clone();
            for cand in std::iter::once(have).chain(alt_list) {
                if cand.hash == want {
                    matches += 1;
                    picked = cand;
                }
            }
            if matches == 1 {
                metas.insert(seq, picked);
            } else if let Some(m) = metas.get_mut(&seq) {
                m.conflict = true;
            }
        }

        // Enforce single root session.
        let root_session: Option<Id> = if let Some(ref g) = group_opt {
            g.session.parse().ok()
        } else {
            metas.values().find(|m| !m.invalid).map(|m| m.session)
        };
        if let Some(rs) = root_session {
            for m in metas.values_mut() {
                if m.session != rs {
                    m.conflict = true;
                }
            }
        }

        let raw_steps = plan_steps(&metas, max_seq, &indexed);
        let steps = window_steps(raw_steps, &metas, window);

        Ok(ReplayStream {
            svc: self,
            scope,
            org: self.extract_org_id(project, replay_id, &metas),
            project,
            replay_id,
            steps,
            metas,
            generation,
            wall: wall0,
            pos: 0,
            buf: BTreeMap::new(),
            max_buffered_observed: 0,
            done: false,
        })
    }

    fn extract_org_id(
        &self,
        _project: Id,
        _replay_id: Id,
        _metas: &BTreeMap<u64, ChunkMeta>,
    ) -> Option<Id> {
        None
    }
}

/// Release-fenced replay event stream (`C07-3`, `P-replay-5`, `P-replay-6`).
pub struct ReplayStream<'a, S, A, C> {
    svc: &'a ReplayService<S, A, C>,
    scope: Scope,
    org: Option<Id>,
    project: Id,
    replay_id: Id,
    steps: Vec<PlanStep>,
    metas: BTreeMap<u64, ChunkMeta>,
    generation: u64,
    wall: i64,
    pos: usize,
    buf: BTreeMap<u64, ReplayChunk>,
    max_buffered_observed: usize,
    done: bool,
}

impl<S, A, C> ReplayStream<'_, S, A, C>
where
    S: ReplayStorage,
    A: ReplayAuthorizer,
    C: ReplayControlStore,
{
    /// Maximum number of chunk bodies buffered simultaneously during this stream (`<= 8`, `P-replay-6`).
    pub fn max_buffered_observed(&self) -> usize {
        self.max_buffered_observed
    }

    fn end(&mut self) {
        self.done = true;
        self.buf.clear();
    }

    fn org_id(&self) -> Id {
        self.org.unwrap_or_else(|| self.scope.org())
    }

    fn fence(&self, seq: u64) -> Option<ReplayEvent> {
        if let Err(err) = self.svc.authorizer.revalidate(&self.scope) {
            if is_transient(&err) {
                return Some(ReplayEvent {
                    kind: ReplayEventKind::Error,
                    sequence: seq,
                    through: seq,
                    hash: [0u8; 32],
                    previous_hash: [0u8; 32],
                    checkpoint_sequence: 0,
                    checkpoint_hash: [0u8; 32],
                    policy_revision: 0,
                    clock: None,
                    loss: 0,
                    reason: String::new(),
                    code: Some(err.code()),
                    chunk: None,
                });
            }
            return Some(ReplayEvent {
                kind: ReplayEventKind::Revoke,
                sequence: seq,
                through: seq,
                hash: [0u8; 32],
                previous_hash: [0u8; 32],
                checkpoint_sequence: 0,
                checkpoint_hash: [0u8; 32],
                policy_revision: 0,
                clock: None,
                loss: 0,
                reason: REASON_AUTHORITY_REVOKED.to_owned(),
                code: None,
                chunk: None,
            });
        }
        if !self
            .svc
            .authorizer
            .allowed_projects(&self.scope, Permission::ReplayRead)
            .contains(&self.project)
        {
            return Some(ReplayEvent {
                kind: ReplayEventKind::Revoke,
                sequence: seq,
                through: seq,
                hash: [0u8; 32],
                previous_hash: [0u8; 32],
                checkpoint_sequence: 0,
                checkpoint_hash: [0u8; 32],
                policy_revision: 0,
                clock: None,
                loss: 0,
                reason: REASON_AUTHORITY_REVOKED.to_owned(),
                code: None,
                chunk: None,
            });
        }
        let wall = self.metas.get(&seq).map_or(self.wall, |m| m.wall);
        let org = self.org_id();
        let deleted_res = self.svc.control.view(|st| {
            let gen_changed = *st.delete_generations.get(&org).unwrap_or(&0) != self.generation;
            let covered = st.is_deleted(org, self.project, self.replay_id, wall);
            Ok(gen_changed || covered)
        });
        match deleted_res {
            Err(_) => Some(ReplayEvent {
                kind: ReplayEventKind::Error,
                sequence: seq,
                through: seq,
                hash: [0u8; 32],
                previous_hash: [0u8; 32],
                checkpoint_sequence: 0,
                checkpoint_hash: [0u8; 32],
                policy_revision: 0,
                clock: None,
                loss: 0,
                reason: String::new(),
                code: Some(Code::Unavailable),
                chunk: None,
            }),
            Ok(true) => Some(ReplayEvent {
                kind: ReplayEventKind::Revoke,
                sequence: seq,
                through: seq,
                hash: [0u8; 32],
                previous_hash: [0u8; 32],
                checkpoint_sequence: 0,
                checkpoint_hash: [0u8; 32],
                policy_revision: 0,
                clock: None,
                loss: 0,
                reason: REASON_DELETED.to_owned(),
                code: None,
                chunk: None,
            }),
            Ok(false) => None,
        }
    }

    fn fetch_chunk(&mut self, seq: u64) -> Result<ReplayChunk, Fault> {
        if let Some(c) = self.buf.get(&seq) {
            return Ok(c.clone());
        }
        // Clear any stale entries on cache miss so the next <= READ_BATCH window always has room for `seq`.
        self.buf.clear();
        let mut wanted: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        let mut start = i64::MAX;
        let mut end = i64::MIN;
        for st in &self.steps[self.pos..] {
            if wanted.len() == READ_BATCH {
                break;
            }
            if matches!(
                st.kind,
                ReplayEventKind::Checkpoint | ReplayEventKind::Delta
            ) && let Some(m) = self.metas.get(&st.seq)
            {
                wanted.insert(st.seq, m.hash);
                start = start.min(m.wall);
                end = end.max(m.wall.saturating_add(1));
            }
        }
        let rows = self.svc.storage.scan_chunks(
            self.org_id(),
            &[self.project],
            self.replay_id,
            start,
            end,
        )?;
        for row in rows {
            if row.project != self.project {
                continue;
            }
            if let Some(&want) = wanted.get(&row.chunk.sequence)
                && validate_chunk(&row.chunk).is_ok()
                && chunk_hash(&row.chunk).ok() == Some(want)
                && self.buf.len() < READ_BATCH
            {
                self.buf.insert(row.chunk.sequence, row.chunk);
                self.max_buffered_observed = self.max_buffered_observed.max(self.buf.len());
            }
        }
        self.buf
            .get(&seq)
            .cloned()
            .ok_or_else(|| Fault::from(Cause::Corrupt))
    }

    /// Releases the next verified event in sequence order, or `None` after the stream ends.
    pub fn next_event(&mut self) -> Option<ReplayEvent> {
        if self.done || self.pos >= self.steps.len() {
            self.end();
            return None;
        }
        let st = self.steps[self.pos].clone();

        // Pre-event release fence (P-replay-6).
        if let Some(denial) = self.fence(st.seq) {
            self.end();
            return Some(denial);
        }

        let mut ev = ReplayEvent {
            kind: st.kind,
            sequence: st.seq,
            through: st.through,
            hash: [0u8; 32],
            previous_hash: [0u8; 32],
            checkpoint_sequence: 0,
            checkpoint_hash: [0u8; 32],
            policy_revision: 0,
            clock: None,
            loss: 0,
            reason: st.reason,
            code: None,
            chunk: None,
        };
        if st.kind != ReplayEventKind::Gap
            && let Some(m) = self.metas.get(&st.seq)
        {
            ev.hash = m.hash;
            ev.previous_hash = m.previous;
            ev.checkpoint_sequence = m.cp;
            ev.checkpoint_hash = m.cp_hash;
            ev.policy_revision = m.policy;
            ev.clock = Some(m.clock.clone());
            ev.loss = m.loss;
        }

        if matches!(
            st.kind,
            ReplayEventKind::Checkpoint | ReplayEventKind::Delta
        ) {
            match self.fetch_chunk(st.seq) {
                Ok(chunk) => {
                    // Post-fetch release fence (P-replay-6): bytes fetched while a revocation
                    // was landing are discarded and never released.
                    if let Some(denial) = self.fence(st.seq) {
                        self.end();
                        return Some(denial);
                    }
                    ev.chunk = Some(chunk);
                    self.buf.remove(&st.seq);
                }
                Err(err) => {
                    self.end();
                    if let Some(denial) = self.fence(st.seq) {
                        return Some(denial);
                    }
                    let code = if is_transient(&err) {
                        err.code()
                    } else {
                        Code::Corrupt
                    };
                    return Some(ReplayEvent {
                        kind: ReplayEventKind::Error,
                        sequence: st.seq,
                        through: st.seq,
                        hash: [0u8; 32],
                        previous_hash: [0u8; 32],
                        checkpoint_sequence: 0,
                        checkpoint_hash: [0u8; 32],
                        policy_revision: 0,
                        clock: None,
                        loss: 0,
                        reason: String::new(),
                        code: Some(code),
                        chunk: None,
                    });
                }
            }
        }
        self.pos += 1;
        Some(ev)
    }

    /// Collects all remaining events into a vector.
    pub fn collect_all(&mut self) -> Vec<ReplayEvent> {
        let mut out = Vec::new();
        while let Some(ev) = self.next_event() {
            out.push(ev);
        }
        out
    }
}
