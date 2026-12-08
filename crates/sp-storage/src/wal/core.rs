//! The sans-IO WAL core: it consumes appends and completions and emits actions; a driver executes them.
//!
//! # The write path
//!
//! `append(frames)` queues a batch. When nothing is in flight, everything queued becomes one *group commit* whose
//! steps are issued **one at a time**, each after the completion of the previous one:
//!
//! 1. for every segment the batch touches: `Rotate` (only for a new segment: create it, sync it, sync the
//!    directory entry), `Write` the frames, `Sync` the segment;
//! 2. `WriteFrontier`: the checksummed record naming the last frame of the batch and the hard state, into the slot
//!    the sequence selects (sequence `n` goes to slot `n % 2`, so the other slot, holding the last certified record,
//!    is never touched);
//! 3. `SyncFrontier`.
//!
//! The batch is *certified* when `SyncFrontier` completes, and only then: [`WalEvent::Certified`] is emitted and
//! [`WalCore::certified_upto`] moves. Nothing before it (frames written, frames synced, the frontier written) counts,
//! and the frontier is never written before the frames and the directory entry of every new segment are durable, so
//! a frontier that lands (even unsynced) names a prefix that is durable.
//!
//! # Failure
//!
//! A failed operation of any kind (a short write, a full disk, a failed sync) is an unknown persistence outcome: the
//! core **latches** ([`Status::Latched`], with the operation and the disk error), drops what is queued, accepts
//! nothing more and issues nothing more: a sync is never retried to certify the old write. Recovery (a new core after
//! [`super::open`]) is the only way forward. The one exception is a refusal before any byte reached a file (ruling
//! R-39): the create of a new segment refused for want of a resource ([`DiskError::Exhausted`]), when it is the first
//! step of the group commit (no earlier write or rotation of this group commit has touched a file). It has a known
//! outcome: [`WalEvent::Refused`] gives back every batch that was not certified, and the core goes on from the last
//! certified frame.
//!
//! # Completions
//!
//! Every action carries a [`CompletionId`] `{incarnation, group, generation, seq, op}`: `seq` numbers the group
//! commit, `op` its steps. A completion is taken only if it is the one the core waits for, from this incarnation, group
//! and generation; anything else (a late completion from before a crash, a duplicate, an answer to nothing) is dropped
//! and counted ([`WalCore::dropped_completions`]) and certifies nothing.

use std::collections::VecDeque;

use sp_sim::{Completion, CompletionId, DiskError};

use super::frame::{HardState, Kind, MAX_PAYLOAD, Position, encode, encode_truncate, frame_len};
use super::frontier::{Slot, SlotFrame, encode_slot};
use super::index::LogIndex;
use super::recover::{Proven, Recovered};
use super::retained::WalSegmentSummary;
use super::segment::Locator;

/// The result of an I/O operation a driver executed.
pub type IoResult = Result<(), DiskError>;

/// An operation the driver executes on the files of the WAL and answers with a completion carrying the same `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Create segment `segment`, sync it and sync the directory entry: durable before any frame in it is certified.
    Rotate { id: CompletionId, segment: u64 },
    /// Write `bytes` (whole frames, sector-aligned) at `offset` of segment `segment`.
    Write {
        id: CompletionId,
        segment: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    /// `sync_data` of segment `segment`.
    Sync { id: CompletionId, segment: u64 },
    /// Write one unit (`bytes`) into slot `slot` of the frontier file.
    WriteFrontier {
        id: CompletionId,
        slot: u8,
        bytes: Vec<u8>,
    },
    /// `sync_data` of the frontier file.
    SyncFrontier { id: CompletionId },
}

impl Action {
    pub fn id(&self) -> CompletionId {
        match self {
            Action::Rotate { id, .. }
            | Action::Write { id, .. }
            | Action::Sync { id, .. }
            | Action::WriteFrontier { id, .. }
            | Action::SyncFrontier { id } => *id,
        }
    }

    /// The name of the operation: `rotate`, `write`, `sync`, `write_frontier` or `sync_frontier`.
    pub fn name(&self) -> &'static str {
        match self {
            Action::Rotate { .. } => "rotate",
            Action::Write { .. } => "write",
            Action::Sync { .. } => "sync",
            Action::WriteFrontier { .. } => "write_frontier",
            Action::SyncFrontier { .. } => "sync_frontier",
        }
    }
}

/// One frame to append.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// A Raft entry: its index must follow the last appended index, its payload is at most [`MAX_PAYLOAD`].
    Entry {
        index: u64,
        term: u64,
        payload: Vec<u8>,
    },
    /// The hard state, made durable in order with the entries around it.
    HardState(HardState),
}

/// Why an append was refused. Nothing was queued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendError {
    /// The WAL is latched: a persistence outcome is unknown and recovery is required.
    Latched(Latch),
    EmptyBatch,
    /// An entry does not follow the last appended index (the log is append-only and contiguous).
    OutOfOrder {
        expected: u64,
        got: u64,
    },
    /// A payload above [`MAX_PAYLOAD`].
    TooLarge {
        length: usize,
    },
    /// The index space is used up (an entry would need an index above `u64::MAX - 1`): refused before any I/O, so the
    /// log never holds a frame recovery would reject.
    IndexExhausted,
    /// The frontier sequence cannot advance: refused before any I/O rather than wrapping.
    SequenceExhausted,
    /// A suffix truncation reached at or below the committed index (or below the available anchor): fatal protocol
    /// fault, never admitted.
    TruncatesCommitted {
        from: u64,
        commit: u64,
    },
}

impl core::fmt::Display for AppendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AppendError::Latched(l) => write!(f, "the WAL is latched: {l}"),
            AppendError::EmptyBatch => write!(f, "an empty batch"),
            AppendError::IndexExhausted => {
                write!(
                    f,
                    "the entry index space is exhausted: no entry can follow u64::MAX"
                )
            }
            AppendError::SequenceExhausted => write!(f, "the frontier sequence is exhausted"),
            AppendError::OutOfOrder { expected, got } => {
                write!(f, "entry index {got}, expected {expected}")
            }
            AppendError::TooLarge { length } => {
                write!(
                    f,
                    "a payload of {length} bytes exceeds the bound {MAX_PAYLOAD}"
                )
            }
            AppendError::TruncatesCommitted { from, commit } => {
                write!(
                    f,
                    "refused to truncate from index {from}: commit index is {commit}"
                )
            }
        }
    }
}

impl std::error::Error for AppendError {}

/// The operation that failed and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Latch {
    /// The action that failed (`rotate`, `write`, `sync`, `write_frontier`, `sync_frontier`).
    pub op: &'static str,
    pub error: DiskError,
}

impl core::fmt::Display for Latch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} failed: {}", self.op, self.error)
    }
}

/// Whether the WAL accepts work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Ready,
    /// A write or sync failed; nothing that depends on this WAL is certified, sent or released until recovery.
    Latched(Latch),
}

/// A frame certified by a frontier sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertifiedFrame {
    pub locator: Locator,
    pub kind: Kind,
}

/// What the core reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalEvent {
    /// Every batch up to `through_batch` is certified: its frames are synced, the frontier naming them is synced.
    /// `frames` are the frames certified by this frontier, in log order; `hard_state` is the certified hard state.
    Certified {
        through_batch: u64,
        frames: Vec<CertifiedFrame>,
        hard_state: HardState,
    },
    /// The WAL latched.
    Latched(Latch),
    /// The create of a new segment was refused for want of a resource, before any byte of it was written: every batch
    /// that was not certified (the one in flight and the ones queued behind it) is given back and none of its frames
    /// is certified. The WAL is not latched and accepts the batches again, from the last certified entry on.
    Refused,
}

/// The result of a call: actions for the driver to execute, and events for the owner.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actions {
    pub actions: Vec<Action>,
    pub events: Vec<WalEvent>,
}

/// Parameters of a core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreConfig {
    /// The life of the owner that runs this core; a restart is the next one. Completions of another incarnation are
    /// dropped.
    pub incarnation: u64,
    /// A new frame starts a new segment when it would end beyond this many bytes of a non-empty segment.
    pub segment_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct Certified {
    seq: u64,
    locator: Locator,
    frames: u64,
    last_index: u64,
    hard_state: HardState,
}

#[derive(Debug)]
enum Step {
    Rotate(u64),
    Write {
        segment: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    Sync(u64),
    WriteFrontier {
        slot: u8,
        bytes: Vec<u8>,
    },
    SyncFrontier,
}

enum Op {
    Entry {
        index: u64,
        term: u64,
        payload: Vec<u8>,
    },
    HardState(HardState),
    Truncate {
        from_index: u64,
    },
}

struct Queued {
    batch: u64,
    ops: Vec<Op>,
}

/// Where the plan of the log stood before a group commit was planned: what a refused group commit goes back to.
struct Rollback {
    tail_segment: u64,
    tail_offset: u64,
    planned_index: u64,
    planned_term: u64,
    planned_hard_state: HardState,
    planned_log: LogIndex,
    planned_summaries: Vec<WalSegmentSummary>,
}

struct Inflight {
    seq: u64,
    through_batch: u64,
    steps: VecDeque<Step>,
    next_op: u64,
    /// The action issued and not yet answered.
    pending: Option<(CompletionId, &'static str)>,
    /// An earlier step of this group commit already wrote to or created a file: the commit can no longer be given back.
    touched: bool,
    rollback: Rollback,
    frames: Vec<CertifiedFrame>,
    after: Certified,
    after_index: LogIndex,
    after_summaries: Vec<WalSegmentSummary>,
}

fn empty_summary(segment: u64, pred_index: u64, pred_term: u64) -> WalSegmentSummary {
    WalSegmentSummary {
        segment,
        certified_len: 0,
        certified_frontier_offset: 0,
        certified_frontier_ordinal: 0,
        certified_frontier_checksum: 0,
        has_frames: false,
        has_entries: false,
        first_index: 0,
        first_term: 0,
        last_index: pred_index,
        last_term: pred_term,
        predecessor_index: pred_index,
        predecessor_term: pred_term,
        truncations: Vec::new(),
    }
}

/// The WAL core of one group and file generation.
pub struct WalCore {
    config: CoreConfig,
    group: u64,
    generation: u64,
    unit: u32,
    base_index: u64,
    base_term: u64,
    certified: Certified,
    certified_index: LogIndex,
    certified_summaries: Vec<WalSegmentSummary>,
    /// Where the next frame is placed, and the last entry placed, counting every batch started.
    tail_segment: u64,
    tail_offset: u64,
    planned_index: u64,
    planned_term: u64,
    planned_hard_state: HardState,
    planned_log: LogIndex,
    planned_summaries: Vec<WalSegmentSummary>,
    /// The last index and highest commit accepted by `append`/`truncate_and_append`, counting what is queued.
    queued_index: u64,
    queued_commit: u64,
    queue: VecDeque<Queued>,
    inflight: Option<Inflight>,
    next_batch: u64,
    next_seq: u64,
    status: Status,
    dropped: u64,
}

impl WalCore {
    /// A core that continues a WAL whose proven prefix is `proven` (from [`super::create`] or [`super::open`]).
    /// When `proven` already contains certified entries and full historical lookups are needed, prefer
    /// [`WalCore::from_recovered`].
    pub fn new(config: CoreConfig, proven: &Proven) -> WalCore {
        let index = LogIndex::empty(proven.last_index, proven.last_term);
        WalCore::with_index(config, proven, index, Vec::new())
    }

    /// A core seeded with the full recovered [`LogIndex`] and per-segment summaries from [`super::open`] or
    /// [`super::recover_with_retained`].
    pub fn from_recovered(config: CoreConfig, recovered: &Recovered) -> WalCore {
        WalCore::with_index(
            config,
            &recovered.proven,
            recovered.index.clone(),
            recovered.segment_summaries.clone(),
        )
    }

    /// A core seeded with an explicit [`LogIndex`] and per-segment summaries of the live WAL generation.
    pub fn with_index(
        config: CoreConfig,
        proven: &Proven,
        index: LogIndex,
        summaries: Vec<WalSegmentSummary>,
    ) -> WalCore {
        let locator = match &proven.last {
            Some(frame) => frame.locator,
            None => Locator {
                group: proven.group,
                generation: proven.generation,
                segment: 0,
                offset: 0,
                index: proven.base_index,
                term: proven.base_term,
            },
        };
        WalCore {
            config,
            group: proven.group,
            generation: proven.generation,
            unit: proven.unit,
            base_index: proven.base_index,
            base_term: proven.base_term,
            certified: Certified {
                seq: proven.seq,
                locator,
                frames: proven.frames,
                last_index: proven.last_index,
                hard_state: proven.hard_state,
            },
            certified_index: index.clone(),
            certified_summaries: summaries.clone(),
            tail_segment: proven.tail_segment,
            tail_offset: proven.tail_offset,
            planned_index: proven.last_index,
            planned_term: proven.last_term,
            planned_hard_state: proven.hard_state,
            planned_log: index,
            planned_summaries: summaries,
            queued_index: proven.last_index,
            queued_commit: proven.hard_state.commit,
            queue: VecDeque::new(),
            inflight: None,
            next_batch: 1,
            next_seq: 1,
            status: Status::Ready,
            dropped: 0,
        }
    }

    /// Switches an idle core to a newly created live WAL generation after a PR-7 retained-tail cut, preserving the
    /// clamped retained [`LogIndex`] and resetting the live WAL's per-segment summaries.
    pub fn reinstall_after_cut(&mut self, proven: &Proven, retained_index: LogIndex) {
        debug_assert!(
            self.is_idle(),
            "reinstall_after_cut requires an idle WAL core"
        );
        let locator = match &proven.last {
            Some(frame) => frame.locator,
            None => Locator {
                group: proven.group,
                generation: proven.generation,
                segment: 0,
                offset: 0,
                index: proven.base_index,
                term: proven.base_term,
            },
        };
        self.group = proven.group;
        self.generation = proven.generation;
        self.unit = proven.unit;
        self.base_index = proven.base_index;
        self.base_term = proven.base_term;
        self.certified = Certified {
            seq: proven.seq,
            locator,
            frames: proven.frames,
            last_index: proven.last_index,
            hard_state: proven.hard_state,
        };
        self.certified_index = retained_index.clone();
        self.certified_summaries = Vec::new();
        self.tail_segment = proven.tail_segment;
        self.tail_offset = proven.tail_offset;
        self.planned_index = proven.last_index;
        self.planned_term = proven.last_term;
        self.planned_hard_state = proven.hard_state;
        self.planned_log = retained_index;
        self.planned_summaries = Vec::new();
        self.queued_index = proven.last_index;
        self.queued_commit = proven.hard_state.commit;
    }

    /// Queues a batch of frames. Returns its number and the actions to execute (empty when another batch is in
    /// flight: the batch is then certified by a later frontier). Entries must continue the log: the first is one past
    /// the last appended index (the snapshot base for a new WAL).
    pub fn append(&mut self, inputs: Vec<Input>) -> Result<(u64, Actions), AppendError> {
        if let Status::Latched(latch) = &self.status {
            return Err(AppendError::Latched(latch.clone()));
        }
        if inputs.is_empty() {
            return Err(AppendError::EmptyBatch);
        }
        if self.certified.seq >= u64::MAX - 1 {
            return Err(AppendError::SequenceExhausted);
        }
        let mut last = self.queued_index;
        let mut new_commit = self.queued_commit;
        for input in &inputs {
            match input {
                Input::Entry { index, payload, .. } => {
                    if payload.len() > MAX_PAYLOAD as usize {
                        return Err(AppendError::TooLarge {
                            length: payload.len(),
                        });
                    }
                    if *index == u64::MAX || last == u64::MAX {
                        return Err(AppendError::IndexExhausted);
                    }
                    let expected = last + 1;
                    if *index != expected {
                        return Err(AppendError::OutOfOrder {
                            expected,
                            got: *index,
                        });
                    }
                    last = *index;
                }
                Input::HardState(hs) => {
                    new_commit = new_commit.max(hs.commit);
                }
            }
        }
        self.queued_index = last;
        self.queued_commit = new_commit;
        let batch = self.next_batch;
        self.next_batch += 1;
        let ops = inputs
            .into_iter()
            .map(|input| match input {
                Input::Entry {
                    index,
                    term,
                    payload,
                } => Op::Entry {
                    index,
                    term,
                    payload,
                },
                Input::HardState(hs) => Op::HardState(hs),
            })
            .collect();
        self.queue.push_back(Queued { batch, ops });
        let mut out = Actions::default();
        self.start(&mut out);
        Ok((batch, out))
    }

    /// Durably truncates the uncommitted suffix starting at `from` and appends replacement `inputs` as one atomic
    /// group commit (a `Kind::Truncate { from_index: from }` frame followed by `inputs`, covered by one frontier).
    /// Refuses with [`AppendError::TruncatesCommitted`] if `from` is `0`, at or below the certified/queued commit
    /// index, or below the available log anchor.
    pub fn truncate_and_append(
        &mut self,
        from: u64,
        inputs: Vec<Input>,
    ) -> Result<(u64, Actions), AppendError> {
        if let Status::Latched(latch) = &self.status {
            return Err(AppendError::Latched(latch.clone()));
        }
        if self.certified.seq >= u64::MAX - 1 {
            return Err(AppendError::SequenceExhausted);
        }
        let commit = self.certified.hard_state.commit.max(self.queued_commit);
        let floor = commit.max(self.certified_index.anchor().0);
        if from == 0 || from <= floor {
            return Err(AppendError::TruncatesCommitted {
                from,
                commit: floor,
            });
        }
        if from > self.queued_index.saturating_add(1) {
            return Err(AppendError::OutOfOrder {
                expected: self.queued_index.saturating_add(1),
                got: from,
            });
        }
        let mut last = from - 1;
        let mut new_commit = self.queued_commit;
        for input in &inputs {
            match input {
                Input::Entry { index, payload, .. } => {
                    if payload.len() > MAX_PAYLOAD as usize {
                        return Err(AppendError::TooLarge {
                            length: payload.len(),
                        });
                    }
                    if *index == u64::MAX || last == u64::MAX {
                        return Err(AppendError::IndexExhausted);
                    }
                    let expected = last + 1;
                    if *index != expected {
                        return Err(AppendError::OutOfOrder {
                            expected,
                            got: *index,
                        });
                    }
                    last = *index;
                }
                Input::HardState(hs) => {
                    new_commit = new_commit.max(hs.commit);
                }
            }
        }
        self.queued_index = last;
        self.queued_commit = new_commit;
        let batch = self.next_batch;
        self.next_batch += 1;
        let mut ops = Vec::with_capacity(1 + inputs.len());
        ops.push(Op::Truncate { from_index: from });
        for input in inputs {
            ops.push(match input {
                Input::Entry {
                    index,
                    term,
                    payload,
                } => Op::Entry {
                    index,
                    term,
                    payload,
                },
                Input::HardState(hs) => Op::HardState(hs),
            });
        }
        self.queue.push_back(Queued { batch, ops });
        let mut out = Actions::default();
        self.start(&mut out);
        Ok((batch, out))
    }

    /// Takes the completion of an action. Anything but the answer to the action in flight, from this incarnation,
    /// group and generation, is dropped.
    pub fn on_completion(&mut self, completion: Completion<IoResult>) -> Actions {
        let mut out = Actions::default();
        let expected = match (&self.status, &self.inflight) {
            (Status::Ready, Some(inflight)) => inflight.pending,
            _ => None,
        };
        let Some((id, op)) = expected else {
            self.dropped += 1;
            return out;
        };
        let ours = id == completion.id
            && id.incarnation == self.config.incarnation
            && id.group == self.group
            && id.generation == self.generation;
        if !ours {
            self.dropped += 1;
            return out;
        }
        if let Some(inflight) = self.inflight.as_mut() {
            inflight.pending = None;
        }
        if let Err(error) = completion.result {
            // The create of a new segment was refused for want of a resource before any step of this group commit
            // wrote to or created a file: the driver reports `Exhausted` for a create only (its later steps report an
            // unknown outcome as a failed sync), so no byte reached any file. The group commit is given back whole
            // (ruling R-39); anything else (including a rotation after a write to an earlier segment, or a second
            // rotation in the same group commit) latches (R-14).
            let clean = op == "rotate"
                && error == DiskError::Exhausted
                && self
                    .inflight
                    .as_ref()
                    .is_some_and(|inflight| !inflight.touched);
            if clean {
                self.give_back();
                out.events.push(WalEvent::Refused);
                return out;
            }
            let latch = Latch { op, error };
            self.status = Status::Latched(latch.clone());
            self.inflight = None;
            self.queue.clear();
            out.events.push(WalEvent::Latched(latch));
            return out;
        }
        if let Some(inflight) = self.inflight.as_mut() {
            inflight.touched = true;
        }
        self.advance(&mut out);
        out
    }

    /// Gives back every batch that was not certified (ruling R-39): the group commit in flight and the queue behind it
    /// are dropped, and the plan of the log returns to where it stood before them.
    fn give_back(&mut self) {
        if let Some(inflight) = self.inflight.take() {
            let back = inflight.rollback;
            self.tail_segment = back.tail_segment;
            self.tail_offset = back.tail_offset;
            self.planned_index = back.planned_index;
            self.planned_term = back.planned_term;
            self.planned_hard_state = back.planned_hard_state;
            self.planned_log = back.planned_log;
            self.planned_summaries = back.planned_summaries;
        }
        self.queue.clear();
        self.queued_index = self.certified.last_index;
        self.queued_commit = self.certified.hard_state.commit;
    }

    /// The last frame certified: the locator of the last frame (entry or hard state) a frontier sync covered. For a
    /// log with no certified frame, the position of the first frame to come, with the snapshot base's index and term.
    pub fn certified_upto(&self) -> Locator {
        self.certified.locator
    }

    /// The hard state certified with it.
    pub fn certified_hard_state(&self) -> HardState {
        self.certified.hard_state
    }

    /// The index of the last certified entry (the snapshot base if none).
    pub fn certified_last_index(&self) -> u64 {
        self.certified.last_index
    }

    /// The in-memory canonical [`LogIndex`] covering the certified log (retained read-only segments + live WAL).
    pub fn log_index(&self) -> &LogIndex {
        &self.certified_index
    }

    /// Per-segment certified summaries of the current live WAL generation (used by PR-7 cuts without rescanning).
    pub fn segment_summaries(&self) -> &[WalSegmentSummary] {
        &self.certified_summaries
    }

    /// Frame alignment unit of this WAL generation.
    pub fn unit(&self) -> u32 {
        self.unit
    }

    /// Whether no frame is certified.
    pub fn is_empty(&self) -> bool {
        self.certified.frames == 0
    }

    /// Whether nothing is queued or in flight: every frame handed to the core is certified (or the core latched).
    pub fn is_idle(&self) -> bool {
        self.inflight.is_none() && self.queue.is_empty()
    }

    pub fn status(&self) -> Status {
        self.status.clone()
    }

    /// How many completions were dropped (stale, duplicate or unexpected).
    pub fn dropped_completions(&self) -> u64 {
        self.dropped
    }

    pub fn incarnation(&self) -> u64 {
        self.config.incarnation
    }

    /// The group commit that begins when the queue holds something and nothing is in flight.
    fn start(&mut self, out: &mut Actions) {
        if self.inflight.is_some() || self.queue.is_empty() || !matches!(self.status, Status::Ready)
        {
            return;
        }
        let mut ops = Vec::new();
        let mut through_batch = 0;
        while let Some(queued) = self.queue.pop_front() {
            through_batch = queued.batch;
            ops.extend(queued.ops);
        }

        let unit = self.unit;
        let mut steps: VecDeque<Step> = VecDeque::new();
        let mut frames = Vec::new();
        let mut physical_frames = 0u64;
        let mut last_frame_locator: Option<Locator> = None;
        let (mut segment, mut offset) = (self.tail_segment, self.tail_offset);
        let (mut index, mut term) = (self.planned_index, self.planned_term);
        let mut hard_state = self.planned_hard_state;
        let mut planned_log = self.planned_log.clone();
        let mut planned_summaries = self.planned_summaries.clone();
        // The frames of the segment being filled: (segment, first offset, bytes).
        let mut piece: Option<(u64, u64, Vec<u8>)> = None;
        let mut last: Option<SlotFrame> = None;
        let flush = |piece: &mut Option<(u64, u64, Vec<u8>)>, steps: &mut VecDeque<Step>| {
            if let Some((segment, offset, bytes)) = piece.take() {
                steps.push_back(Step::Write {
                    segment,
                    offset,
                    bytes,
                });
                steps.push_back(Step::Sync(segment));
            }
        };

        for op in ops {
            let (kind, frame_index, frame_term, payload, truncate_from) = match op {
                Op::Entry {
                    index: i,
                    term: t,
                    payload,
                } => {
                    index = i;
                    term = t;
                    (Kind::Entry, i, t, payload, None)
                }
                Op::HardState(hs) => {
                    hard_state = hs;
                    (Kind::HardState, index, term, hs.encode().to_vec(), None)
                }
                Op::Truncate { from_index } => {
                    let keep_through = from_index - 1;
                    planned_log
                        .truncate(from_index)
                        .expect("validated truncate_and_append from_index");
                    let keep_term = planned_log.term_at(keep_through).unwrap_or(self.base_term);
                    index = keep_through;
                    term = keep_term;
                    (
                        Kind::Truncate,
                        keep_through,
                        keep_term,
                        encode_truncate(from_index).to_vec(),
                        Some(from_index),
                    )
                }
            };
            let length = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            let size = frame_len(length, unit);
            if offset > 0 && offset + size > self.config.segment_bytes {
                flush(&mut piece, &mut steps);
                segment += 1;
                offset = 0;
                steps.push_back(Step::Rotate(segment));
            }
            // Ensure `planned_summaries` has an entry for `segment` seeded with the log state right before its first
            // frame (for an Entry, that is the state before this entry; for Truncate, the state before this truncate).
            if planned_summaries
                .last()
                .is_none_or(|s| s.segment != segment)
            {
                let (pred_idx, pred_term) = match kind {
                    Kind::Entry => (
                        planned_log.last_index(),
                        planned_log
                            .term_at(planned_log.last_index())
                            .unwrap_or(self.base_term),
                    ),
                    Kind::HardState | Kind::Truncate => {
                        // For Truncate, planned_log was already truncated above, so pull the predecessor from the
                        // previous segment summary if present or fall back to (self.planned_index, self.planned_term).
                        if let Some(prev) = planned_summaries.last() {
                            (prev.last_index, prev.last_term)
                        } else {
                            (self.planned_index, self.planned_term)
                        }
                    }
                };
                planned_summaries.push(empty_summary(segment, pred_idx, pred_term));
            }
            let position = Position {
                group: self.group,
                generation: self.generation,
                segment,
                offset,
            };
            // `append` bounded every payload, a hard state is three words, and a truncate is one word.
            let ordinal = self.certified.frames + physical_frames;
            let bytes = encode(
                position,
                kind,
                frame_index,
                frame_term,
                ordinal,
                &payload,
                unit,
            )
            .expect("a bounded payload, hard state, or truncate encodes");
            let checksum = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            match piece.as_mut() {
                Some((_, _, buf)) => buf.extend_from_slice(&bytes),
                None => piece = Some((segment, offset, bytes)),
            }
            let locator = Locator {
                group: self.group,
                generation: self.generation,
                segment,
                offset,
                index: frame_index,
                term: frame_term,
            };
            let summary = planned_summaries
                .last_mut()
                .expect("summary pushed for current segment");
            summary.has_frames = true;
            summary.certified_len = offset + size;
            summary.certified_frontier_offset = offset;
            summary.certified_frontier_ordinal = ordinal;
            summary.certified_frontier_checksum = checksum;
            match kind {
                Kind::Entry => {
                    planned_log
                        .push(locator)
                        .expect("validated contiguous entry");
                    if !summary.has_entries {
                        summary.has_entries = true;
                        summary.first_index = frame_index;
                        summary.first_term = frame_term;
                    }
                    summary.last_index = frame_index;
                    summary.last_term = frame_term;
                }
                Kind::Truncate => {
                    if let Some(from_index) = truncate_from {
                        summary.truncations.push(from_index);
                        // Replaced uncommitted entries coalesced into this same group commit must never be reported in
                        // `WalEvent::Certified` (D7.1-23).
                        frames.retain(|f: &CertifiedFrame| {
                            !(f.kind == Kind::Entry && f.locator.index >= from_index)
                        });
                    }
                    summary.last_index = frame_index;
                    summary.last_term = frame_term;
                }
                Kind::HardState => {}
            }
            last = Some(SlotFrame {
                segment,
                offset,
                index: frame_index,
                term: frame_term,
                checksum,
                length,
                ordinal,
            });
            last_frame_locator = Some(locator);
            physical_frames += 1;
            frames.push(CertifiedFrame { locator, kind });
            offset += size;
        }
        flush(&mut piece, &mut steps);

        let seq = self.certified.seq + 1;
        let slot = u8::from(seq % 2 == 1);
        let record = Slot {
            slot,
            seq,
            group: self.group,
            generation: self.generation,
            base_index: self.base_index,
            base_term: self.base_term,
            last,
            hard_state,
        };
        steps.push_back(Step::WriteFrontier {
            slot,
            bytes: encode_slot(&record),
        });
        steps.push_back(Step::SyncFrontier);

        let last_locator = last_frame_locator.unwrap_or(self.certified.locator);
        let count = self.certified.frames + physical_frames;
        let rollback = Rollback {
            tail_segment: self.tail_segment,
            tail_offset: self.tail_offset,
            planned_index: self.planned_index,
            planned_term: self.planned_term,
            planned_hard_state: self.planned_hard_state,
            planned_log: self.planned_log.clone(),
            planned_summaries: self.planned_summaries.clone(),
        };
        self.tail_segment = segment;
        self.tail_offset = offset;
        self.planned_index = index;
        self.planned_term = term;
        self.planned_hard_state = hard_state;
        self.planned_log = planned_log.clone();
        self.planned_summaries = planned_summaries.clone();
        let group_seq = self.next_seq;
        self.next_seq += 1;
        self.inflight = Some(Inflight {
            seq: group_seq,
            through_batch,
            steps,
            next_op: 0,
            pending: None,
            touched: false,
            rollback,
            frames,
            after: Certified {
                seq,
                locator: last_locator,
                frames: count,
                last_index: index,
                hard_state,
            },
            after_index: planned_log,
            after_summaries: planned_summaries,
        });
        self.advance(out);
    }

    /// Issues the next step of the batch in flight, or certifies the batch when none is left and starts the next.
    fn advance(&mut self, out: &mut Actions) {
        let Some(inflight) = self.inflight.as_mut() else {
            return;
        };
        let Some(step) = inflight.steps.pop_front() else {
            let done = self.inflight.take();
            if let Some(done) = done {
                self.certified = done.after;
                self.certified_index = done.after_index;
                self.certified_summaries = done.after_summaries;
                out.events.push(WalEvent::Certified {
                    through_batch: done.through_batch,
                    frames: done.frames,
                    hard_state: done.after.hard_state,
                });
            }
            self.start(out);
            return;
        };
        let id = CompletionId {
            incarnation: self.config.incarnation,
            group: self.group,
            generation: self.generation,
            seq: inflight.seq,
            op: inflight.next_op,
        };
        inflight.next_op += 1;
        let action = match step {
            Step::Rotate(segment) => Action::Rotate { id, segment },
            Step::Write {
                segment,
                offset,
                bytes,
            } => Action::Write {
                id,
                segment,
                offset,
                bytes,
            },
            Step::Sync(segment) => Action::Sync { id, segment },
            Step::WriteFrontier { slot, bytes } => Action::WriteFrontier { id, slot, bytes },
            Step::SyncFrontier => Action::SyncFrontier { id },
        };
        inflight.pending = Some((id, action.name()));
        out.actions.push(action);
    }
}
