//! Strict PR-2 Ready certification queue (Global Constraint 1, Task 2.11).
//!
//! Every `Ready` that persists entries, a snapshot, a hard-state delta, or has `must_sync == true`
//! holds **all** of its outgoing messages (`messages` AND `persisted_messages`, for leader and
//! follower identically) until `Event::Persisted` certifies that `Ready` number. Because
//! `SeamedNode::on_persist_ready` is cumulative, any subsequent no-write `Ready` that arrives while
//! an earlier write `Ready` is still uncertified is also queued behind it so `on_persist_ready` is
//! never called ahead of the certified frontier.

use std::collections::VecDeque;

use raft::ReadState;
use raft::eraftpb::Message;

/// One `Ready` awaiting local durability certification.
#[derive(Debug)]
pub struct PendingReady {
    pub number: u64,
    /// Whether this `Ready` emitted an `Action::Persist` to the single WAL owner.
    pub needs_wal: bool,
    /// All outgoing messages of this `Ready` (`messages` + `persisted_messages`), held until
    /// certified (strict PR-2, no flag).
    pub held_messages: Vec<Message>,
    /// Any `ReadState`s extracted with this `Ready`, held until certified.
    pub held_read_states: Vec<ReadState>,
    /// Highest log index written or installed by this `Ready`, if any.
    pub written_last_index: Option<u64>,
    /// ConfState from a snapshot installed by this `Ready`, if any.
    pub snapshot_index: Option<u64>,
}

/// Result of certifying all pending `Ready`s up through a completed WAL persist.
#[derive(Debug)]
pub struct CertifiedBatch {
    /// Highest `Ready` number now certified (passed to `SeamedNode::on_persist_ready`).
    pub notify_number: u64,
    /// Released outgoing messages, in exact Ready extraction order.
    pub messages: Vec<Message>,
    /// Released `ReadState`s, in exact Ready extraction order.
    pub read_states: Vec<ReadState>,
    /// Updated certified last log index after this batch.
    pub certified_last_index: u64,
    /// Snapshot index installed by this batch, if any.
    pub installed_snapshot_index: Option<u64>,
}

/// Ordered queue of uncertified `Ready`s.
#[derive(Debug)]
pub struct ReadyQueue {
    pending: VecDeque<PendingReady>,
    certified_ready: u64,
    certified_last_index: u64,
    held_messages: usize,
}

impl ReadyQueue {
    pub fn new(initial_certified_index: u64) -> ReadyQueue {
        ReadyQueue {
            pending: VecDeque::new(),
            certified_ready: 0,
            certified_last_index: initial_certified_index,
            held_messages: 0,
        }
    }

    pub fn certified_ready(&self) -> u64 {
        self.certified_ready
    }

    pub fn certified_last_index(&self) -> u64 {
        self.certified_last_index
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn held_message_count(&self) -> usize {
        self.held_messages
    }

    /// Enqueues an uncertified `Ready`.
    pub fn push(&mut self, item: PendingReady) {
        debug_assert!(
            self.pending
                .back()
                .is_none_or(|last| item.number > last.number),
            "Ready numbers must be strictly increasing"
        );
        self.held_messages = self.held_messages.saturating_add(item.held_messages.len());
        self.pending.push_back(item);
    }

    /// Marks an immediate no-write `Ready` certified when nothing is pending ahead of it.
    pub fn note_immediate_ready(&mut self, number: u64) {
        debug_assert!(self.pending.is_empty());
        if number > self.certified_ready {
            self.certified_ready = number;
        }
    }

    /// Certifies every pending `Ready` with `p.number <= number` (cumulative WAL certification)
    /// plus any immediately following `needs_wal == false` Readys that were only waiting behind it.
    /// Returns `None` if `number` is already certified, unknown, or out of bounds.
    pub fn complete_upto(&mut self, number: u64) -> Option<CertifiedBatch> {
        if number <= self.certified_ready {
            return None;
        }
        let matches_pending = self.pending.iter().any(|p| p.number == number);
        if !matches_pending {
            return None;
        }
        let mut notify_number = self.certified_ready;
        let mut messages = Vec::new();
        let mut read_states = Vec::new();
        let mut installed_snapshot_index = None;

        while let Some(front) = self.pending.front() {
            if front.number <= number || !front.needs_wal {
                let item = self.pending.pop_front().expect("front");
                self.held_messages = self.held_messages.saturating_sub(item.held_messages.len());
                notify_number = notify_number.max(item.number);
                // Apply snapshot reset BEFORE trailing entries (audit finding F10): a snapshot
                // replaces the log up to `snap_idx` (even if stale uncommitted entries existed
                // above `snap_idx`), and any entries after the snapshot advance the frontier.
                if let Some(snap_idx) = item.snapshot_index {
                    installed_snapshot_index = Some(snap_idx);
                    self.certified_last_index = snap_idx;
                }
                if let Some(last) = item.written_last_index {
                    self.certified_last_index = last;
                }
                messages.extend(item.held_messages);
                read_states.extend(item.held_read_states);
            } else {
                break;
            }
        }
        self.certified_ready = notify_number;
        Some(CertifiedBatch {
            notify_number,
            messages,
            read_states,
            certified_last_index: self.certified_last_index,
            installed_snapshot_index,
        })
    }

    /// Discards all pending Readys and their held messages on core latch so nothing leaks.
    pub fn discard_all(&mut self) {
        self.pending.clear();
        self.held_messages = 0;
    }
}
