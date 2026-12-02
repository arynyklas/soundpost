//! In-memory canonical log index (`LogIndex`): O(1) term and locator lookups over retained and live WAL segments,
//! rebuilt on open from the certified prefix (Task 2.8, rows `D7.1-23`, `D7.1-24`).
//!
//! `LogIndex` enforces strict contiguity: every entry in `first_index..=last_index` has a canonical [`Locator`], the
//! predecessor term at `first_index - 1` (`anchor`) is always preserved across compaction and cuts, replaced suffix
//! entries are immediately discarded on truncation, and holes are never admitted or served.

use std::collections::VecDeque;

use super::segment::Locator;

/// A contiguous run of log entries that share one Raft term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermRun {
    pub first_index: u64,
    pub last_index: u64,
    pub term: u64,
}

/// Why an operation on [`LogIndex`] was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogIndexError {
    /// An entry did not continue contiguously from `last_index`: holes are never admitted or served.
    Hole { expected: u64, got: u64 },
    /// A truncation or query reached at or below the anchor (`first_index - 1`).
    BelowAnchor { anchor: u64, from: u64 },
    /// A compaction or range request reached beyond `last_index`.
    BeyondTail { last: u64, to: u64 },
}

impl core::fmt::Display for LogIndexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LogIndexError::Hole { expected, got } => {
                write!(f, "log index hole: expected {expected}, got {got}")
            }
            LogIndexError::BelowAnchor { anchor, from } => {
                write!(f, "index {from} is at or below anchor {anchor}")
            }
            LogIndexError::BeyondTail { last, to } => {
                write!(f, "index {to} is beyond log tail {last}")
            }
        }
    }
}

impl std::error::Error for LogIndexError {}

/// The in-memory working set summary the synchronous `Storage` read seam needs without disk I/O (Task 2.8 amendment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkingSet {
    /// Inclusive `[first, last]` uncompacted index range currently available in memory.
    pub uncompacted_range: (u64, u64),
    /// Inclusive `[applied + 1, commit]` committed-but-unapplied range, when `commit > applied`.
    pub committed_unapplied_range: Option<(u64, u64)>,
    /// Inclusive pending-conf scan range clamped to the available log, when requested.
    pub pending_conf_range: Option<(u64, u64)>,
    /// `term(first_index - 1)` preserved in memory for Raft predecessor checks.
    pub predecessor_term: u64,
    /// Snapshot request index pinned for the storage seam, if any.
    pub snapshot_request_index: Option<u64>,
}

/// In-memory index of the canonical certified log across retained read-only WAL segments and the live WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogIndex {
    /// `first_index - 1`: the last index before the available range (0 for an uncompacted log starting at 1).
    anchor_index: u64,
    /// `term(first_index - 1)`: preserved across cuts and compaction.
    anchor_term: u64,
    /// Canonical locators for `first_index..=last_index`, strictly contiguous (`locators[i].index == first_index + i`).
    locators: VecDeque<Locator>,
    /// Run-length compressed term runs covering `first_index..=last_index`.
    runs: Vec<TermRun>,
}

impl LogIndex {
    /// An empty index starting after `(base_index, base_term)`: `first_index = base_index + 1`,
    /// `last_index = base_index`, `term_at(base_index) = Some(base_term)`.
    pub fn empty(base_index: u64, base_term: u64) -> LogIndex {
        LogIndex {
            anchor_index: base_index,
            anchor_term: base_term,
            locators: VecDeque::new(),
            runs: Vec::new(),
        }
    }

    /// The first entry index available (`anchor_index + 1`).
    pub fn first_index(&self) -> u64 {
        self.anchor_index.saturating_add(1)
    }

    /// The last entry index available (`anchor_index` when empty).
    pub fn last_index(&self) -> u64 {
        self.anchor_index + self.locators.len() as u64
    }

    /// `(first_index - 1, term(first_index - 1))`.
    pub fn anchor(&self) -> (u64, u64) {
        (self.anchor_index, self.anchor_term)
    }

    /// Number of live canonical entries indexed (replaced entries are never counted).
    pub fn len(&self) -> usize {
        self.locators.len()
    }

    /// Whether no entries are currently indexed above the anchor.
    pub fn is_empty(&self) -> bool {
        self.locators.is_empty()
    }

    /// The term of `index` in O(1), from memory without I/O. Answers for `first_index - 1..=last_index` (including
    /// the preserved predecessor term at `first_index - 1`); `None` for any compacted or out-of-range index.
    pub fn term_at(&self, index: u64) -> Option<u64> {
        if index == self.anchor_index {
            return Some(self.anchor_term);
        }
        let offset = index.checked_sub(self.first_index())?;
        let slot = usize::try_from(offset).ok()?;
        self.locators.get(slot).map(|loc| loc.term)
    }

    /// The canonical [`Locator`] of entry `index` in O(1), from memory without I/O. Answers for
    /// `first_index..=last_index`; `None` for `<= first_index - 1` or `> last_index`.
    pub fn locator_of(&self, index: u64) -> Option<Locator> {
        let offset = index.checked_sub(self.first_index())?;
        let slot = usize::try_from(offset).ok()?;
        self.locators.get(slot).copied()
    }

    /// The run-length compressed term runs covering `first_index..=last_index`.
    pub fn term_runs(&self) -> &[TermRun] {
        &self.runs
    }

    /// Appends a canonical entry locator at `last_index + 1`. Refuses any gap (`LogIndexError::Hole`).
    pub fn push(&mut self, locator: Locator) -> Result<(), LogIndexError> {
        let expected = self
            .last_index()
            .checked_add(1)
            .ok_or(LogIndexError::Hole {
                expected: u64::MAX,
                got: locator.index,
            })?;
        if locator.index != expected {
            return Err(LogIndexError::Hole {
                expected,
                got: locator.index,
            });
        }
        self.locators.push_back(locator);
        match self.runs.last_mut() {
            Some(run) if run.term == locator.term => {
                run.last_index = locator.index;
            }
            _ => {
                self.runs.push(TermRun {
                    first_index: locator.index,
                    last_index: locator.index,
                    term: locator.term,
                });
            }
        }
        Ok(())
    }

    /// Logically truncates all entries at index `>= from_index` (suffix replacement). Refuses truncating at or below
    /// the anchor (`first_index - 1`) or creating a hole beyond `last_index + 1`.
    pub fn truncate(&mut self, from_index: u64) -> Result<(), LogIndexError> {
        if from_index <= self.anchor_index {
            return Err(LogIndexError::BelowAnchor {
                anchor: self.anchor_index,
                from: from_index,
            });
        }
        let last = self.last_index();
        if from_index > last.saturating_add(1) {
            return Err(LogIndexError::Hole {
                expected: last.saturating_add(1),
                got: from_index,
            });
        }
        if from_index > last {
            return Ok(());
        }
        let keep = usize::try_from(from_index - self.first_index()).unwrap_or(0);
        self.locators.truncate(keep);
        while let Some(run) = self.runs.last_mut() {
            if run.first_index >= from_index {
                self.runs.pop();
            } else if run.last_index >= from_index {
                run.last_index = from_index - 1;
                break;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Advances `first_index` forward to `new_first_index` (retention clamping / compaction), preserving
    /// `term(new_first_index - 1)` as the new anchor term. Refuses advancing past `last_index + 1`.
    pub fn compact_to(&mut self, new_first_index: u64) -> Result<(), LogIndexError> {
        let cur_first = self.first_index();
        if new_first_index <= cur_first {
            return Ok(());
        }
        let last = self.last_index();
        if new_first_index > last.saturating_add(1) {
            return Err(LogIndexError::BeyondTail {
                last,
                to: new_first_index,
            });
        }
        let new_anchor = new_first_index - 1;
        let new_anchor_term = self.term_at(new_anchor).ok_or(LogIndexError::BeyondTail {
            last,
            to: new_first_index,
        })?;
        let drop_count = usize::try_from(new_first_index - cur_first).unwrap_or(0);
        for _ in 0..drop_count {
            self.locators.pop_front();
        }
        self.anchor_index = new_anchor;
        self.anchor_term = new_anchor_term;
        // Trim term runs from the front.
        let mut first_live = 0usize;
        while first_live < self.runs.len() && self.runs[first_live].last_index < new_first_index {
            first_live += 1;
        }
        if first_live > 0 {
            self.runs.drain(..first_live);
        }
        if let Some(front) = self.runs.first_mut()
            && front.first_index < new_first_index
        {
            front.first_index = new_first_index;
        }
        Ok(())
    }

    /// Returns canonical locators for `after + 1..=upto` in strictly ascending index order. Refuses if any requested
    /// index is compacted (`< first_index`) or beyond `last_index`.
    pub fn locators_in(&self, after: u64, upto: u64) -> Result<Vec<Locator>, LogIndexError> {
        if upto <= after {
            return Ok(Vec::new());
        }
        let start = after.saturating_add(1);
        if start < self.first_index() {
            return Err(LogIndexError::BelowAnchor {
                anchor: self.anchor_index,
                from: start,
            });
        }
        if upto > self.last_index() {
            return Err(LogIndexError::BeyondTail {
                last: self.last_index(),
                to: upto,
            });
        }
        let mut out = Vec::with_capacity(usize::try_from(upto - after).unwrap_or(0));
        for idx in start..=upto {
            if let Some(loc) = self.locator_of(idx) {
                out.push(loc);
            }
        }
        Ok(out)
    }

    /// Returns the pinned in-memory working set summary for synchronous `Storage` calls (Task 2.8 amendment).
    pub fn pinned_working_set(
        &self,
        commit: u64,
        applied: u64,
        pending_conf_from: Option<u64>,
        snapshot_request_index: Option<u64>,
    ) -> WorkingSet {
        let first = self.first_index();
        let last = self.last_index();
        let committed_unapplied_range = if commit > applied && last >= applied.saturating_add(1) {
            let lo = applied.saturating_add(1).max(first);
            let hi = commit.min(last);
            (lo <= hi).then_some((lo, hi))
        } else {
            None
        };
        let pending_conf_range = pending_conf_from.and_then(|from| {
            let lo = from.max(first);
            (lo <= last).then_some((lo, last))
        });
        WorkingSet {
            uncompacted_range: (first, last),
            committed_unapplied_range,
            pending_conf_range,
            predecessor_term: self.anchor_term,
            snapshot_request_index,
        }
    }
}
