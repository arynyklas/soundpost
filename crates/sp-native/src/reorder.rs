// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Deterministic timestamp reorder buffer for sanitized native events (`C10-3`, `O80-1`).
//!
//! Orders buffered events strictly by `(time_ns, cpu, sequence)`, enforces a fixed bounded
//! capacity, rejects late events at or before the committed watermark, and advances ONLY on
//! explicit drained-prefix proofs (never inferred from sample timestamps).

use core::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::types::{NativeError, SanitizedEvent};

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReorderEntry(SanitizedEvent);

impl ReorderEntry {
    fn key(&self) -> (u64, u32, u64) {
        (self.0.time_ns, self.0.cpu, self.0.sequence)
    }
}

impl Ord for ReorderEntry {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for ReorderEntry {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded, deterministic timestamp reorder buffer.
#[derive(Debug)]
pub struct ReorderBuffer {
    heap: BinaryHeap<Reverse<ReorderEntry>>,
    max_events: usize,
    reorder_window_ns: u64,
    watermark_ns: u64,
    have_watermark: bool,
    peak_events: usize,
}

impl ReorderBuffer {
    pub fn new(max_events: usize, reorder_window_ns: u64) -> Result<Self, NativeError> {
        if max_events == 0 {
            return Err(NativeError::ResourceBudget);
        }
        Ok(Self {
            heap: BinaryHeap::with_capacity(max_events.min(4096)),
            max_events,
            reorder_window_ns,
            watermark_ns: 0,
            have_watermark: false,
            peak_events: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    pub fn peak_events(&self) -> usize {
        self.peak_events
    }

    pub fn watermark_ns(&self) -> Option<u64> {
        self.have_watermark.then_some(self.watermark_ns)
    }

    /// Pushes one validated [`SanitizedEvent`] into the bounded reorder heap.
    /// Rejects late events (`time_ns <= watermark_ns`) with [`NativeError::CorrelationLate`]
    /// and over-capacity inserts with [`NativeError::ResourceBudget`].
    pub fn push(&mut self, event: SanitizedEvent) -> Result<(), NativeError> {
        event.validate()?;
        if self.have_watermark && event.time_ns <= self.watermark_ns {
            return Err(NativeError::CorrelationLate);
        }
        if self.heap.len() >= self.max_events {
            return Err(NativeError::ResourceBudget);
        }
        self.heap.push(Reverse(ReorderEntry(event)));
        if self.heap.len() > self.peak_events {
            self.peak_events = self.heap.len();
        }
        Ok(())
    }

    /// Drains all events up to `min_proved_through_ns - reorder_window_ns` in deterministic
    /// `(time_ns, cpu, sequence)` order.
    pub fn drain_proved(
        &mut self,
        min_proved_through_ns: u64,
    ) -> Result<Vec<SanitizedEvent>, NativeError> {
        let Some(safe) = min_proved_through_ns.checked_sub(self.reorder_window_ns) else {
            return Ok(Vec::new());
        };
        if self.have_watermark && safe < self.watermark_ns {
            return Err(NativeError::Invalid);
        }
        Ok(self.drain_through(safe))
    }

    /// Drains all remaining events through `final_through_ns` for a quiescent stopped stream.
    pub fn drain_final(
        &mut self,
        final_through_ns: u64,
    ) -> Result<Vec<SanitizedEvent>, NativeError> {
        if self.have_watermark && final_through_ns < self.watermark_ns {
            return Err(NativeError::Invalid);
        }
        let out = self.drain_through(final_through_ns);
        if !self.heap.is_empty() {
            return Err(NativeError::Invalid);
        }
        Ok(out)
    }

    fn drain_through(&mut self, through_ns: u64) -> Vec<SanitizedEvent> {
        let mut out = Vec::new();
        while let Some(Reverse(top)) = self.heap.peek() {
            if top.0.time_ns > through_ns {
                break;
            }
            let Reverse(ReorderEntry(ev)) = self.heap.pop().expect("peeked entry exists");
            out.push(ev);
        }
        self.watermark_ns = through_ns;
        self.have_watermark = true;
        out
    }

    pub fn clear(&mut self) {
        self.heap.clear();
    }
}
