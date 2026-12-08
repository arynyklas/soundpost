// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Per-session native CPU/off-CPU correlator (`C10-3`, `O38-1`, `O39-1`, `O52-1`, `O80-1`).
//!
//! - Single-owner, session-bound state keyed on `(boot_id, pid_namespace, tgid, tid, process_start_ns, generation)`.
//! - Closes ONLY evidence-complete intervals using explicit drained-prefix proofs (never inferred
//!   from event timestamps).
//! - Distinguishes `sampled_on_cpu` (`native_samples`), `blocked` (`nanoseconds`), `runnable_delay`
//!   (`nanoseconds`), `unknown_split` (`nanoseconds`), and `censored` (`nanoseconds`).
//! - Missing `switch_out -> switch_in` produces a **per-task** non-additive coverage correction
//!   ONLY (`O38-1`), leaving every other task's retained state intact.
//! - Loss, clock, identity, topology, or capacity evidence invalidates the **whole domain** with a
//!   non-additive domain-wide coverage replacement (`task: None`).

use core::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use crate::budget::{
    CORRELATION_BASE_BYTES, CORRELATION_CPU_BYTES, CORRELATION_MAX_CPUS, CORRELATION_SLOT_BYTES,
    CaptureConfig, DEFAULT_REORDER_WINDOW_NS, correlator_slot_capacity,
};
use crate::types::{
    CallchainEntry, Interval, IntervalKind, Measure, NativeClockDomain, NativeError, Reason,
    SanitizedEvent, SanitizedPayload, TaskKey, Unit,
};

/// Maximum staleness of whole-target identity check on the scheduler source: 10 ms (`O39-1`, `O80-1`).
pub const SCHEDULER_IDENTITY_RECHECK_NS: u64 = 10_000_000;

/// Maximum staleness of identity recheck on the CPU stream and capture loop: 100 ms (`O39-1`, `O80-1`).
pub const CPU_IDENTITY_RECHECK_NS: u64 = 100_000_000;

/// Minimum cadence between scheduler drained-prefix progress proofs: 10 ms (`O80-1`).
pub const SCHEDULER_PROGRESS_INTERVAL_NS: u64 = 10_000_000;

/// Reorder margin subtracted from drained-prefix proofs before draining: 100 ms (`O80-1`).
pub const REORDER_WINDOW_NS: u64 = DEFAULT_REORDER_WINDOW_NS;

/// Ordering invariant pinned by unit tests (`O80-1`):
/// `0 < SCHEDULER_IDENTITY_RECHECK_NS == SCHEDULER_PROGRESS_INTERVAL_NS < CPU_IDENTITY_RECHECK_NS == REORDER_WINDOW_NS`.
pub const fn timing_constants_ordered() -> bool {
    SCHEDULER_IDENTITY_RECHECK_NS > 0
        && SCHEDULER_PROGRESS_INTERVAL_NS > 0
        && SCHEDULER_IDENTITY_RECHECK_NS <= CPU_IDENTITY_RECHECK_NS
        && SCHEDULER_PROGRESS_INTERVAL_NS < REORDER_WINDOW_NS
        && CPU_IDENTITY_RECHECK_NS == REORDER_WINDOW_NS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CorrelationProcess {
    namespace: u64,
    tgid: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CorrelationProcessState {
    start_ns: u64,
    generation: u64,
    tasks: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CorrelationCpu {
    through_ns: u64,
    proved: bool,
    failed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CorrelationTaskState {
    start_ns: u64,
    wake_ns: u64,
    out: bool,
    runnable: bool,
    woken: bool,
    unknown: bool,
    chain: Vec<CallchainEntry>,
    missing: Option<Reason>,
}

/// Wrapper implementing deterministic min-heap order `(time_ns, cpu, sequence)`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OrderedEvent(SanitizedEvent);

impl OrderedEvent {
    fn sort_key(&self) -> (u64, u32, u64) {
        (self.0.time_ns, self.0.cpu, self.0.sequence)
    }
}

impl Ord for OrderedEvent {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for OrderedEvent {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Fixed resource reservations and bounded cardinalities of one [`Correlator`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CorrelationStats {
    pub reserved_bytes: u64,
    pub heap_events: usize,
    pub task_states: usize,
    pub max_heap_events: usize,
    pub max_task_states: usize,
    pub peak_heap_events: usize,
    pub peak_task_states: usize,
}

/// Per-session CPU/off-CPU correlator (`C10-3`, `O38-1`, `O52-1`).
#[derive(Debug)]
pub struct Correlator {
    cfg: CaptureConfig,
    init_err: Option<NativeError>,
    configured: bool,
    closed: bool,
    domain: NativeClockDomain,
    cpus: BTreeMap<u32, CorrelationCpu>,
    tasks: BTreeMap<TaskKey, CorrelationTaskState>,
    processes: BTreeMap<CorrelationProcess, CorrelationProcessState>,
    events: BinaryHeap<Reverse<OrderedEvent>>,
    max_events: usize,
    max_tasks: usize,
    peak_heap: usize,
    peak_tasks: usize,
    reserved: u64,
    watermark_ns: u64,
    processed_ns: u64,
    latest_ns: u64,
    epoch_start_ns: u64,
    have_watermark: bool,
}

impl Correlator {
    pub fn new(cfg: CaptureConfig) -> Self {
        let init_err = cfg.validate().err();
        Self {
            cfg,
            init_err,
            configured: false,
            closed: false,
            domain: NativeClockDomain {
                host_id: String::new(),
                boot_id: String::new(),
            },
            cpus: BTreeMap::new(),
            tasks: BTreeMap::new(),
            processes: BTreeMap::new(),
            events: BinaryHeap::new(),
            max_events: 0,
            max_tasks: 0,
            peak_heap: 0,
            peak_tasks: 0,
            reserved: 0,
            watermark_ns: 0,
            processed_ns: 0,
            latest_ns: 0,
            epoch_start_ns: 0,
            have_watermark: false,
        }
    }

    fn ready(&self) -> bool {
        self.init_err.is_none() && self.configured && !self.closed
    }

    /// Binds the acquisition clock domain, the FULL online CPU topology, and the exclusive
    /// remaining memory reservation after all rings and other working sets have been charged
    /// (`O40-1`, `O52-1`).
    pub fn configure(
        &mut self,
        domain: NativeClockDomain,
        cpus: &[u32],
        remaining_bytes: u64,
    ) -> Result<(), NativeError> {
        if let Some(ref e) = self.init_err {
            return Err(e.clone());
        }
        if self.configured || !domain.valid() {
            return Err(NativeError::Invalid);
        }
        let topology = build_topology(cpus)?;
        let slots = correlator_slot_capacity(cpus.len(), remaining_bytes, self.cfg.max_memory)?;
        self.domain = domain;
        self.cpus = topology;
        self.max_events = slots;
        self.max_tasks = slots;
        self.reserved = remaining_bytes;
        self.events = BinaryHeap::with_capacity(slots);
        self.tasks.clear();
        self.processes.clear();
        self.configured = true;
        Ok(())
    }

    pub fn stats(&self) -> CorrelationStats {
        CorrelationStats {
            reserved_bytes: self.reserved,
            heap_events: self.events.len(),
            task_states: self.tasks.len(),
            max_heap_events: self.max_events,
            max_task_states: self.max_tasks,
            peak_heap_events: self.peak_heap,
            peak_task_states: self.peak_tasks,
        }
    }

    /// Validates and buffers one event. Any invalid, cross-domain, unknown-CPU, failed-CPU,
    /// late, or over-capacity event revokes historical scheduler coverage with a domain-wide
    /// non-additive correction (which the caller MUST consume even on error) and clears pending
    /// buffered events.
    pub fn consume(&mut self, event: SanitizedEvent) -> (Vec<Interval>, Result<(), NativeError>) {
        if let Some(ref e) = self.init_err {
            return (Vec::new(), Err(e.clone()));
        }
        if !self.ready() {
            return (Vec::new(), Err(NativeError::Invalid));
        }
        if let Err(err) = event.validate() {
            let out = self.invalidate(event.time_ns, Reason::RecordsLost);
            self.clear_heap();
            return (out, Err(err));
        }
        if event.domain != self.domain {
            let out = self.invalidate(self.processed_ns, Reason::ClockUncertain);
            self.clear_heap();
            return (out, Err(NativeError::CorrelationClock));
        }
        let Some(cpu_state) = self.cpus.get(&event.cpu) else {
            let out = self.invalidate(event.time_ns, Reason::RecordsLost);
            self.clear_heap();
            return (out, Err(NativeError::Invalid));
        };
        if cpu_state.failed {
            let out = self.invalidate(event.time_ns, Reason::RecordsLost);
            self.clear_heap();
            return (out, Err(NativeError::Invalid));
        }
        if let SanitizedPayload::SchedulerWakeup(ref w) = event.payload {
            let target_ok = self.cpus.get(&w.target_cpu).is_some_and(|c| !c.failed);
            if !target_ok {
                let out = self.invalidate(event.time_ns, Reason::RecordsLost);
                self.clear_heap();
                return (out, Err(NativeError::Invalid));
            }
        }
        if event.time_ns < self.epoch_start_ns
            || (self.have_watermark && event.time_ns <= self.watermark_ns)
        {
            let out = self.invalidate(event.time_ns, Reason::RecordsLost);
            self.clear_heap();
            return (out, Err(NativeError::CorrelationLate));
        }
        if self.events.len() >= self.max_events {
            let out = self.invalidate(event.time_ns, Reason::RecordsLost);
            self.clear_heap();
            return (out, Err(NativeError::ResourceBudget));
        }
        let owned = own_correlation_event(event);
        if owned.time_ns > self.latest_ns {
            self.latest_ns = owned.time_ns;
        }
        self.events.push(Reverse(OrderedEvent(owned)));
        if self.events.len() > self.peak_heap {
            self.peak_heap = self.events.len();
        }
        (Vec::new(), Ok(()))
    }

    /// Records an explicit drained-prefix proof for `cpu`. Never inferred from event timestamps.
    pub fn report_progress(&mut self, cpu: u32, through_ns: u64) -> Result<(), NativeError> {
        if !self.ready() {
            return Err(NativeError::Invalid);
        }
        let Some(state) = self.cpus.get_mut(&cpu) else {
            return Err(NativeError::Invalid);
        };
        if state.failed || (state.proved && through_ns < state.through_ns) {
            return Err(NativeError::Invalid);
        }
        state.through_ns = through_ns;
        state.proved = true;
        Ok(())
    }

    fn safe_through(&self, final_proof: bool) -> Option<u64> {
        let mut minimum: Option<u64> = None;
        for cpu in self.cpus.values() {
            if !cpu.proved || cpu.failed {
                return None;
            }
            minimum = Some(match minimum {
                Some(cur) => cur.min(cpu.through_ns),
                None => cpu.through_ns,
            });
        }
        let min_through = minimum?;
        if final_proof {
            Some(min_through)
        } else {
            min_through.checked_sub(self.cfg.reorder_window_ns)
        }
    }

    /// Drains events with `time_ns <= min(requested_ns, min_cpu_through - reorder_window_ns)`.
    /// Returns an empty vector (not an error) when some CPU has not yet proved progress beyond the
    /// reorder window.
    pub fn advance(&mut self, requested_ns: u64) -> Result<Vec<Interval>, NativeError> {
        if !self.ready() {
            return Err(NativeError::Invalid);
        }
        let Some(mut safe) = self.safe_through(false) else {
            return Ok(Vec::new());
        };
        if requested_ns < safe {
            safe = requested_ns;
        }
        if self.have_watermark && safe < self.watermark_ns {
            return Err(NativeError::Invalid);
        }
        Ok(self.drain(safe))
    }

    fn drain(&mut self, through_ns: u64) -> Vec<Interval> {
        let mut out = Vec::new();
        while let Some(Reverse(top)) = self.events.peek() {
            if top.0.time_ns > through_ns {
                break;
            }
            let Reverse(OrderedEvent(ev)) = self.events.pop().expect("peeked element exists");
            if ev.time_ns > self.processed_ns {
                self.processed_ns = ev.time_ns;
            }
            out.extend(self.apply(ev));
        }
        self.watermark_ns = through_ns;
        self.have_watermark = true;
        out
    }

    /// Starts a new acquisition epoch after CPU hotplug/topology change, revoking prior coverage
    /// with a domain-wide correction and clearing old proofs and pending state.
    pub fn change_topology(
        &mut self,
        at_ns: u64,
        cpus: &[u32],
    ) -> Result<Vec<Interval>, NativeError> {
        if !self.ready() || (self.have_watermark && at_ns < self.watermark_ns) {
            return Err(NativeError::Invalid);
        }
        let topology = build_topology(cpus)?;
        let required = (cpus.len() as u64) * CORRELATION_CPU_BYTES
            + CORRELATION_BASE_BYTES
            + ((self.max_events + self.max_tasks) as u64) * CORRELATION_SLOT_BYTES;
        if required > self.reserved {
            return Err(NativeError::ResourceBudget);
        }
        let out = self.invalidate(at_ns, Reason::RecordsLost);
        self.clear_heap();
        self.cpus = topology;
        self.epoch_start_ns = at_ns;
        Ok(out)
    }

    /// Marks `cpu` failed until an explicit [`Self::change_topology`] and emits a domain-wide
    /// coverage correction (a failed CPU is NEVER dropped from the minimum calculation).
    pub fn report_cpu_failure(
        &mut self,
        cpu: u32,
        at_ns: u64,
    ) -> Result<Vec<Interval>, NativeError> {
        if !self.ready() {
            return Err(NativeError::Invalid);
        }
        let Some(state) = self.cpus.get_mut(&cpu) else {
            return Err(NativeError::Invalid);
        };
        state.failed = true;
        let out = self.invalidate(at_ns, Reason::RecordsLost);
        self.clear_heap();
        Ok(out)
    }

    /// Revokes unproven coverage from `from_ns` (or earlier if an open wait or buffered event
    /// started before `from_ns`) through the latest observed evidence and closes the correlator.
    pub fn revoke_from(&mut self, from_ns: u64) -> Result<Vec<Interval>, NativeError> {
        if !self.ready() {
            return Err(NativeError::Invalid);
        }
        let mut start = from_ns;
        let mut end = from_ns;
        if let Some(Reverse(top)) = self.events.peek()
            && top.0.time_ns < start
        {
            start = top.0.time_ns;
        }
        for state in self.tasks.values() {
            if state.out && state.start_ns < start {
                start = state.start_ns;
            }
        }
        for at in [self.latest_ns, self.watermark_ns, self.processed_ns] {
            if at > end {
                end = at;
            }
        }
        self.tasks.clear();
        self.processes.clear();
        self.clear_heap();
        self.closed = true;
        Ok(vec![Interval {
            kind: IntervalKind::UnknownSplit,
            task: None,
            domain: self.domain.clone(),
            start_ns: start,
            end_ns: end,
            measure: Measure::new(Unit::Nanoseconds, end - start),
            reason: Some(Reason::GenerationChanged),
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: true,
        }])
    }

    /// Finalizes a quiescent stopped stream after every CPU proved progress `>= end_ns`.
    /// Drains all events through `end_ns` and emits `IntervalKind::Censored` for every still-open
    /// task in deterministic sorted `TaskKey` order (never synthesizing a switch-in).
    pub fn finalize(&mut self, end_ns: u64) -> Result<Vec<Interval>, NativeError> {
        if !self.ready() {
            return Err(NativeError::Invalid);
        }
        let Some(safe) = self.safe_through(true) else {
            return Err(NativeError::Invalid);
        };
        if safe < end_ns
            || (self.have_watermark && end_ns < self.watermark_ns)
            || (!self.events.is_empty() && self.latest_ns > end_ns)
        {
            return Err(NativeError::Invalid);
        }
        let mut out = self.drain(end_ns);
        let keys: Vec<TaskKey> = self.tasks.keys().cloned().collect();
        for key in keys {
            if let Some(state) = self.tasks.get(&key)
                && state.out
            {
                out.push(self.make_interval(
                    key,
                    state.start_ns,
                    end_ns,
                    IntervalKind::Censored,
                    Some(Reason::CoverageUnmeasured),
                    Some(state),
                ));
            }
        }
        self.tasks.clear();
        self.processes.clear();
        self.clear_heap();
        self.closed = true;
        Ok(out)
    }

    fn clear_heap(&mut self) {
        self.events.clear();
        self.latest_ns = self.processed_ns;
    }

    fn invalidate(&mut self, at_ns: u64, reason: Reason) -> Vec<Interval> {
        let mut end = at_ns;
        if self.have_watermark && self.watermark_ns > end {
            end = self.watermark_ns;
        }
        if self.processed_ns > end {
            end = self.processed_ns;
        }
        self.tasks.clear();
        self.processes.clear();
        vec![Interval {
            kind: IntervalKind::UnknownSplit,
            task: None,
            domain: self.domain.clone(),
            start_ns: 0,
            end_ns: end,
            measure: Measure::new(Unit::Nanoseconds, end),
            reason: Some(reason),
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: true,
        }]
    }

    /// Per-task non-additive coverage correction (`O38-1`): revokes coverage ONLY for `key` over
    /// `[epoch_start_ns, max(at_ns, processed_ns))`, leaving every other task untouched.
    fn unmeasured_before(&self, key: TaskKey, at_ns: u64) -> Interval {
        let end = at_ns.max(self.processed_ns);
        Interval {
            kind: IntervalKind::UnknownSplit,
            task: Some(key),
            domain: self.domain.clone(),
            start_ns: self.epoch_start_ns,
            end_ns: end,
            measure: Measure::new(Unit::Nanoseconds, end - self.epoch_start_ns),
            reason: Some(Reason::CoverageUnmeasured),
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: true,
        }
    }

    fn make_interval(
        &self,
        key: TaskKey,
        start_ns: u64,
        end_ns: u64,
        kind: IntervalKind,
        reason: Option<Reason>,
        state: Option<&CorrelationTaskState>,
    ) -> Interval {
        let (switch_out_callchain, missing_callchain) = match state {
            Some(s) => (s.chain.clone(), s.missing),
            None => (Vec::new(), None),
        };
        Interval {
            kind,
            task: Some(key),
            domain: self.domain.clone(),
            start_ns,
            end_ns,
            measure: Measure::new(Unit::Nanoseconds, end_ns - start_ns),
            reason,
            switch_out_callchain,
            missing_callchain,
            correction: false,
        }
    }

    fn identity_conflict(&self, namespace: u64, tgid: u32, start_ns: u64, generation: u64) -> bool {
        let proc_id = CorrelationProcess { namespace, tgid };
        self.processes
            .get(&proc_id)
            .is_some_and(|p| p.start_ns != start_ns || p.generation != generation)
    }

    fn apply(&mut self, event: SanitizedEvent) -> Vec<Interval> {
        let time_ns = event.time_ns;
        match event.payload {
            SanitizedPayload::Loss(loss) => self.invalidate(time_ns, loss.reason),
            SanitizedPayload::TargetGeneration(_) => {
                self.invalidate(time_ns, Reason::GenerationChanged)
            }
            SanitizedPayload::CoverageCorrection(cc) => {
                if cc.task.is_none() {
                    self.tasks.clear();
                    self.processes.clear();
                } else if let Some(ref k) = cc.task
                    && self.tasks.remove(k).is_some()
                {
                    let proc_id = CorrelationProcess {
                        namespace: k.pid_namespace,
                        tgid: k.tgid,
                    };
                    if let Some(p) = self.processes.get_mut(&proc_id) {
                        p.tasks = p.tasks.saturating_sub(1);
                        if p.tasks == 0 {
                            self.processes.remove(&proc_id);
                        }
                    }
                }
                vec![Interval {
                    kind: IntervalKind::UnknownSplit,
                    task: cc.task,
                    domain: self.domain.clone(),
                    start_ns: cc.start_ns,
                    end_ns: cc.end_ns,
                    measure: Measure::new(Unit::Nanoseconds, cc.end_ns - cc.start_ns),
                    reason: Some(cc.reason),
                    switch_out_callchain: Vec::new(),
                    missing_callchain: None,
                    correction: true,
                }]
            }
            SanitizedPayload::CpuSample(_) => {
                let Some(task) = event.task else {
                    return self.invalidate(time_ns, Reason::RecordsLost);
                };
                let mut out = Vec::new();
                if self.identity_conflict(
                    task.pid_namespace,
                    task.tgid,
                    task.process_start_ns,
                    task.generation,
                ) {
                    out = self.invalidate(time_ns, Reason::GenerationChanged);
                }
                out.push(Interval {
                    kind: IntervalKind::SampledOnCpu,
                    task: Some(task),
                    domain: self.domain.clone(),
                    start_ns: time_ns,
                    end_ns: time_ns,
                    measure: Measure::new(Unit::NativeSamples, 1),
                    reason: None,
                    switch_out_callchain: Vec::new(),
                    missing_callchain: None,
                    correction: false,
                });
                out
            }
            SanitizedPayload::MappingUpdate(m) => {
                let p = &m.process;
                if self.identity_conflict(p.pid_namespace, p.tgid, p.process_start_ns, p.generation)
                {
                    return self.invalidate(time_ns, Reason::GenerationChanged);
                }
                Vec::new()
            }
            SanitizedPayload::SchedulerWakeup(w) => {
                let key = w.target;
                if self.identity_conflict(
                    key.pid_namespace,
                    key.tgid,
                    key.process_start_ns,
                    key.generation,
                ) {
                    return self.invalidate(time_ns, Reason::GenerationChanged);
                }
                if let Some(state) = self.tasks.get_mut(&key)
                    && state.out
                    && !state.runnable
                    && !state.woken
                {
                    state.wake_ns = time_ns;
                    state.woken = true;
                }
                Vec::new()
            }
            SanitizedPayload::SchedulerSwitch(sw) => {
                if let (Some(prev), Some(next)) = (&sw.previous, &sw.next)
                    && prev == next
                {
                    return self.invalidate(time_ns, Reason::RecordsLost);
                }
                for key in [sw.previous.as_ref(), sw.next.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    if self.identity_conflict(
                        key.pid_namespace,
                        key.tgid,
                        key.process_start_ns,
                        key.generation,
                    ) {
                        return self.invalidate(time_ns, Reason::GenerationChanged);
                    }
                }
                if let Some(ref prev) = sw.previous
                    && self.tasks.get(prev).is_some_and(|s| s.out)
                {
                    return self.invalidate(time_ns, Reason::RecordsLost);
                }

                let mut out = Vec::new();
                if let Some(next_key) = sw.next {
                    if let Some(state) = self.tasks.remove(&next_key) {
                        if state.out {
                            if time_ns < state.start_ns
                                || (state.woken
                                    && (state.wake_ns < state.start_ns || state.wake_ns > time_ns))
                            {
                                return self.invalidate(time_ns, Reason::ClockUncertain);
                            }
                            if state.unknown {
                                out.push(self.make_interval(
                                    next_key.clone(),
                                    state.start_ns,
                                    time_ns,
                                    IntervalKind::UnknownSplit,
                                    Some(Reason::CoverageUnmeasured),
                                    Some(&state),
                                ));
                            } else if state.runnable {
                                out.push(self.make_interval(
                                    next_key.clone(),
                                    state.start_ns,
                                    time_ns,
                                    IntervalKind::RunnableDelay,
                                    None,
                                    Some(&state),
                                ));
                            } else if state.woken {
                                out.push(self.make_interval(
                                    next_key.clone(),
                                    state.start_ns,
                                    state.wake_ns,
                                    IntervalKind::Blocked,
                                    None,
                                    Some(&state),
                                ));
                                out.push(self.make_interval(
                                    next_key.clone(),
                                    state.wake_ns,
                                    time_ns,
                                    IntervalKind::RunnableDelay,
                                    None,
                                    Some(&state),
                                ));
                            } else {
                                out.push(self.make_interval(
                                    next_key.clone(),
                                    state.start_ns,
                                    time_ns,
                                    IntervalKind::UnknownSplit,
                                    Some(Reason::CoverageUnmeasured),
                                    Some(&state),
                                ));
                            }
                            let proc_id = CorrelationProcess {
                                namespace: next_key.pid_namespace,
                                tgid: next_key.tgid,
                            };
                            if let Some(p) = self.processes.get_mut(&proc_id) {
                                p.tasks = p.tasks.saturating_sub(1);
                                if p.tasks == 0 {
                                    self.processes.remove(&proc_id);
                                }
                            }
                        } else {
                            out.push(self.unmeasured_before(next_key, time_ns));
                        }
                    } else {
                        // O38-1: missing switch-out yields a per-task coverage correction ONLY.
                        out.push(self.unmeasured_before(next_key, time_ns));
                    }
                }

                if let Some(prev_key) = sw.previous {
                    if self.tasks.len() >= self.max_tasks {
                        out.extend(self.invalidate(time_ns, Reason::RecordsLost));
                        return out;
                    }
                    let proc_id = CorrelationProcess {
                        namespace: prev_key.pid_namespace,
                        tgid: prev_key.tgid,
                    };
                    let runnable = sw.preempted || sw.previous_state == 0;
                    let proc_start = prev_key.process_start_ns;
                    let proc_gen = prev_key.generation;
                    self.tasks.insert(
                        prev_key,
                        CorrelationTaskState {
                            start_ns: time_ns,
                            wake_ns: 0,
                            out: true,
                            runnable,
                            woken: false,
                            unknown: sw.previous_state_unknown,
                            chain: sw.switch_out_callchain,
                            missing: sw.missing_callchain,
                        },
                    );
                    let entry = self
                        .processes
                        .entry(proc_id)
                        .or_insert(CorrelationProcessState {
                            start_ns: proc_start,
                            generation: proc_gen,
                            tasks: 0,
                        });
                    entry.start_ns = proc_start;
                    entry.generation = proc_gen;
                    entry.tasks += 1;
                    if self.tasks.len() > self.peak_tasks {
                        self.peak_tasks = self.tasks.len();
                    }
                }
                out
            }
        }
    }
}

fn build_topology(cpus: &[u32]) -> Result<BTreeMap<u32, CorrelationCpu>, NativeError> {
    if cpus.is_empty() {
        return Err(NativeError::Invalid);
    }
    if cpus.len() > CORRELATION_MAX_CPUS {
        return Err(NativeError::ResourceBudget);
    }
    let mut map = BTreeMap::new();
    for &cpu in cpus {
        if map.insert(cpu, CorrelationCpu::default()).is_some() {
            return Err(NativeError::Invalid);
        }
    }
    Ok(map)
}

/// Strips non-correlation payload weight (CPU callchains, mapping fields, throttle metadata)
/// so the correlator's bounded heap retains only what correlation needs.
fn own_correlation_event(mut event: SanitizedEvent) -> SanitizedEvent {
    match &mut event.payload {
        SanitizedPayload::CpuSample(sample) => {
            sample.callchain.clear();
            sample.throttle = None;
        }
        SanitizedPayload::MappingUpdate(m) => {
            m.build_id = None;
            m.reason = None;
        }
        SanitizedPayload::Loss(loss) => {
            loss.throttle = None;
        }
        SanitizedPayload::SchedulerSwitch(_)
        | SanitizedPayload::SchedulerWakeup(_)
        | SanitizedPayload::CoverageCorrection(_)
        | SanitizedPayload::TargetGeneration(_) => {}
    }
    event
}
