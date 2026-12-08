// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Sans-IO query admission, bounded global memory pool, and round-robin per-organization
//! scheduler (`plan4` Task 4.6, obligations `C06-1`, `D13-5`, `O106-1`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sp_model::{Cause, Fault, Id, InvalidReason};
use sp_sim::Mono;

use crate::value::Account;

/// Default per-query memory budget: 256 MiB.
pub const DEFAULT_MEMORY_BYTES: i64 = 256 << 20;
/// Default global query working memory pool: 1 GiB.
pub const DEFAULT_GLOBAL_MEMORY_BYTES: i64 = 1 << 30;
/// Default per-query timeout: 30 seconds.
pub const DEFAULT_TIMEOUT_NS: i64 = 30_000_000_000;
/// Default per-query returned samples/logs cap: 5,000,000.
pub const DEFAULT_RETURNED: u64 = 5_000_000;
/// Maximum auth/deletion revalidation interval: 5 seconds (`C02-4`).
pub const MAX_REVALIDATE_NS: i64 = 5_000_000_000;
/// Pool charge grain size (2 KiB) to minimize atomic contention.
const CREDIT_GRAIN: i64 = 2 << 10;

/// Operator-visible bounds for query execution (`C06-1`, `O106-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub default_timeout_ns: i64,
    pub max_timeout_ns: i64,
    pub default_memory_bytes: i64,
    pub max_memory_bytes: i64,
    pub default_returned: u64,
    pub max_returned: u64,
    pub max_projects: usize,
    pub max_expression_bytes: usize,
    pub max_discovery_items: u32,
    pub max_diagnostics: usize,
    pub max_min_cursors: usize,
    pub project_parallelism: usize,
    pub global_memory_bytes: i64,
    pub max_concurrent: usize,
    pub max_per_org: usize,
    pub max_per_principal: usize,
    pub max_queued_per_org: usize,
    pub max_queue_wait_ns: i64,
    pub revalidate_interval_ns: i64,
    pub cache_settle_ns: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            default_timeout_ns: DEFAULT_TIMEOUT_NS,
            max_timeout_ns: DEFAULT_TIMEOUT_NS,
            default_memory_bytes: DEFAULT_MEMORY_BYTES,
            max_memory_bytes: DEFAULT_MEMORY_BYTES,
            default_returned: DEFAULT_RETURNED,
            max_returned: DEFAULT_RETURNED,
            max_projects: 128,
            max_expression_bytes: 32 << 10,
            max_discovery_items: 10_000,
            max_diagnostics: 256,
            max_min_cursors: 1024,
            project_parallelism: 4,
            global_memory_bytes: DEFAULT_GLOBAL_MEMORY_BYTES,
            max_concurrent: 16,
            max_per_org: 8,
            max_per_principal: 4,
            max_queued_per_org: 16,
            max_queue_wait_ns: 10_000_000_000,
            revalidate_interval_ns: 2_000_000_000,
            cache_settle_ns: 60_000_000_000,
        }
    }
}

/// Optional per-request budget overrides (capped at operator `Limits::max_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestBudget {
    pub timeout_ns: i64,
    pub memory_bytes: u64,
    pub max_returned: u64,
}

/// Resolved effective budget for one query execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedBudget {
    pub timeout_ns: i64,
    pub memory_bytes: i64,
    pub max_returned: u64,
}

impl Limits {
    pub fn validate(&self) -> Result<(), Fault> {
        let invalid = self.default_timeout_ns <= 0
            || self.max_timeout_ns < self.default_timeout_ns
            || self.default_memory_bytes <= 0
            || self.max_memory_bytes < self.default_memory_bytes
            || self.default_returned == 0
            || self.max_returned < self.default_returned
            || self.max_projects < 1
            || self.max_projects > 128
            || self.max_expression_bytes < 1
            || self.max_expression_bytes > (60 << 10)
            || self.max_discovery_items < 1
            || self.max_diagnostics < 1
            || self.max_min_cursors < 1
            || self.project_parallelism < 1
            || self.global_memory_bytes < self.max_memory_bytes
            || self.max_concurrent < 1
            || self.max_per_org < 1
            || self.max_per_org > self.max_concurrent
            || self.max_per_principal < 1
            || self.max_per_principal > self.max_per_org
            || self.max_queue_wait_ns <= 0
            || self.revalidate_interval_ns <= 0
            || self.revalidate_interval_ns > MAX_REVALIDATE_NS
            || self.cache_settle_ns < 0;
        if invalid {
            Err(Fault::from(Cause::Invalid(InvalidReason::Batch)))
        } else {
            Ok(())
        }
    }

    pub fn resolve(&self, req: RequestBudget) -> Result<ResolvedBudget, Fault> {
        if req.timeout_ns < 0 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let timeout_ns = if req.timeout_ns == 0 {
            self.default_timeout_ns
        } else if req.timeout_ns > self.max_timeout_ns {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        } else {
            req.timeout_ns
        };
        let memory_bytes = if req.memory_bytes == 0 {
            self.default_memory_bytes
        } else if req.memory_bytes > self.max_memory_bytes as u64 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        } else {
            req.memory_bytes as i64
        };
        let max_returned = if req.max_returned == 0 {
            self.default_returned
        } else if req.max_returned > self.max_returned {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        } else {
            req.max_returned
        };
        Ok(ResolvedBudget {
            timeout_ns,
            memory_bytes,
            max_returned,
        })
    }
}

/// Process-wide lock-free working memory pool shared by all active queries (`O106-1`, `D13-5`).
pub struct MemoryPool {
    limit: i64,
    used: AtomicI64,
    peak: AtomicI64,
    charges: AtomicU64,
}

impl MemoryPool {
    pub fn new(limit: i64) -> Self {
        Self {
            limit: limit.max(0),
            used: AtomicI64::new(0),
            peak: AtomicI64::new(0),
            charges: AtomicU64::new(0),
        }
    }

    pub fn reserve(&self, n: i64) -> Result<(), Fault> {
        if n == 0 {
            return Ok(());
        }
        loop {
            let used = self.used.load(Ordering::Relaxed);
            if n < 0 || n > self.limit - used {
                return Err(Fault::from(Cause::QuotaExceeded));
            }
            let next = used + n;
            if self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let mut pk = self.peak.load(Ordering::Relaxed);
                while next > pk {
                    match self.peak.compare_exchange_weak(
                        pk,
                        next,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(actual) => pk = actual,
                    }
                }
                self.charges.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
    }

    pub fn release(&self, n: i64) {
        if n <= 0 {
            return;
        }
        loop {
            let used = self.used.load(Ordering::Relaxed);
            let next = (used - n).max(0);
            if self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    pub fn snapshot(&self) -> (i64, i64) {
        (
            self.used.load(Ordering::Acquire),
            self.peak.load(Ordering::Acquire),
        )
    }

    pub fn limit(&self) -> i64 {
        self.limit
    }
}

/// Per-query memory & cancellation account backed by a shared [`MemoryPool`].
/// Charges the global pool in `CREDIT_GRAIN` chunks and releases everything on `release_all` / `Drop`.
pub struct QueryAccount {
    pool: Arc<MemoryPool>,
    limit: i64,
    used: AtomicI64,
    leased: AtomicI64,
    lease_lock: Mutex<()>,
    cancelled: AtomicBool,
    latched: Mutex<Option<Fault>>,
}

impl QueryAccount {
    pub fn new(pool: Arc<MemoryPool>, limit: i64) -> Self {
        Self {
            pool,
            limit: limit.max(0),
            used: AtomicI64::new(0),
            leased: AtomicI64::new(0),
            lease_lock: Mutex::new(()),
            cancelled: AtomicBool::new(false),
            latched: Mutex::new(None),
        }
    }

    /// Cancels this query and latches a `Cancelled` fault so subsequent checks stop promptly.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.latch(Fault::from(Cause::Cancelled));
    }

    /// Latches a terminal fault (e.g., auth revocation, deletion, or timeout).
    pub fn latch(&self, err: Fault) {
        if let Ok(mut guard) = self.latched.lock()
            && guard.is_none()
        {
            *guard = Some(err);
        }
    }

    pub fn used(&self) -> i64 {
        self.used.load(Ordering::Acquire)
    }

    /// Releases every leased byte back to the global pool.
    pub fn release_all(&self) {
        let _guard = self.lease_lock.lock();
        let leased = self.leased.swap(0, Ordering::AcqRel);
        self.used.store(0, Ordering::Release);
        if leased > 0 {
            self.pool.release(leased);
        }
    }
}

impl Drop for QueryAccount {
    fn drop(&mut self) {
        self.release_all();
    }
}

impl Account for QueryAccount {
    fn reserve(&self, bytes: i64) -> Result<(), Fault> {
        self.check()?;
        if bytes < 0 {
            return Err(Fault::from(Cause::QuotaExceeded));
        }
        if bytes == 0 {
            return Ok(());
        }
        // CAS loop ensures `used` never transiently exceeds `limit` or wraps `i64`.
        let new_used = loop {
            let cur = self.used.load(Ordering::Acquire);
            if bytes > self.limit.saturating_sub(cur) {
                return Err(Fault::from(Cause::QuotaExceeded));
            }
            let next = cur + bytes;
            if self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                break next;
            }
        };
        if new_used > self.leased.load(Ordering::Acquire) {
            let _guard = self
                .lease_lock
                .lock()
                .map_err(|_| Fault::from(Cause::Corrupt))?;
            let current_leased = self.leased.load(Ordering::Acquire);
            let cur_used = self.used.load(Ordering::Acquire);
            if cur_used > current_leased {
                let need = cur_used - current_leased;
                let headroom = self.limit.saturating_sub(current_leased);
                let rounded = need
                    .saturating_add(CREDIT_GRAIN - 1)
                    .checked_div(CREDIT_GRAIN)
                    .map_or(headroom, |q| q.saturating_mul(CREDIT_GRAIN));
                let grant = rounded.min(headroom).max(need);
                if let Err(e) = self.pool.reserve(grant) {
                    self.used.fetch_sub(bytes, Ordering::AcqRel);
                    return Err(e);
                }
                self.leased.fetch_add(grant, Ordering::AcqRel);
            }
        }
        Ok(())
    }

    fn release(&self, bytes: i64) {
        if bytes <= 0 {
            return;
        }
        loop {
            let cur = self.used.load(Ordering::Acquire);
            let next = (cur - bytes).max(0);
            if self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let leased = self.leased.load(Ordering::Acquire);
                if leased - next >= CREDIT_GRAIN * 2
                    && let Ok(_guard) = self.lease_lock.lock()
                {
                    let cur_leased = self.leased.load(Ordering::Acquire);
                    let cur_used = self.used.load(Ordering::Acquire);
                    if cur_leased - cur_used >= CREDIT_GRAIN * 2 {
                        let excess = ((cur_leased - cur_used) / CREDIT_GRAIN) * CREDIT_GRAIN;
                        if excess > 0 {
                            self.leased.fetch_sub(excess, Ordering::AcqRel);
                            self.pool.release(excess);
                        }
                    }
                }
                return;
            }
        }
    }

    fn check(&self) -> Result<(), Fault> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Fault::from(Cause::Cancelled));
        }
        if let Ok(guard) = self.latched.lock()
            && let Some(ref err) = *guard
        {
            return Err(*err);
        }
        Ok(())
    }
}

/// Cumulative counters for fair query admission (`O106-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmissionStats {
    pub admitted: u64,
    pub queued: u64,
    pub blocked_global: u64,
    pub blocked_org: u64,
    pub blocked_principal: u64,
    pub refused_full: u64,
    pub timed_out: u64,
    pub cancelled: u64,
    pub queue_wait_sum_ns: i64,
    pub queue_wait_max_ns: i64,
}

/// Ticket identity for a queued query in the sans-IO [`Scheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TicketId(pub u64);

/// Outcome of calling [`Scheduler::submit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOutcome {
    /// Query was immediately admitted and holds a running slot.
    Admitted(SlotId),
    /// Query was placed in its organization's bounded wait queue.
    Queued(TicketId),
}

/// Handle identifying an active running query slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PrincipalKey {
    org: Id,
    principal: Id,
}

#[derive(Clone, Debug)]
struct Waiter {
    ticket: TicketId,
    org: Id,
    principal: Id,
    enqueued_at: Mono,
}

#[derive(Clone, Debug)]
struct ActiveSlot {
    org: Id,
    principal: Id,
}

/// Snapshot of scheduler occupancy and admission counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulerSnapshot {
    pub active: usize,
    pub queued: usize,
    pub stats: AdmissionStats,
}

/// Pure sans-IO fair query admission scheduler (`O106-1`, `D13-5`).
///
/// Enforces global concurrency (`max_concurrent`), per-organization concurrency (`max_per_org`),
/// per-principal concurrency (`max_per_principal`), bounded per-org wait queues, explicit
/// monotonic queue timeouts, and round-robin cross-organization dispatch so one organization's
/// backlog never starves others.
pub struct Scheduler {
    global: usize,
    per_org: usize,
    per_principal: usize,
    max_queued: usize,
    max_wait_ns: i64,

    next_id: u64,
    slots: HashMap<SlotId, ActiveSlot>,
    org_active: HashMap<Id, usize>,
    principal_active: HashMap<PrincipalKey, usize>,
    queues: HashMap<Id, VecDeque<Waiter>>,
    ring: Vec<Id>,
    ring_next: usize,
    stats: AdmissionStats,
}

impl Scheduler {
    pub fn new(limits: &Limits) -> Result<Self, Fault> {
        limits.validate()?;
        Ok(Self {
            global: limits.max_concurrent,
            per_org: limits.max_per_org,
            per_principal: limits.max_per_principal,
            max_queued: limits.max_queued_per_org,
            max_wait_ns: limits.max_queue_wait_ns,
            next_id: 1,
            slots: HashMap::new(),
            org_active: HashMap::new(),
            principal_active: HashMap::new(),
            queues: HashMap::new(),
            ring: Vec::new(),
            ring_next: 0,
            stats: AdmissionStats::default(),
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn can_run(&self, org: Id, principal: Id) -> bool {
        self.slots.len() < self.global
            && self.org_active.get(&org).copied().unwrap_or(0) < self.per_org
            && self
                .principal_active
                .get(&PrincipalKey { org, principal })
                .copied()
                .unwrap_or(0)
                < self.per_principal
    }

    fn start_slot(&mut self, org: Id, principal: Id) -> SlotId {
        let slot = SlotId(self.alloc_id());
        self.slots.insert(slot, ActiveSlot { org, principal });
        *self.org_active.entry(org).or_insert(0) += 1;
        *self
            .principal_active
            .entry(PrincipalKey { org, principal })
            .or_insert(0) += 1;
        slot
    }

    /// Submits a query for immediate admission or bounded per-org queueing.
    /// Returns `Quota` fault when the organization's wait queue is full.
    pub fn submit(&mut self, org: Id, principal: Id, now: Mono) -> Result<AdmitOutcome, Fault> {
        if self.can_run(org, principal) {
            let slot = self.start_slot(org, principal);
            self.stats.admitted += 1;
            return Ok(AdmitOutcome::Admitted(slot));
        }
        let q_len = self.queues.get(&org).map_or(0, VecDeque::len);
        if self.max_queued == 0 || q_len >= self.max_queued {
            self.stats.refused_full += 1;
            return Err(Fault::from(Cause::QuotaExceeded));
        }
        let ticket = TicketId(self.alloc_id());
        let entry = self.queues.entry(org).or_insert_with(|| {
            self.ring.push(org);
            VecDeque::new()
        });
        entry.push_back(Waiter {
            ticket,
            org,
            principal,
            enqueued_at: now,
        });
        self.stats.queued += 1;
        if self.slots.len() >= self.global {
            self.stats.blocked_global += 1;
        }
        if self.org_active.get(&org).copied().unwrap_or(0) >= self.per_org {
            self.stats.blocked_org += 1;
        }
        if self
            .principal_active
            .get(&PrincipalKey { org, principal })
            .copied()
            .unwrap_or(0)
            >= self.per_principal
        {
            self.stats.blocked_principal += 1;
        }
        Ok(AdmitOutcome::Queued(ticket))
    }

    /// Releases an active slot and dispatches eligible queued waiters round-robin across orgs.
    /// Returns the list of `(TicketId, SlotId)` newly admitted.
    pub fn release(&mut self, slot: SlotId, now: Mono) -> Vec<(TicketId, SlotId)> {
        let Some(active) = self.slots.remove(&slot) else {
            return Vec::new();
        };
        if let Some(c) = self.org_active.get_mut(&active.org) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.org_active.remove(&active.org);
            }
        }
        let pk = PrincipalKey {
            org: active.org,
            principal: active.principal,
        };
        if let Some(c) = self.principal_active.get_mut(&pk) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.principal_active.remove(&pk);
            }
        }
        self.dispatch(now)
    }

    /// Cancels a queued waiter and removes it from its org queue.
    pub fn cancel_ticket(&mut self, ticket: TicketId) -> bool {
        let mut found_org = None;
        let mut removed = false;
        for (&org, q) in &mut self.queues {
            if let Some(pos) = q.iter().position(|w| w.ticket == ticket) {
                q.remove(pos);
                self.stats.cancelled += 1;
                removed = true;
                if q.is_empty() {
                    found_org = Some(org);
                }
                break;
            }
        }
        if let Some(org) = found_org {
            self.drop_queue(org);
        }
        removed
    }

    /// Expires queued waiters whose wait duration has reached `max_queue_wait_ns`.
    /// Returns all timed-out `TicketId`s.
    pub fn expire_waiters(&mut self, now: Mono) -> Vec<TicketId> {
        let mut expired = Vec::new();
        let mut empty_orgs = Vec::new();
        for (&org, q) in &mut self.queues {
            q.retain(|w| {
                let waited = now.as_nanos().saturating_sub(w.enqueued_at.as_nanos());
                if i64::try_from(waited).unwrap_or(i64::MAX) >= self.max_wait_ns {
                    expired.push(w.ticket);
                    false
                } else {
                    true
                }
            });
            if q.is_empty() {
                empty_orgs.push(org);
            }
        }
        self.stats.timed_out += expired.len() as u64;
        for org in empty_orgs {
            self.drop_queue(org);
        }
        expired
    }

    fn dispatch(&mut self, now: Mono) -> Vec<(TicketId, SlotId)> {
        let mut granted_list = Vec::new();
        while self.slots.len() < self.global && !self.ring.is_empty() {
            let mut granted = false;
            let ring_len = self.ring.len();
            for offset in 0..ring_len {
                let idx = (self.ring_next + offset) % ring_len;
                let org = self.ring[idx];
                let chosen = self
                    .queues
                    .get(&org)
                    .and_then(|q| q.iter().position(|w| self.can_run(w.org, w.principal)));
                if let Some(pos) = chosen {
                    let w = self.queues.get_mut(&org).unwrap().remove(pos).unwrap();
                    let slot = self.start_slot(w.org, w.principal);
                    self.stats.admitted += 1;
                    let waited =
                        i64::try_from(now.as_nanos().saturating_sub(w.enqueued_at.as_nanos()))
                            .unwrap_or(i64::MAX);
                    self.stats.queue_wait_sum_ns =
                        self.stats.queue_wait_sum_ns.saturating_add(waited);
                    self.stats.queue_wait_max_ns = self.stats.queue_wait_max_ns.max(waited);
                    granted_list.push((w.ticket, slot));
                    if self.queues.get(&org).is_some_and(VecDeque::is_empty) {
                        self.drop_queue(org);
                        if !self.ring.is_empty() {
                            self.ring_next = idx % self.ring.len();
                        }
                    } else {
                        self.ring_next = (idx + 1) % self.ring.len();
                    }
                    granted = true;
                    break;
                }
            }
            if !granted {
                break;
            }
        }
        granted_list
    }

    fn drop_queue(&mut self, org: Id) {
        self.queues.remove(&org);
        if let Some(pos) = self.ring.iter().position(|&id| id == org) {
            self.ring.remove(pos);
            if self.ring_next > pos {
                self.ring_next -= 1;
            }
        }
        if self.ring_next >= self.ring.len() {
            self.ring_next = 0;
        }
    }

    pub fn snapshot(&self) -> SchedulerSnapshot {
        let queued: usize = self.queues.values().map(VecDeque::len).sum();
        SchedulerSnapshot {
            active: self.slots.len(),
            queued,
            stats: self.stats,
        }
    }
}
