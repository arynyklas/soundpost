//! Bounded worker pools of the production driver (host-side: this file spawns threads, which a core never does).
//!
//! * [`Pool`]: a fixed number of threads over one FIFO queue bounded by **count and bytes**. A submission that would
//!   exceed either bound is refused at once ([`Refused`]) and never blocks; the caller answers with a retryable
//!   refusal. The WAL pool and the read pool are of this kind.
//! * [`OrderedPool`]: the metadata pool. Jobs carry a key (a write domain); the jobs of one key run one at a time, in
//!   the order they were submitted (one ordered logical worker per write domain), on a bounded set of threads shared by
//!   all keys, so a slow domain never holds a thread another domain needs while it has nothing to run, and the number
//!   of threads is independent of the WAL's and of completion handling (row `I-meta-12`).
//!
//! A job that panics is a bug in the engine, and a pool that lost a thread would leave its callers waiting for ever:
//! the process stops there (fail-stop), after saying so.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

/// A submission the queue could not take: it is full by count or by bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// A job.
pub type Job = Box<dyn FnOnce() + Send + 'static>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn run(job: Job) {
    if catch_unwind(AssertUnwindSafe(job)).is_err() {
        eprintln!("a storage pool job panicked: stopping the process");
        std::process::abort();
    }
}

struct PoolState {
    queue: VecDeque<(u64, Job)>,
    bytes: u64,
    closed: bool,
}

struct PoolShared {
    state: Mutex<PoolState>,
    wake: Condvar,
}

/// A fixed set of threads over one bounded queue.
pub struct Pool {
    shared: Arc<PoolShared>,
    max_jobs: usize,
    max_bytes: u64,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Pool {
    /// `threads` workers; the queue holds at most `max_jobs` jobs and `max_bytes` bytes (the sum of the sizes the
    /// submitters declared); a job a worker has taken is not in the queue.
    pub fn new(name: &str, threads: usize, max_jobs: usize, max_bytes: u64) -> Pool {
        let shared = Arc::new(PoolShared {
            state: Mutex::new(PoolState {
                queue: VecDeque::new(),
                bytes: 0,
                closed: false,
            }),
            wake: Condvar::new(),
        });
        let handles = (0..threads.max(1))
            .map(|n| {
                let shared = shared.clone();
                std::thread::Builder::new()
                    .name(format!("{name}-{n}"))
                    .spawn(move || {
                        loop {
                            let job = {
                                let mut state = lock(&shared.state);
                                loop {
                                    if let Some((bytes, job)) = state.queue.pop_front() {
                                        state.bytes -= bytes;
                                        break Some(job);
                                    }
                                    if state.closed {
                                        break None;
                                    }
                                    state = shared
                                        .wake
                                        .wait(state)
                                        .unwrap_or_else(PoisonError::into_inner);
                                }
                            };
                            match job {
                                Some(job) => run(job),
                                None => return,
                            }
                        }
                    })
                    .expect("a pool thread")
            })
            .collect();
        Pool {
            shared,
            max_jobs,
            max_bytes,
            threads: Mutex::new(handles),
        }
    }

    /// Queues `job`, declared to hold `bytes`, or refuses.
    pub fn submit(&self, bytes: u64, job: Job) -> Result<(), Refused> {
        let mut state = lock(&self.shared.state);
        if state.closed
            || state.queue.len() >= self.max_jobs
            || state.bytes.saturating_add(bytes) > self.max_bytes
        {
            return Err(Refused);
        }
        state.bytes += bytes;
        state.queue.push_back((bytes, job));
        drop(state);
        self.shared.wake.notify_one();
        Ok(())
    }

    /// Queues `job` ignoring the bounds: for work whose number is bounded by construction (one WAL action per group).
    pub fn submit_internal(&self, job: Job) {
        let mut state = lock(&self.shared.state);
        if state.closed {
            return;
        }
        state.queue.push_back((0, job));
        drop(state);
        self.shared.wake.notify_one();
    }

    /// The jobs and bytes queued now.
    pub fn queued(&self) -> (usize, u64) {
        let state = lock(&self.shared.state);
        (state.queue.len(), state.bytes)
    }

    /// Stops accepting, lets the queued jobs run and joins the threads.
    pub fn close(&self) {
        lock(&self.shared.state).closed = true;
        self.shared.wake.notify_all();
        let handles = std::mem::take(&mut *lock(&self.threads));
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.close();
    }
}

struct OrderedState {
    queues: BTreeMap<u16, VecDeque<(u64, Job)>>,
    /// Keys that have queued jobs and are not running, in the order they became ready.
    ready: VecDeque<u16>,
    running: BTreeSet<u16>,
    bytes: u64,
    closed: bool,
}

struct OrderedShared {
    state: Mutex<OrderedState>,
    wake: Condvar,
}

/// The metadata pool: one ordered queue per key over a shared set of threads.
pub struct OrderedPool {
    shared: Arc<OrderedShared>,
    max_jobs_per_key: usize,
    max_bytes: u64,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl OrderedPool {
    pub fn new(name: &str, threads: usize, max_jobs_per_key: usize, max_bytes: u64) -> OrderedPool {
        let shared = Arc::new(OrderedShared {
            state: Mutex::new(OrderedState {
                queues: BTreeMap::new(),
                ready: VecDeque::new(),
                running: BTreeSet::new(),
                bytes: 0,
                closed: false,
            }),
            wake: Condvar::new(),
        });
        let handles = (0..threads.max(1))
            .map(|n| {
                let shared = shared.clone();
                std::thread::Builder::new()
                    .name(format!("{name}-{n}"))
                    .spawn(move || {
                        loop {
                            let (key, job) = {
                                let mut state = lock(&shared.state);
                                loop {
                                    if let Some(key) = state.ready.pop_front() {
                                        let taken = state
                                            .queues
                                            .get_mut(&key)
                                            .and_then(VecDeque::pop_front);
                                        if let Some((bytes, job)) = taken {
                                            state.bytes -= bytes;
                                            state.running.insert(key);
                                            break Some((key, job));
                                        }
                                        continue;
                                    }
                                    if state.closed {
                                        break None;
                                    }
                                    state = shared
                                        .wake
                                        .wait(state)
                                        .unwrap_or_else(PoisonError::into_inner);
                                }
                            }
                            .map_or((None, None), |(k, j)| (Some(k), Some(j)));
                            let (Some(key), Some(job)) = (key, job) else {
                                return;
                            };
                            run(job);
                            let mut state = lock(&shared.state);
                            state.running.remove(&key);
                            if state.queues.get(&key).is_some_and(|q| !q.is_empty()) {
                                state.ready.push_back(key);
                                drop(state);
                                shared.wake.notify_one();
                            } else {
                                state.queues.remove(&key);
                            }
                        }
                    })
                    .expect("a pool thread")
            })
            .collect();
        OrderedPool {
            shared,
            max_jobs_per_key,
            max_bytes,
            threads: Mutex::new(handles),
        }
    }

    fn push(&self, key: u16, bytes: u64, job: Job, bounded: bool) -> Result<(), Refused> {
        let mut state = lock(&self.shared.state);
        if state.closed {
            return Err(Refused);
        }
        if bounded {
            let queued = state.queues.get(&key).map_or(0, VecDeque::len);
            if queued >= self.max_jobs_per_key || state.bytes.saturating_add(bytes) > self.max_bytes
            {
                return Err(Refused);
            }
        }
        state.bytes += bytes;
        let queue = state.queues.entry(key).or_default();
        let was_empty = queue.is_empty();
        queue.push_back((bytes, job));
        if was_empty && !state.running.contains(&key) {
            state.ready.push_back(key);
        }
        drop(state);
        self.shared.wake.notify_one();
        Ok(())
    }

    /// Queues `job` behind the jobs of `key`, declared to hold `bytes`, or refuses (a full queue of that key, or the
    /// byte bound of the pool).
    pub fn submit(&self, key: u16, bytes: u64, job: Job) -> Result<(), Refused> {
        self.push(key, bytes, job, true)
    }

    /// Queues `job` behind the jobs of `key` ignoring the bounds (an apply cohort or a cut: one of each per group by
    /// construction).
    pub fn submit_internal(&self, key: u16, job: Job) {
        let _ = self.push(key, 0, job, false);
    }

    /// The jobs queued or running for `key`.
    pub fn pending(&self, key: u16) -> usize {
        let state = lock(&self.shared.state);
        state.queues.get(&key).map_or(0, VecDeque::len) + usize::from(state.running.contains(&key))
    }

    pub fn close(&self) {
        lock(&self.shared.state).closed = true;
        self.shared.wake.notify_all();
        let handles = std::mem::take(&mut *lock(&self.threads));
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for OrderedPool {
    fn drop(&mut self) {
        self.close();
    }
}
