//! Helpers of the single-voter group tests: tenants and scopes, batches with real routing, simulated disks and the
//! checks the history tests share. Not every test file uses everything.
#![allow(dead_code)]

use std::sync::Arc;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    BatchHash, Ctx, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record,
    RouteSlot, Signal, Value, hash_canonical,
};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk};
use sp_storage::engine::{Engine, EngineConfig, Limits};
use sp_storage::receipt::ReceiptRequest;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk};
use sp_storage::store::SharedCrash;

/// When the batches of a test were admitted: the simulator's wall base.
pub const ADMITTED: u64 = 1_700_000_000_000_000_000;
/// Seven days, the dedup window (ruling R-7).
pub const DEDUP: u64 = 7 * 24 * 3600 * 1_000_000_000;
/// The retention deadline of an ordinary record: thirty days after admission.
pub const RETAIN: u64 = ADMITTED + 30 * 24 * 3600 * 1_000_000_000;

pub fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("a nonzero id")
}

pub fn slot(n: u16) -> RouteSlot {
    RouteSlot::new(n).expect("a slot below 64")
}

/// Who writes: one org, one project, one source, one producer.
#[derive(Clone, Copy, Debug)]
pub struct Tenant {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
}

impl Tenant {
    pub fn new() -> Tenant {
        Tenant {
            org: id(1),
            project: id(2),
            source: id(3),
            producer: id(4),
        }
    }

    /// The scope of the source credential: it may ingest into, and read, the project.
    pub fn scope(&self) -> Scope {
        self.scope_at(1)
    }

    pub fn scope_at(&self, epoch: u64) -> Scope {
        issue_scope(
            self.org,
            self.source,
            PolicyEpoch::new(epoch),
            &[
                (self.project, Permission::TelemetryIngest),
                (self.project, Permission::TelemetryRead),
            ],
            &[],
        )
    }

    /// A scope that holds no grant on the project.
    pub fn scope_without_grant(&self) -> Scope {
        issue_scope(self.org, self.source, PolicyEpoch::new(1), &[], &[])
    }
}

/// The `n`-th owner key (from 0) of a metric series that the routing hashes to `slot` (searched once per
/// `(org, project, slot)`: the first `n + 1` keys are kept).
pub fn series_key(t: &Tenant, slot: RouteSlot, n: usize) -> Vec<u8> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    type Keys = HashMap<(Id, Id, u16), (u64, Vec<Vec<u8>>)>;
    static KEYS: LazyLock<Mutex<Keys>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut all = KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (next, found) = all
        .entry((t.org, t.project, slot.get()))
        .or_insert_with(|| (0, Vec::new()));
    while found.len() <= n {
        let key = format!("series-{next}").into_bytes();
        *next += 1;
        if RouteSlot::owner(&t.org, &t.project, Signal::Metric, &key) == slot {
            found.push(key);
        }
    }
    found[n].clone()
}

/// A metric record: series number `series` of the slot, at `time_ns`, with `value`.
pub fn metric(
    t: &Tenant,
    slot: RouteSlot,
    series: usize,
    time_ns: i64,
    value: Value,
    retain_until_ns: u64,
) -> Record {
    Record {
        kind: Signal::Metric,
        owner_key: series_key(t, slot, series),
        time_ns,
        admitted_ns: ADMITTED,
        retain_until_ns,
        payload: Payload::Sample(value),
    }
}

/// A record of another kind (a log line of a stream), routed to `slot`.
pub fn log_record(t: &Tenant, slot: RouteSlot, stream: usize, time_ns: i64, body: &[u8]) -> Record {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("stream-{i}").into_bytes();
        if RouteSlot::owner(&t.org, &t.project, Signal::Log, &key) == slot {
            if seen == stream {
                return Record {
                    kind: Signal::Log,
                    owner_key: key,
                    time_ns,
                    admitted_ns: ADMITTED,
                    retain_until_ns: ADMITTED + 7 * 24 * 3600 * 1_000_000_000,
                    payload: Payload::Body(body.to_vec()),
                };
            }
            seen += 1;
        }
    }
    unreachable!("the routing hash reaches every slot")
}

/// The ID of the batch with this number.
pub fn batch_id(batch_no: u64) -> Id {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&(batch_no + 1).to_be_bytes());
    Id::from_bytes(bytes).expect("a nonzero id")
}

/// The hash of the content `content` of batch `batch_no`: the same batch number with another content is a batch with
/// the same identity and changed content.
pub fn hash_of(batch_no: u64, content: u64) -> BatchHash {
    let text = format!("{{\"batch\":{batch_no},\"content\":{content}}}");
    hash_canonical(text.as_bytes()).expect("a strict document")
}

/// A normalized batch of `records` for the slot `slot`.
pub fn batch(
    t: &Tenant,
    slot: RouteSlot,
    batch_no: u64,
    content: u64,
    records: Vec<Record>,
) -> NormalizedBatch {
    let consumption = QuotaConsumption::for_records(id(0x42), &records);
    NormalizedBatch {
        org: t.org,
        project: t.project,
        source: t.source,
        producer: t.producer,
        slot,
        batch: batch_id(batch_no),
        hash: hash_of(batch_no, content),
        policy_epoch: 1,
        policy_hash: [0x77; 32],
        source_class: 2,
        consumption,
        admitted_ns: ADMITTED,
        dedup_until_ns: ADMITTED + DEDUP,
        records,
    }
}

/// A one-sample batch: series `series` of the slot, at time `time_ns`, with the value `value` (a counter).
pub fn one(
    t: &Tenant,
    slot: RouteSlot,
    batch_no: u64,
    series: usize,
    time_ns: i64,
    value: u64,
) -> NormalizedBatch {
    batch(
        t,
        slot,
        batch_no,
        value,
        vec![metric(
            t,
            slot,
            series,
            time_ns,
            Value::Count(value),
            RETAIN,
        )],
    )
}

/// A fresh simulated disk of 512-byte sectors, shared, with its probe state.
pub fn sim_disk(seed: u64) -> (SharedDisk<SimDisk>, Arc<ProbeState>) {
    let config = DiskConfig {
        sector_size: 512,
        ..DiskConfig::default()
    };
    (
        SharedDisk::new(SimDisk::standalone(config, Seed(seed))),
        ProbeState::new(),
    )
}

/// A handle for a domain: the shared disk behind a probe that reports to `state`.
pub fn probe(disk: &SharedDisk<SimDisk>, state: &Arc<ProbeState>) -> Probe<SharedDisk<SimDisk>> {
    Probe::new(disk.clone(), state.clone())
}

pub fn clock() -> Arc<SimClock> {
    Arc::new(SimClock::new(sp_sim::Wall::from_nanos(ADMITTED)))
}

/// How often `needle` occurs in the files directly in each of `dirs` of the simulated disk (as the process sees them).
pub fn count_in_files(disk: &SharedDisk<SimDisk>, dirs: &[&str], needle: &[u8]) -> usize {
    use sp_sim::Disk;
    disk.with(|d| {
        let mut total = 0usize;
        for dir in dirs {
            for name in d.list(std::path::Path::new(dir)).unwrap_or_default() {
                let path = std::path::Path::new(dir).join(&name);
                let Ok(file) = d.open(&path) else { continue };
                let len = d.len(file).expect("a length") as usize;
                let mut bytes = vec![0u8; len];
                if len > 0 {
                    d.read_exact_at(file, 0, &mut bytes).expect("a read");
                }
                total += bytes
                    .windows(needle.len())
                    .filter(|window| *window == needle)
                    .count();
            }
        }
        total
    })
}

pub type E = Engine<Probe<SharedDisk<SimDisk>>>;

/// Small bounds for a test engine: one loop, two workers per pool, no cut of its own.
pub fn limits() -> Limits {
    Limits {
        loops: 1,
        wal_workers: 2,
        meta_workers: 2,
        read_workers: 2,
        max_ops: 1024,
        max_bytes: 64 << 20,
        max_reads: 64,
        segment_bytes: 1 << 20,
        cut_commands: u64::MAX,
    }
}

/// A simulated disk, its probe and its clock: what survives an engine.
pub struct Rig {
    pub disk: SharedDisk<SimDisk>,
    pub state: Arc<ProbeState>,
    pub clock: Arc<SimClock>,
}

impl Rig {
    pub fn new(seed: u64) -> Rig {
        let (disk, state) = sim_disk(seed);
        Rig {
            disk,
            state,
            clock: clock(),
        }
    }

    pub fn config(
        &self,
        slots: &[u16],
        limits: Limits,
        incarnation: u64,
    ) -> EngineConfig<Probe<SharedDisk<SimDisk>>> {
        let disk = self.disk.clone();
        let state = self.state.clone();
        EngineConfig {
            dir: "data".to_owned(),
            disks: Box::new(move |_| probe(&disk, &state)),
            clock: self.clock.clone(),
            slots: slots.iter().map(|s| slot(*s)).collect(),
            limits,
            incarnation,
            crash: SharedCrash::none(),
            reads: sp_storage::scan::ReadLimits::default(),
            erase_guard: Arc::new(sp_storage::erase_guard::NoGuard),
            on_reply: None,
        }
    }

    pub fn open(&self, slots: &[u16], limits: Limits, incarnation: u64) -> Arc<E> {
        Engine::open(self.config(slots, limits, incarnation))
            .unwrap_or_else(|e| panic!("open: {e}"))
    }
}

pub fn ctx() -> Ctx {
    Ctx::background()
}

pub fn applied(outcome: Outcome<Receipt>) -> Receipt {
    match outcome {
        Outcome::Applied(receipt) => receipt,
        other => panic!("expected an applied batch, got {other:?}"),
    }
}

pub fn request(t: &Tenant, b: &NormalizedBatch) -> ReceiptRequest {
    ReceiptRequest {
        project: t.project,
        source: t.source,
        producer: t.producer,
        slot: b.slot,
        batch: b.batch,
        original_hash: b.hash,
    }
}
