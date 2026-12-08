// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Real persisted-path smoke verification (`soundpost-querycheck smoke --storage real --control real`)
//! exercising `sp-storage` (`Engine`), `sp-control` (`ControlDomain`), `sp-durablefs` (`LinuxDisk`
//! on Linux), `sp-auth`, `sp-query`, and `sp-rules` (`C06-4`, `D7.2-12`, `O24-1`, `O25-1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sp_auth::service::{AuthService, AuthStore, InMemoryAuthStore, OrgRecord, ProjectRecord};
use sp_auth::session::{SessionConfig, ThrottleConfig};
use sp_auth::token::TokenHashKey;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::retry::RetryConfig;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_durablefs::DurableDisk;
use sp_model::{
    BatchHash, Code, Ctx, Id, Label, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt,
    Record, RouteSlot, Signal, Value, hash_canonical,
};
use sp_query::logql::LogOrder;
use sp_query::ops::{AtomicEpochRevalidator, Language, QueryRequest, execute_query};
use sp_query::profile::{PROFILE_PROMQL_3_13_5, Registry};
use sp_query::scan::{LogSource, MemoryMetricSource, MetricSource};
use sp_query::scheduler::{Limits as QueryLimits, MemoryPool, QueryAccount, RequestBudget};
use sp_query::syntax::QueryError;
use sp_query::value::{Account, Evaluation as QueryEvaluation, Sample, Series};
use sp_rules::{
    AlertPhase, EvalOutcome, FenceToken, InMemoryRuleStore, MissingData, NoopEvidenceChecker, Rule,
    RuleEvaluator, RuleKind, StaticFencer,
};
use sp_sim::{Clock, SimClock, Wall};
use sp_storage::compact::CompactionPolicy;
use sp_storage::engine::{Engine, EngineConfig, Limits as StorageLimits};
use sp_storage::erase_guard::NoGuard;
use sp_storage::receipt::ReceiptRequest;
use sp_storage::scan::{ColumnValues, ReadFence, ReadLimits, ScanRequest, Selector};
use sp_storage::segment::SegmentEncoding;
use sp_storage::store::SharedCrash;

static SMOKE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Smoke check report consumed by `release --smoke-report`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeReport {
    pub passed: bool,
    #[serde(default)]
    pub storage: String,
    #[serde(default)]
    pub control: String,
    pub persistence: BTreeMap<String, bool>,
    pub isolation: BTreeMap<String, bool>,
    #[serde(default)]
    pub not_satisfied: Vec<String>,
    pub profiles_checked: Vec<String>,
}

fn id_from_u8(b: u8) -> Id {
    let mut bytes = [0u8; 16];
    bytes[15] = b.max(1);
    Id::from_bytes(bytes).expect("nonzero")
}

fn id_with_tag(tag: u8, n: u64) -> Id {
    let mut bytes = [0u8; 16];
    bytes[0] = tag;
    bytes[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(bytes).expect("nonzero")
}

fn routed_metric_key(org: Id, project: Id, slot: RouteSlot) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("smoke-metric-series-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Metric, &key) == slot {
            return key;
        }
    }
    unreachable!("routing hash reaches every slot")
}

#[allow(clippy::too_many_arguments)]
fn make_batch(
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
    slot: RouteSlot,
    batch_no: u64,
    owner_key: &[u8],
    admitted_ns: u64,
    samples: &[(i64, u64)],
) -> NormalizedBatch {
    let retain_until_ns = admitted_ns + 30 * 24 * 3600 * 1_000_000_000;
    let dedup_until_ns = admitted_ns + 7 * 24 * 3600 * 1_000_000_000;
    let records: Vec<Record> = samples
        .iter()
        .map(|&(time_ns, count)| Record {
            kind: Signal::Metric,
            owner_key: owner_key.to_vec(),
            time_ns,
            admitted_ns,
            retain_until_ns,
            payload: Payload::Sample(Value::Count(count)),
        })
        .collect();
    let consumption = QuotaConsumption::for_records(id_from_u8(0x42), &records);
    let text = format!("{{\"smoke_batch\":{batch_no},\"count\":{}}}", samples.len());
    let hash: BatchHash = hash_canonical(text.as_bytes()).expect("canonical json");
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot,
        batch: id_with_tag(0xB0, batch_no),
        hash,
        policy_epoch: 1,
        policy_hash: [0x55; 32],
        source_class: 2,
        consumption,
        admitted_ns,
        dedup_until_ns,
        records,
    }
}

fn scan_samples<X>(
    engine: &Engine<X>,
    ctx: &Ctx,
    read_scope: &Scope,
    project: Id,
    owner_key: &[u8],
) -> Result<Vec<(i64, Value)>, String>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let req = ScanRequest {
        projects: vec![project],
        signal: Signal::Metric,
        start_ns: 0,
        end_ns: i64::MAX / 2,
        selectors: vec![Selector::OwnerKey(owner_key.to_vec())],
        fence: ReadFence {
            min: Vec::new(),
            allow_partial: false,
            own_receipt: None,
        },
    };
    let mut scan = engine
        .scan(ctx, read_scope, req)
        .map_err(|f| format!("scan start failed: {f:?}"))?;
    let mut rows = Vec::new();
    while let Some(page) = scan
        .next_page(ctx)
        .map_err(|f| format!("scan next_page failed: {f:?}"))?
    {
        if let ColumnValues::Samples(vals) = page.values() {
            for (&t, v) in page.times().iter().zip(vals.iter()) {
                rows.push((t, v.clone()));
            }
        }
    }
    rows.sort_by_key(|(t, _)| *t);
    Ok(rows)
}

#[cfg(not(target_os = "linux"))]
mod fallback_disk {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use sp_durablefs::{DurableDisk, Owner};
    use sp_sim::{Disk, DiskResult, SimDisk, SimFile};

    #[derive(Clone)]
    pub struct SharedSimDisk(Arc<Mutex<SimDisk>>);

    impl SharedSimDisk {
        pub fn new(disk: SimDisk) -> Self {
            Self(Arc::new(Mutex::new(disk)))
        }
    }

    impl Disk for SharedSimDisk {
        type File = SimFile;

        fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
            self.0.lock().unwrap().create(path)
        }
        fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
            self.0.lock().unwrap().open(path)
        }
        fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
            self.0.lock().unwrap().write_all_at(file, offset, data)
        }
        fn read_exact_at(
            &mut self,
            file: Self::File,
            offset: u64,
            buf: &mut [u8],
        ) -> DiskResult<()> {
            self.0.lock().unwrap().read_exact_at(file, offset, buf)
        }
        fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
            self.0.lock().unwrap().sync_data(file)
        }
        fn sync_dir(&mut self, dir: &Path) -> DiskResult<()> {
            self.0.lock().unwrap().sync_dir(dir)
        }
        fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
            self.0.lock().unwrap().rename(from, to)
        }
        fn remove(&mut self, path: &Path) -> DiskResult<()> {
            self.0.lock().unwrap().remove(path)
        }
        fn len(&self, file: Self::File) -> DiskResult<u64> {
            self.0.lock().unwrap().len(file)
        }
        fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
            self.0.lock().unwrap().list(dir)
        }
        fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
            self.0.lock().unwrap().set_len(file, len)
        }
        fn bytes_submitted(&self) -> u64 {
            self.0.lock().unwrap().bytes_submitted()
        }
    }

    impl DurableDisk for SharedSimDisk {
        fn close(&mut self, file: Self::File) {
            self.0.lock().unwrap().close(file);
        }
        fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
            self.0.lock().unwrap().lock_owner(path)
        }
        fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
            self.0.lock().unwrap().list_other(dir)
        }
        fn domain_key(&self, dir: &Path) -> Option<String> {
            self.0.lock().unwrap().domain_key(dir)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_persistence_checks<X>(
    make_storage_disk: impl Fn(RouteSlot) -> X + Send + Sync + Clone + 'static,
    control_disk: X,
    reopen_control_disk: impl FnOnce(X) -> X,
    org_id: Id,
    proj_id: Id,
    source_id: Id,
    ingest_scope: &Scope,
    read_scope: &Scope,
    not_satisfied: &mut Vec<String>,
) -> BTreeMap<String, bool>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut persistence = BTreeMap::new();
    for k in [
        "hot-read",
        "flush",
        "compaction",
        "restart",
        "receipt-manifest-reconciles",
    ] {
        persistence.insert(k.to_owned(), false);
    }

    let admitted_ns: u64 = 1_700_000_000_000_000_000;
    let clock = Arc::new(SimClock::new(Wall::from_nanos(admitted_ns)));
    let ctx = Ctx::background();
    let slot = RouteSlot::new(0).expect("slot 0");
    let producer_id = id_from_u8(6);
    let cluster_id = id_with_tag(0xCC, 1);
    let ctl_group = id_with_tag(0xC0, 1);
    let owner_key = routed_metric_key(org_id, proj_id, slot);

    // 0. Open real sp-control ControlDomain and commit initial org book record.
    let ctl_cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 4,
            max_tail_bytes: 1024 * 1024,
        },
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut ctl = match ControlDomain::create(control_disk, Path::new("ctl"), ctl_cfg.clone()) {
        Ok(c) => c,
        Err(e) => {
            not_satisfied.push(format!("control create failed: {e:?}"));
            return persistence;
        }
    };
    let book_id = id_with_tag(0x20, 1);
    let ctl_cmd = Command {
        id: id_with_tag(0xA0, 1),
        issued_at_ns: admitted_ns as i64,
        scope: CommandScope::OrgScoped { org: org_id },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org: org_id,
            book_id,
            value: b"smoke-persisted-manifest-v1".to_vec(),
        },
    };
    let ctl_commit_ok = matches!(
        ctl.commit_command(ctl_cmd, admitted_ns as i64, 1),
        Ok((Outcome::Applied(_), _))
    );
    if !ctl_commit_ok {
        not_satisfied.push("control commit failed".to_owned());
        return persistence;
    }

    let open_engine = |incarnation: u64,
                       mk: &(dyn Fn(RouteSlot) -> X + Send + Sync)|
     -> Result<Arc<Engine<X>>, String> {
        let storage_limits = StorageLimits {
            loops: 1,
            wal_workers: 2,
            meta_workers: 2,
            read_workers: 2,
            segment_bytes: 4 << 20,
            ..StorageLimits::default()
        };
        let mk_disk = make_storage_disk.clone();
        let _ = mk;
        let factory: Box<dyn FnMut(RouteSlot) -> X + Send> = Box::new(mk_disk);
        let cfg = EngineConfig::new(
            "data".to_owned(),
            factory,
            clock.clone(),
            vec![slot],
            storage_limits,
            incarnation,
            SharedCrash::none(),
            ReadLimits::default(),
            Arc::new(NoGuard),
        );
        Engine::open(cfg).map_err(|f| format!("Engine::open failed: {f:?}"))
    };

    let engine = match open_engine(1, &make_storage_disk) {
        Ok(e) => e,
        Err(e) => {
            not_satisfied.push(e);
            return persistence;
        }
    };

    // 1. hot-read: append Batch 1 and scan BEFORE any cut.
    let batch1 = make_batch(
        org_id,
        proj_id,
        source_id,
        producer_id,
        slot,
        1,
        &owner_key,
        admitted_ns,
        &[
            (1_700_000_001_000_000_000, 10),
            (1_700_000_002_000_000_000, 20),
        ],
    );
    let r1: Receipt = match engine.append(&ctx, ingest_scope, &batch1) {
        Outcome::Applied(r) => r,
        other => {
            not_satisfied.push(format!(
                "persistence/hot-read: append batch1 failed: {other:?}"
            ));
            let _ = engine.close();
            return persistence;
        }
    };
    let hot_rows = scan_samples(&engine, &ctx, read_scope, proj_id, &owner_key);
    let hot_ok = hot_rows.as_ref().is_ok_and(|rows| {
        rows == &vec![
            (1_700_000_001_000_000_000, Value::Count(10)),
            (1_700_000_002_000_000_000, Value::Count(20)),
        ]
    });
    persistence.insert("hot-read".to_owned(), hot_ok);
    if !hot_ok {
        not_satisfied.push(format!("persistence/hot-read: mismatch: {hot_rows:?}"));
    }

    // 2. flush: seal Batch 1 into a durable immutable segment generation via cut_now.
    let cut1 = engine.cut_now(&ctx, slot);
    let flush_rows = scan_samples(&engine, &ctx, read_scope, proj_id, &owner_key);
    let flush_ok = cut1.as_ref().is_ok_and(Option::is_some)
        && flush_rows.as_ref().is_ok_and(|rows| rows.len() == 2);
    persistence.insert("flush".to_owned(), flush_ok);
    if !flush_ok {
        not_satisfied.push(format!(
            "persistence/flush: cut1={cut1:?}, rows={flush_rows:?}"
        ));
    }

    // 3. compaction: append Batch 2, cut a second sealed segment, and run compact_now merging both.
    let batch2 = make_batch(
        org_id,
        proj_id,
        source_id,
        producer_id,
        slot,
        2,
        &owner_key,
        admitted_ns + 1_000_000_000,
        &[
            (1_700_000_003_000_000_000, 30),
            (1_700_000_004_000_000_000, 40),
        ],
    );
    let r2: Receipt = match engine.append(&ctx, ingest_scope, &batch2) {
        Outcome::Applied(r) => r,
        other => {
            not_satisfied.push(format!(
                "persistence/compaction: append batch2 failed: {other:?}"
            ));
            let _ = engine.close();
            return persistence;
        }
    };
    let cut2 = engine.cut_now(&ctx, slot);
    let compact_rep = engine.compact_now(
        &ctx,
        slot,
        CompactionPolicy::compact_all(SegmentEncoding::default_pages_zstd()),
    );
    let expected_all = vec![
        (1_700_000_001_000_000_000, Value::Count(10)),
        (1_700_000_002_000_000_000, Value::Count(20)),
        (1_700_000_003_000_000_000, Value::Count(30)),
        (1_700_000_004_000_000_000, Value::Count(40)),
    ];
    let compact_rows = scan_samples(&engine, &ctx, read_scope, proj_id, &owner_key);
    let compact_ok = cut2.as_ref().is_ok_and(Option::is_some)
        && compact_rep.as_ref().is_ok_and(|opt| {
            opt.as_ref().is_some_and(|rep| {
                rep.stats.input_segments >= 2
                    && rep.stats.output_segments == 1
                    && rep.stats.output_rows == 4
            })
        })
        && compact_rows
            .as_ref()
            .is_ok_and(|rows| rows == &expected_all);
    persistence.insert("compaction".to_owned(), compact_ok);
    if !compact_ok {
        not_satisfied.push(format!(
            "persistence/compaction: cut2={cut2:?}, compact={compact_rep:?}, rows={compact_rows:?}"
        ));
    }

    // Record receipt reconciliation anchor in ControlDomain before restart.
    let ctl_cmd2 = Command {
        id: id_with_tag(0xA0, 2),
        issued_at_ns: (admitted_ns + 2_000_000_000) as i64,
        scope: CommandScope::OrgScoped { org: org_id },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org: org_id,
            book_id: id_with_tag(0x20, 2),
            value: format!(
                "r1={:?}:{},r2={:?}:{}",
                r1.cursor.group, r1.cursor.index, r2.cursor.group, r2.cursor.index
            )
            .into_bytes(),
        },
    };
    let ctl_commit2_ok = matches!(
        ctl.commit_command(ctl_cmd2, (admitted_ns + 2_000_000_000) as i64, 1),
        Ok((Outcome::Applied(_), _))
    );
    if !ctl_commit2_ok {
        not_satisfied
            .push("persistence/receipt-manifest-reconciles: control commit 2 failed".to_owned());
        let _ = engine.close();
        return persistence;
    }
    let pre_restart_ctl_index = ctl.state().applied_index();

    // 4. restart: close both Engine and ControlDomain, then reopen from persisted disk.
    if let Err(f) = engine.close() {
        not_satisfied.push(format!("persistence/restart: engine.close failed: {f:?}"));
        return persistence;
    }
    drop(engine);

    let ctl_disk_after = match ctl.into_disk() {
        Ok(d) => reopen_control_disk(d),
        Err(e) => {
            not_satisfied.push(format!(
                "persistence/restart: control into_disk failed: {e:?}"
            ));
            return persistence;
        }
    };
    let reopened_ctl = ControlDomain::open_existing(ctl_disk_after, Path::new("ctl"), ctl_cfg);
    let reopened_engine = open_engine(2, &make_storage_disk);

    match (reopened_ctl, reopened_engine) {
        (Ok((ctl2, _rep)), Ok(eng2)) => {
            let restart_rows = scan_samples(&eng2, &ctx, read_scope, proj_id, &owner_key);
            let restart_ok = restart_rows
                .as_ref()
                .is_ok_and(|rows| rows == &expected_all)
                && ctl2.state().applied_index() == pre_restart_ctl_index
                && pre_restart_ctl_index == 2;
            persistence.insert("restart".to_owned(), restart_ok);
            if !restart_ok {
                not_satisfied.push(format!(
                    "persistence/restart: rows={restart_rows:?}, ctl_idx={} vs {pre_restart_ctl_index}",
                    ctl2.state().applied_index()
                ));
            }

            // 5. receipt-manifest-reconciles: lookup both durable receipts after restart,
            // verify retry dedup returns identical r1, and verify control state matches.
            let look1 = eng2.lookup_receipt(
                &ctx,
                ingest_scope,
                &ReceiptRequest {
                    project: proj_id,
                    source: source_id,
                    producer: producer_id,
                    slot,
                    batch: batch1.batch,
                    original_hash: batch1.hash,
                },
            );
            let look2 = eng2.lookup_receipt(
                &ctx,
                ingest_scope,
                &ReceiptRequest {
                    project: proj_id,
                    source: source_id,
                    producer: producer_id,
                    slot,
                    batch: batch2.batch,
                    original_hash: batch2.hash,
                },
            );
            let retry1 = eng2.append(&ctx, ingest_scope, &batch1);
            let reconcile_ok = look1.as_ref().is_ok_and(|got| got == &r1)
                && look2.as_ref().is_ok_and(|got| got == &r2)
                && matches!(retry1, Outcome::Applied(ref got) if got == &r1)
                && ctl2.state().applied_index() == pre_restart_ctl_index;
            persistence.insert("receipt-manifest-reconciles".to_owned(), reconcile_ok);
            if !reconcile_ok {
                not_satisfied.push(format!(
                    "persistence/receipt-manifest-reconciles: look1={look1:?}, look2={look2:?}, retry1={retry1:?}"
                ));
            }
            let _ = eng2.close();
        }
        (ctl_res, eng_res) => {
            not_satisfied.push(format!(
                "persistence/restart: reopen failed ctl={} eng={}",
                ctl_res.is_ok(),
                eng_res.is_ok()
            ));
        }
    }

    persistence
}

/// Executes REAL persisted-path + isolation smoke checks over `sp-storage`, `sp-control`,
/// `sp-durablefs`, `sp-auth`, `sp-query`, and `sp-rules` (`C06-4`, `D7.2-12`, `O24-1`, `O25-1`).
pub fn run_smoke(registry: &Registry) -> SmokeReport {
    run_smoke_with_root(registry, None)
}

/// Same as [`run_smoke`], additionally inspecting `workspace_root` crate manifests to verify
/// `no-production-path-reaches-an-oracle`.
pub fn run_smoke_with_root(registry: &Registry, workspace_root: Option<&Path>) -> SmokeReport {
    let mut not_satisfied = Vec::new();

    let org_id = id_from_u8(1);
    let proj_ok = id_from_u8(2);
    let proj_foreign = id_from_u8(3);
    let group_id = id_from_u8(4);
    let rule_id = id_from_u8(5);
    let source_id = id_from_u8(7);

    let clock = SimClock::new(Wall::from_nanos(1_000_000_000));
    let mut auth_store = InMemoryAuthStore::new();
    let mut org = OrgRecord::new(org_id);
    org.projects.insert(
        proj_ok,
        ProjectRecord {
            id: proj_ok,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    org.projects.insert(
        proj_foreign,
        ProjectRecord {
            id: proj_foreign,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    let _ = auth_store.put_org(org);
    let auth = AuthService::new(
        auth_store,
        TokenHashKey::from_bytes([7u8; 32]),
        SessionConfig::default(),
        ThrottleConfig::default(),
    );

    let read_scope = auth
        .authorize_worker(org_id, &[proj_ok], Permission::TelemetryRead, &clock)
        .ok();
    let ingest_scope = auth
        .authorize_source_ingest(org_id, proj_ok, source_id, &clock)
        .ok();

    // Real persisted-path checks (`sp-storage` + `sp-control` + `sp-durablefs`).
    let persistence = match (ingest_scope.as_ref(), read_scope.as_ref()) {
        (Some(ing), Some(rd)) => {
            #[cfg(target_os = "linux")]
            {
                let seq = SMOKE_SEQ.fetch_add(1, Ordering::Relaxed);
                let root =
                    std::env::temp_dir().join(format!("sp-smoke-{}-{seq}", std::process::id()));
                let storage_root = root.join("storage");
                let ctl_root = root.join("control");
                let _ = fs::create_dir_all(&storage_root);
                let _ = fs::create_dir_all(&ctl_root);
                let storage_root_cl = storage_root.clone();
                let ctl_root_cl = ctl_root.clone();
                let res = match sp_durablefs::LinuxDisk::new(&ctl_root) {
                    Ok(ctl_disk) => run_persistence_checks(
                        move |_slot| {
                            sp_durablefs::LinuxDisk::new(&storage_root_cl)
                                .expect("LinuxDisk::new storage")
                        },
                        ctl_disk,
                        move |_old| {
                            sp_durablefs::LinuxDisk::new(&ctl_root_cl)
                                .expect("LinuxDisk::new control reopen")
                        },
                        org_id,
                        proj_ok,
                        source_id,
                        ing,
                        rd,
                        &mut not_satisfied,
                    ),
                    Err(e) => {
                        not_satisfied.push(format!("LinuxDisk::new failed: {e}"));
                        BTreeMap::new()
                    }
                };
                let _ = fs::remove_dir_all(&root);
                res
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = SMOKE_SEQ.fetch_add(1, Ordering::Relaxed);
                let storage_disk = fallback_disk::SharedSimDisk::new(sp_sim::SimDisk::standalone(
                    sp_sim::DiskConfig::default(),
                    sp_sim::Seed(20261110),
                ));
                let control_disk = fallback_disk::SharedSimDisk::new(sp_sim::SimDisk::standalone(
                    sp_sim::DiskConfig::default(),
                    sp_sim::Seed(20261111),
                ));
                run_persistence_checks(
                    move |_slot| storage_disk.clone(),
                    control_disk,
                    |d| d,
                    org_id,
                    proj_ok,
                    source_id,
                    ing,
                    rd,
                    &mut not_satisfied,
                )
            }
        }
        _ => {
            not_satisfied.push("failed to authorize smoke ingest/read scopes".to_owned());
            BTreeMap::new()
        }
    };

    let mut isolation = BTreeMap::new();
    let limits = QueryLimits::default();
    let pool = Arc::new(MemoryPool::new(limits.global_memory_bytes));
    let fs_id = registry
        .default_feature_set_id(PROFILE_PROMQL_3_13_5)
        .unwrap_or_default();

    // 1. foreign-project-fails-closed
    let foreign_ok = read_scope.as_ref().is_some_and(|scope| {
        let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
        let metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
        let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
        let req = QueryRequest {
            language: Language::PromQL,
            profile: PROFILE_PROMQL_3_13_5.to_owned(),
            feature_set: fs_id.clone(),
            expression: "up".to_owned(),
            projects: vec![proj_foreign],
            evaluation: QueryEvaluation {
                instant: true,
                time_ns: 10_000_000_000,
                start_ns: 0,
                end_ns: 0,
                step_ns: 0,
            },
            allow_partial: false,
            order: LogOrder::Backward,
            limit: 10,
            budget: RequestBudget::default(),
            restricted_source: None,
            min_cursors: Vec::new(),
        };
        matches!(
            execute_query(
                scope,
                &req,
                registry,
                &limits,
                &pool,
                &reval,
                clock.now_mono(),
                &metrics,
                &logs,
            ),
            Err(QueryError::Fault(f)) if f.code() == Code::NotFound
        )
    });
    isolation.insert("foreign-project-fails-closed".to_owned(), foreign_ok);
    if !foreign_ok {
        not_satisfied.push("isolation/foreign-project-fails-closed: failed".to_owned());
    }

    // 2. revocation-during-compute
    let revocation_ok = read_scope.as_ref().is_some_and(|scope| {
        let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
        reval.revoke_principal(scope.principal());
        let src = MemoryMetricSource::new(proj_ok, Vec::new());
        let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
        metrics.insert(proj_ok, &src);
        let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
        let req = QueryRequest {
            language: Language::PromQL,
            profile: PROFILE_PROMQL_3_13_5.to_owned(),
            feature_set: fs_id.clone(),
            expression: "up".to_owned(),
            projects: vec![proj_ok],
            evaluation: QueryEvaluation {
                instant: true,
                time_ns: 10_000_000_000,
                start_ns: 0,
                end_ns: 0,
                step_ns: 0,
            },
            allow_partial: false,
            order: LogOrder::Backward,
            limit: 10,
            budget: RequestBudget::default(),
            restricted_source: None,
            min_cursors: Vec::new(),
        };
        matches!(
            execute_query(
                scope,
                &req,
                registry,
                &limits,
                &pool,
                &reval,
                clock.now_mono(),
                &metrics,
                &logs,
            ),
            Err(QueryError::Fault(f)) if f.code() == Code::NotFound
        )
    });
    isolation.insert("revocation-during-compute".to_owned(), revocation_ok);
    if !revocation_ok {
        not_satisfied.push("isolation/revocation-during-compute: failed".to_owned());
    }

    // 3. cancellation-releases-everything
    let cancel_ok = {
        let small_pool = Arc::new(MemoryPool::new(1 << 20));
        let cancelled_checked = {
            let acct = QueryAccount::new(Arc::clone(&small_pool), 512 << 10);
            let reserved = acct.reserve(64 << 10).is_ok();
            acct.cancel();
            let stopped = matches!(acct.check(), Err(f) if f.code() == Code::Cancelled);
            reserved && stopped
        };
        cancelled_checked && small_pool.snapshot().0 == 0
    };
    isolation.insert("cancellation-releases-everything".to_owned(), cancel_ok);
    if !cancel_ok {
        not_satisfied.push("isolation/cancellation-releases-everything: failed".to_owned());
    }

    // 4. complete-rules-never-use-partial-data
    let rules_partial_ok = read_scope.as_ref().is_some_and(|scope| {
        let reval = AtomicEpochRevalidator::new(PolicyEpoch::new(1));
        let fencer = StaticFencer::new(group_id, 1);
        let lease = FenceToken {
            group: group_id,
            term: 1,
            leader_id: id_from_u8(9),
        };
        let store = InMemoryRuleStore::new();
        let evaluator = RuleEvaluator::new(registry.clone(), limits.clone(), Arc::clone(&pool));
        let rule = Rule {
            id: rule_id,
            project: proj_ok,
            version: 1,
            kind: RuleKind::Alert,
            profile: PROFILE_PROMQL_3_13_5.to_owned(),
            feature_set: fs_id.clone(),
            expression: "up > 0".to_owned(),
            interval_ns: 10_000_000_000,
            for_ns: 0,
            keep_firing_for_ns: 0,
            missing_data: MissingData::Unknown,
            severity: "critical".to_owned(),
            record_name: String::new(),
            labels: Vec::new(),
            budget: RequestBudget::default(),
        };
        let mut partial_src = MemoryMetricSource::new(
            proj_ok,
            vec![Series {
                project: proj_ok,
                labels: vec![Label {
                    name: "__name__".to_owned(),
                    value: "up".to_owned(),
                }],
                samples: vec![Sample::from_f64(100_000_000_000, 1.0)],
                drop_name: false,
            }],
        );
        partial_src.partial = true;
        let mut metrics: BTreeMap<Id, &dyn MetricSource> = BTreeMap::new();
        metrics.insert(proj_ok, &partial_src);
        let logs: BTreeMap<Id, &dyn LogSource> = BTreeMap::new();
        match evaluator.evaluate(
            scope,
            &rule,
            100_000_000_000,
            100_000_000_000,
            clock.now_mono(),
            lease,
            &store,
            Some(&fencer),
            &NoopEvidenceChecker,
            &reval,
            &metrics,
            &logs,
        ) {
            Ok(ev) => {
                let mut firing_state = sp_rules::RuleState::empty(org_id, proj_ok, rule_id);
                firing_state.version = 1;
                firing_state.definition = rule.digest();
                firing_state.series.insert(
                    "__name__=up".to_owned(),
                    sp_rules::SeriesState {
                        labels: vec![Label {
                            name: "__name__".to_owned(),
                            value: "up".to_owned(),
                        }],
                        phase: AlertPhase::Firing,
                        since_ns: 90_000_000_000,
                        recovery_since_ns: 0,
                    },
                );
                ev.outcome == EvalOutcome::Unknown
                    && sp_rules::reduce(&firing_state, &ev, &rule).is_ok_and(|tr| {
                        tr.state.series.get("__name__=up").map(|s| s.phase)
                            == Some(AlertPhase::Firing)
                    })
            }
            Err(_) => false,
        }
    });
    isolation.insert(
        "complete-rules-never-use-partial-data".to_owned(),
        rules_partial_ok,
    );
    if !rules_partial_ok {
        not_satisfied.push("isolation/complete-rules-never-use-partial-data: failed".to_owned());
    }

    // 5. no-production-path-reaches-an-oracle: check ALL production crate manifests present under
    // `<root>/crates/*/Cargo.toml` (requiring at minimum `sp-query` and `sp-rules`).
    let closure_ok = match workspace_root {
        Some(root) => {
            let required = ["crates/sp-query/Cargo.toml", "crates/sp-rules/Cargo.toml"];
            if required.iter().all(|rel| root.join(rel).is_file()) {
                let mut offenders = Vec::new();
                if let Ok(entries) = fs::read_dir(root.join("crates")) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name_str = name.to_string_lossy();
                        if matches!(name_str.as_ref(), "sp-conformance" | "soundpost-querycheck") {
                            continue;
                        }
                        let manifest = entry.path().join("Cargo.toml");
                        if !manifest.is_file() {
                            continue;
                        }
                        match fs::read_to_string(&manifest) {
                            Ok(txt) => {
                                if txt.contains("sp-conformance")
                                    || txt.contains("soundpost-querycheck")
                                {
                                    offenders.push(format!("crates/{name_str}/Cargo.toml"));
                                }
                            }
                            Err(e) => {
                                offenders.push(format!("crates/{name_str}/Cargo.toml ({e})"));
                            }
                        }
                    }
                }
                if !offenders.is_empty() {
                    offenders.sort();
                    not_satisfied.push(format!(
                        "isolation/no-production-path-reaches-an-oracle: forbidden dependency in {}",
                        offenders.join(", ")
                    ));
                    false
                } else {
                    true
                }
            } else {
                not_satisfied.push(format!(
                    "isolation/no-production-path-reaches-an-oracle: Cargo manifests not found under {}",
                    root.display()
                ));
                false
            }
        }
        None => {
            not_satisfied.push(
                "isolation/no-production-path-reaches-an-oracle: workspace root not provided"
                    .to_owned(),
            );
            false
        }
    };
    isolation.insert(
        "no-production-path-reaches-an-oracle".to_owned(),
        closure_ok,
    );

    let profiles_checked: Vec<String> = registry.profiles().into_iter().map(|p| p.id).collect();
    let all_persistence = persistence.len() == 5 && persistence.values().all(|&v| v);
    let all_isolation = isolation.len() == 5 && isolation.values().all(|&v| v);
    #[cfg(target_os = "linux")]
    let storage = "real".to_owned();
    #[cfg(not(target_os = "linux"))]
    let storage = "sim".to_owned();

    SmokeReport {
        passed: profiles_checked.len() == 3
            && all_persistence
            && all_isolation
            && not_satisfied.is_empty(),
        storage,
        control: "real".to_owned(),
        persistence,
        isolation,
        not_satisfied,
        profiles_checked,
    }
}
