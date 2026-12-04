//! Deterministic simulation tests for local sealed-segment compaction (`design` §7.3;
//! `plan2` Task 2.20; obligation `D7.3-10`; suite `compact-sim`).
//!
//! Proves under seeded deterministic simulation (`SP_SIM_EVIDENCE` / `SP_SIM_CAMPAIGN`):
//! 1. Two independent voters applying the same log under different cut & compaction schedules
//!    (uncompacted vs multi-pass `PagesV1`/`PagesZstdV1` compacted) answer every scan identically.
//! 2. A stalled off-owner compaction worker never blocks live appends, cuts, or active scans on
//!    the same voter; active scans pinned to the pre-compaction view finish safely and superseded
//!    files are reclaimed only after the pin drops.
//! 3. A crash (`SimDisk::crash` with `Lose` / `Keep` / `Subset`) at every single disk operation
//!    boundary of compaction leaves either the intact old generation or the intact new generation,
//!    with 100% identical logical rows and receipts, and converges cleanly on rerun.

mod erase_support;
mod group_support;
mod read_support;

use std::collections::BTreeSet;
use std::sync::Arc;

use group_support::{ADMITTED, RETAIN, Tenant, batch, batch_id, probe, sim_disk, slot};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    CounterResetHint, HistogramFlavor, HistogramSpan, IntegerBuckets, NativeHistogram,
    NormalizedBatch, Outcome, Payload, Receipt, Record, RouteSlot, STALE_NAN_BITS, Signal, Value,
};
use sp_sim::{CrashPolicy, Rng, Seed, SimDisk, SimRng, Suite, World, WorldConfig, sim};
use sp_storage::compact::CompactionPolicy;
use sp_storage::deny::DenyEpoch;
use sp_storage::entry::encode_batch;
use sp_storage::erase_guard::NoGuard;
use sp_storage::group::OpMeta;
use sp_storage::meta::ReceiptKey;
use sp_storage::segment::SegmentEncoding;
use sp_storage::sim_suite::{ProbeState, SharedDisk, SimEvent, SimGroup, SimGroupConfig};
use sp_storage::view::StoredRecord;

const SLOT_NO: u16 = 17;
const BASE_TIME: i64 = 1_700_000_000_000_000_000;

fn routed_key(t: &Tenant, s: RouteSlot, kind: Signal, prefix: &str, ordinal: usize) -> Vec<u8> {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("{prefix}-{i}").into_bytes();
        if RouteSlot::owner(&t.org, &t.project, kind, &key) == s {
            if seen == ordinal {
                return key;
            }
            seen += 1;
        }
    }
    unreachable!("routing hash reaches every slot")
}

fn op_meta(t: &Tenant) -> OpMeta {
    OpMeta {
        scope: t.scope(),
        org: t.org,
        project: t.project,
        source: t.source,
    }
}

fn open_voter(
    disk: &SharedDisk<SimDisk>,
    dir: &str,
    s: RouteSlot,
    world: &World<SimEvent>,
    state: &Arc<ProbeState>,
    deny: Arc<DenyEpoch>,
) -> Result<SimGroup, String> {
    SimGroup::open(
        probe(disk, state),
        dir,
        &SimGroupConfig {
            slot: s,
            incarnation: world.incarnation(),
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            acknowledge: false,
        },
        deny,
        Arc::new(world.clock().clone()),
    )
    .map_err(|e| format!("open {dir}: {e}"))
}

fn make_hist(rng: &mut SimRng) -> NativeHistogram {
    let hints = [
        CounterResetHint::Unknown,
        CounterResetHint::Reset,
        CounterResetHint::NotReset,
        CounterResetHint::Gauge,
    ];
    let hint = hints[rng.below(4) as usize];
    let stale = rng.below(3) == 0;
    let float_flavor = rng.below(2) == 0;
    if float_flavor {
        NativeHistogram {
            schema: 3,
            zero_threshold_bits: 1e-6f64.to_bits(),
            sum_bits: if stale {
                STALE_NAN_BITS
            } else {
                (rng.below(10_000) as f64 + 0.125).to_bits()
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: 0,
                length: 2,
            }],
            negative_spans: Vec::new(),
            custom_bounds_bits: Vec::new(),
            stale,
            flavor: HistogramFlavor::Float {
                count_bits: 3.75f64.to_bits(),
                zero_count_bits: (-0.0f64).to_bits(),
                positive_buckets: vec![1.5f64.to_bits(), 2.25f64.to_bits()],
                negative_buckets: Vec::new(),
            },
        }
    } else {
        NativeHistogram {
            schema: 2,
            zero_threshold_bits: 0.001f64.to_bits(),
            sum_bits: if stale {
                STALE_NAN_BITS
            } else {
                0x7ff8_0000_0000_0001
            },
            reset_hint: hint,
            positive_spans: vec![HistogramSpan {
                offset: -1,
                length: 2,
            }],
            negative_spans: Vec::new(),
            custom_bounds_bits: Vec::new(),
            stale,
            flavor: HistogramFlavor::Integer {
                count: (1u64 << 53) + 100,
                zero_count: (1u64 << 53) + rng.below(100),
                positive_buckets: IntegerBuckets::Delta(vec![10, -4]),
                negative_buckets: IntegerBuckets::Delta(Vec::new()),
            },
        }
    }
}

struct Workload {
    metric_keys: Vec<Vec<u8>>,
    log_keys: Vec<Vec<u8>>,
    replay_keys: Vec<Vec<u8>>,
    batches: Vec<NormalizedBatch>,
}

fn generate_workload(t: &Tenant, s: RouteSlot, rng: &mut SimRng, count: usize) -> Workload {
    let metric_keys = vec![
        routed_key(t, s, Signal::Metric, "cpu", 0),
        routed_key(t, s, Signal::Metric, "hist", 0),
    ];
    let log_keys = vec![
        routed_key(t, s, Signal::Log, "app", 0),
        routed_key(t, s, Signal::Log, "dup", 0),
    ];
    let replay_keys = vec![routed_key(t, s, Signal::ReplayChunk, "chk", 0)];

    // Build a seeded permutation of distinct timestamps so samples arrive out of order across cuts
    // without generating conflicting metric values at the exact same `(series, time_ns)`.
    let mut offsets: Vec<i64> = (1..=(count as i64)).map(|k| k * 1_000_000).collect();
    for i in (1..offsets.len()).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        offsets.swap(i, j);
    }

    let mut batches = Vec::with_capacity(count);
    for (idx, &offset) in offsets.iter().enumerate() {
        let i = (idx as u64) + 1;
        let t_ns = BASE_TIME + offset;
        let sample = match rng.below(5) {
            0 => Value::Float {
                bits: (-0.0f64).to_bits(),
            },
            1 => Value::Float {
                bits: STALE_NAN_BITS,
            },
            2 => Value::Float {
                bits: 0x7ff8_dead_0000_0000 | i,
            },
            3 => Value::Count((1u64 << 53) + rng.below(1000)),
            _ => Value::Histogram(Box::new(make_hist(rng))),
        };
        let recs = vec![
            Record {
                kind: Signal::Metric,
                owner_key: metric_keys[(i as usize) % metric_keys.len()].clone(),
                time_ns: t_ns,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: Payload::Sample(sample),
            },
            // Legitimate duplicate log line (same timestamp & body across different batches).
            Record {
                kind: Signal::Log,
                owner_key: log_keys[1].clone(),
                time_ns: BASE_TIME + 5_000_000,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: Payload::Body(b"duplicate-log-event".to_vec()),
            },
            // Same-batch out-of-order log pair on the same owner_key (exercises Handle::records
            // `(index, record_no)` determinism across uncompacted vs time-sorted compacted segments).
            Record {
                kind: Signal::Log,
                owner_key: log_keys[0].clone(),
                time_ns: t_ns + 500,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: Payload::Body(format!("event-{i}-hi-{}", rng.below(8)).into_bytes()),
            },
            Record {
                kind: Signal::Log,
                owner_key: log_keys[0].clone(),
                time_ns: t_ns + 100,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: Payload::Body(format!("event-{i}-lo-{}", rng.below(8)).into_bytes()),
            },
            Record {
                kind: Signal::ReplayChunk,
                owner_key: replay_keys[0].clone(),
                time_ns: BASE_TIME + (i as i64) * 500_000,
                admitted_ns: ADMITTED,
                retain_until_ns: RETAIN,
                payload: Payload::Body(format!("ckpt-{i}").into_bytes()),
            },
        ];
        batches.push(batch(t, s, i, i, recs));
    }
    Workload {
        metric_keys,
        log_keys,
        replay_keys,
        batches,
    }
}

fn apply_batch(
    world: &mut World<SimEvent>,
    group: &mut SimGroup,
    t: &Tenant,
    token: u64,
    b: &NormalizedBatch,
) -> Result<Receipt, String> {
    group.propose(world, token, op_meta(t), encode_batch(b));
    group.run(world);
    let replies = group.take_replies();
    match replies.into_iter().find(|(tok, _)| *tok == token) {
        Some((_, Outcome::Applied(r))) => Ok(r),
        other => Err(format!("batch {token} answered {other:?}")),
    }
}

type ScanSnapshot = Vec<(Signal, Vec<u8>, Vec<StoredRecord>)>;

fn full_scope(t: &Tenant) -> Scope {
    issue_scope(
        t.org,
        t.source,
        PolicyEpoch::new(1),
        &[
            (t.project, Permission::TelemetryIngest),
            (t.project, Permission::TelemetryRead),
            (t.project, Permission::ReplayRead),
            (t.project, Permission::ProfilesRead),
        ],
        &[],
    )
}

fn snapshot_all_scans(group: &SimGroup, t: &Tenant, wl: &Workload) -> Result<ScanSnapshot, String> {
    let handle = group.handle(full_scope(t));
    let mut out = Vec::new();
    for k in &wl.metric_keys {
        let recs = handle
            .records(t.project, Signal::Metric, k)
            .map_err(|e| format!("metric scan: {e}"))?;
        out.push((Signal::Metric, k.clone(), recs));
    }
    for k in &wl.log_keys {
        let recs = handle
            .records(t.project, Signal::Log, k)
            .map_err(|e| format!("log scan: {e}"))?;
        out.push((Signal::Log, k.clone(), recs));
    }
    for k in &wl.replay_keys {
        let recs = handle
            .records(t.project, Signal::ReplayChunk, k)
            .map_err(|e| format!("replay scan: {e}"))?;
        out.push((Signal::ReplayChunk, k.clone(), recs));
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------
// Test 1: Two voters with different compaction states answer every scan identically

fn two_voters_scenario(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.fork("two-voters").rng();
    let t = Tenant::new();
    let s = slot(SLOT_NO);
    let wl = generate_workload(&t, s, &mut rng, 8);

    let (disk_a, _) = sim_disk(seed.fork("disk-a").0);
    let (disk_b, _) = sim_disk(seed.fork("disk-b").0);
    let mut world_a: World<SimEvent> = World::new(seed.fork("world-a"), WorldConfig::default());
    let mut world_b: World<SimEvent> = World::new(seed.fork("world-b"), WorldConfig::default());

    let mut voter_a = open_voter(
        &disk_a,
        "va/g17",
        s,
        &world_a,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )?;
    let mut voter_b = open_voter(
        &disk_b,
        "vb/g17",
        s,
        &world_b,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )?;

    for (ix, b) in wl.batches.iter().enumerate() {
        let tok = (ix as u64) + 1;
        let ra = apply_batch(&mut world_a, &mut voter_a, &t, tok, b)?;
        let rb = apply_batch(&mut world_b, &mut voter_b, &t, tok, b)?;
        if ra.cursor.index != rb.cursor.index {
            return Err(format!("cursor mismatch at {tok}: {ra:?} vs {rb:?}"));
        }

        // Voter A cuts rarely (keeps rows in window + uncompacted RowsV1 segments).
        if ix == 2 || ix == 5 {
            voter_a
                .cut_now(&mut world_a)
                .map_err(|e| format!("voter A cut: {e}"))?;
        }
        // Voter B cuts frequently and compacts aggressively with alternating PagesV1 / PagesZstdV1.
        if ix % 2 == 1 || rng.below(3) == 0 {
            voter_b
                .cut_now(&mut world_b)
                .map_err(|e| format!("voter B cut: {e}"))?;
        }
        if ix == 3 {
            let _ = voter_b
                .compact_now(CompactionPolicy::compact_all(
                    SegmentEncoding::default_pages(),
                ))
                .map_err(|e| format!("voter B compact pass 1: {e}"))?;
        }
        if ix == 6 {
            let _ = voter_b
                .compact_now(CompactionPolicy::compact_all(
                    SegmentEncoding::default_pages_zstd(),
                ))
                .map_err(|e| format!("voter B compact pass 2: {e}"))?;
            let _ = voter_b
                .reclaim_compacted(&NoGuard)
                .map_err(|e| format!("voter B reclaim: {e}"))?;
        }

        // At EVERY step while the two voters have completely different segment/window/compaction
        // states, every scan on every signal and key MUST return identical rows!
        let scan_a = snapshot_all_scans(&voter_a, &t, &wl)?;
        let scan_b = snapshot_all_scans(&voter_b, &t, &wl)?;
        if scan_a != scan_b {
            return Err(format!("voters diverged at step {tok}"));
        }
    }

    // Final compaction on voter B + reopen both voters and verify identical scans.
    voter_b
        .cut_now(&mut world_b)
        .map_err(|e| format!("voter B final cut: {e}"))?;
    voter_b
        .compact_now(CompactionPolicy::compact_all(
            SegmentEncoding::default_pages_zstd(),
        ))
        .map_err(|e| format!("voter B final compact: {e}"))?;
    voter_b
        .reclaim_compacted(&NoGuard)
        .map_err(|e| format!("voter B final reclaim: {e}"))?;

    let final_a = snapshot_all_scans(&voter_a, &t, &wl)?;
    let final_b = snapshot_all_scans(&voter_b, &t, &wl)?;
    if final_a != final_b {
        return Err("voters diverged after final compaction".to_owned());
    }
    if voter_a.view().segments.segments.len() == voter_b.view().segments.segments.len()
        && !voter_a.view().window.rows().is_empty()
    {
        // Window differs even if segment counts happen to match.
    }
    drop(voter_a);
    drop(voter_b);

    let reopened_a = open_voter(
        &disk_a,
        "va/g17",
        s,
        &world_a,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )?;
    let reopened_b = open_voter(
        &disk_b,
        "vb/g17",
        s,
        &world_b,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )?;
    let reopen_scan_a = snapshot_all_scans(&reopened_a, &t, &wl)?;
    let reopen_scan_b = snapshot_all_scans(&reopened_b, &t, &wl)?;
    if reopen_scan_a != reopen_scan_b || reopen_scan_a != final_a {
        return Err("reopened voters diverged".to_owned());
    }
    Ok(())
}

// obligation: D7.3-10 kind=sim suite=compact-sim
#[test]
fn two_voters_with_different_compaction_states_answer_every_scan_identically() {
    let suite = Suite::new("compact-sim", two_voters_scenario);
    sim::evidence(&suite, 0..16);
}

// ------------------------------------------------------------------------------------------------
// Test 2: Compaction runs beside appends and scans without blocking them (stalled worker)

fn nonblocking_compaction_scenario(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed();
    let mut rng = seed.fork("nonblock").rng();
    let t = Tenant::new();
    let s = slot(SLOT_NO);
    let wl = generate_workload(&t, s, &mut rng, 8);

    let (disk, _) = sim_disk(seed.fork("disk").0);
    let mut gworld: World<SimEvent> = World::new(seed.fork("world"), WorldConfig::default());
    let mut group = open_voter(
        &disk,
        "nb/g17",
        s,
        &gworld,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )?;

    // Seed first 4 batches across 4 separate cuts.
    for (i, b) in wl.batches.iter().enumerate().take(4) {
        apply_batch(&mut gworld, &mut group, &t, (i as u64) + 1, b)?;
        group
            .cut_now(&mut gworld)
            .map_err(|e| format!("initial cut {i}: {e}"))?;
    }
    let pre_compact_rows = snapshot_all_scans(&group, &t, &wl)?;

    // Pin an active scan handle on the pre-compaction view BEFORE starting compaction.
    let pinned_scan = group.handle(full_scope(&t));
    let pre_era = group.view().era;

    // Start compaction Phase 1 off-owner and STALL the worker before Phase 2!
    let prepared = group
        .start_compaction(CompactionPolicy::compact_all(
            SegmentEncoding::default_pages_zstd(),
        ))
        .map_err(|e| format!("start_compaction: {e}"))?
        .ok_or_else(|| "expected eligible compaction plan".to_owned())?;

    // WHILE the compaction worker is stalled:
    // 1. Live appends complete without blocking!
    // 2. A live cut completes without blocking!
    // 3. Scans (both pinned pre-compaction and fresh handles) complete without blocking!
    for (i, b) in wl.batches.iter().enumerate().skip(4).take(4) {
        apply_batch(&mut gworld, &mut group, &t, (i as u64) + 1, b)?;
        if i == 5 {
            group
                .cut_now(&mut gworld)
                .map_err(|e| format!("live cut during stalled compaction: {e}"))?;
        }
    }
    let live_rows_before_finish = snapshot_all_scans(&group, &t, &wl)?;

    // Now the stalled compaction worker resumes Phase 2 and publishes!
    let report = group
        .finish_compaction(prepared)
        .map_err(|e| format!("finish_compaction: {e}"))?
        .ok_or_else(|| "compaction should publish cleanly alongside newer cuts".to_owned())?;
    if report.stats.input_segments <= report.stats.output_segments {
        return Err(format!(
            "compaction did not reduce segment count: {report:?}"
        ));
    }
    if group.view().era != pre_era {
        return Err("compaction must not bump era and invalidate active scans".to_owned());
    }

    // While `pinned_scan` is still alive, reclamation MUST keep the superseded pre-compaction files!
    let reclaimed_while_pinned = group
        .reclaim_compacted(&NoGuard)
        .map_err(|e| format!("reclaim while pinned: {e}"))?;
    if reclaimed_while_pinned != 0 {
        return Err(format!(
            "reclaimed {reclaimed_while_pinned} files while pre-compaction scan was still pinned!"
        ));
    }

    // The active scan pinned BEFORE compaction MUST still finish reading its exact pre-compaction view!
    for (sig, key, expected) in &pre_compact_rows {
        let got = pinned_scan
            .records(t.project, *sig, key)
            .map_err(|e| format!("pinned scan after compaction: {e}"))?;
        if got != *expected {
            return Err(format!("pinned scan diverged for {sig:?}"));
        }
    }

    // Fresh scans see ALL rows (both compacted old segments AND newer segments/window rows written during stall).
    let live_rows_after_finish = snapshot_all_scans(&group, &t, &wl)?;
    if live_rows_after_finish != live_rows_before_finish {
        return Err("fresh scan diverged after compaction finished".to_owned());
    }

    // Dropping the pinned scan unpins superseded segments so reclamation cleans them all up.
    drop(pinned_scan);
    let reclaimed_after_drop = group
        .reclaim_compacted(&NoGuard)
        .map_err(|e| format!("reclaim after drop: {e}"))?;
    if reclaimed_after_drop != report.stats.input_segments {
        return Err(format!(
            "expected {} reclaimed files after pin drop, got {reclaimed_after_drop}",
            report.stats.input_segments
        ));
    }
    Ok(())
}

// obligation: D7.3-10 kind=sim suite=compact-sim
#[test]
fn compaction_runs_beside_appends_and_scans_without_blocking_them() {
    let suite = Suite::new("compact-sim", nonblocking_compaction_scenario);
    sim::evidence(&suite, 0..16);
}

// ------------------------------------------------------------------------------------------------
// Test 3: Crash at every disk operation boundary of compaction leaves old or new generation

fn run_crash_case(seed: u64, stop: Option<u64>, policy: CrashPolicy) -> Result<u64, String> {
    let t = Tenant::new();
    let s = slot(SLOT_NO);
    let mut rng = Seed(seed).fork("crash-wl").rng();
    let wl = generate_workload(&t, s, &mut rng, 4);

    let (disk, _) = sim_disk(seed);
    let mut world: World<SimEvent> = World::new(Seed(seed), WorldConfig::default());
    let state = ProbeState::new();
    let mut group = open_voter(
        &disk,
        "cr/g17",
        s,
        &world,
        &state,
        Arc::new(DenyEpoch::new()),
    )?;

    let mut receipts = Vec::new();
    for (ix, b) in wl.batches.iter().enumerate() {
        let no = (ix as u64) + 1;
        let receipt = apply_batch(&mut world, &mut group, &t, no, b)?;
        receipts.push((no, receipt));
        group
            .cut_now(&mut world)
            .map_err(|e| format!("cut {no}: {e}"))?;
    }
    let expected_rows = snapshot_all_scans(&group, &t, &wl)?;
    let old_gen = group.meta_mut().generation();
    let old_paths: BTreeSet<String> = group
        .view()
        .segments
        .segments
        .iter()
        .map(|seg| seg.path.clone())
        .collect();

    // Reset probe right before compaction so `stop` sweeps every single disk mutation of compaction!
    state.reset();
    if let Some(n) = stop {
        state.stop_at(n);
    }
    let compact_res = group.compact_now(CompactionPolicy::compact_all(
        SegmentEncoding::default_pages_zstd(),
    ));
    let used = state.ops();
    if stop.is_none() {
        compact_res
            .map_err(|e| format!("clean compaction failed: {e}"))?
            .ok_or_else(|| "clean compaction returned None".to_owned())?;
    }
    drop(group);

    // Power-cycle the simulated disk and reopen.
    disk.with(|d| d.crash(policy));
    world.crash(policy);

    let mut reopened = open_voter(
        &disk,
        "cr/g17",
        s,
        &world,
        &ProbeState::new(),
        Arc::new(DenyEpoch::new()),
    )
    .map_err(|e| format!("reopen after stop={stop:?} policy={policy:?}: {e}"))?;

    let recovered_gen = reopened.meta_mut().generation();
    let recovered_paths: BTreeSet<String> = reopened
        .view()
        .segments
        .segments
        .iter()
        .map(|seg| seg.path.clone())
        .collect();

    // Must be EITHER the exact intact old generation OR a strictly newer compacted generation
    // (never a torn mix of old + new segments!).
    if recovered_gen == old_gen {
        if recovered_paths != old_paths {
            return Err(format!(
                "stop={stop:?}: old generation {old_gen} has altered segments: {recovered_paths:?} vs {old_paths:?}"
            ));
        }
    } else if recovered_gen > old_gen {
        if !recovered_paths.is_disjoint(&old_paths) {
            return Err(format!(
                "stop={stop:?}: new generation {recovered_gen} mixed old and new segments: {recovered_paths:?}"
            ));
        }
    } else {
        return Err(format!(
            "stop={stop:?}: generation regressed from {old_gen} to {recovered_gen}"
        ));
    }

    // Every scan across every signal and key MUST match identically after the crash!
    let got_rows = snapshot_all_scans(&reopened, &t, &wl)?;
    if got_rows != expected_rows {
        return Err(format!("stop={stop:?}: logical rows diverged after crash"));
    }

    // Every acknowledged receipt MUST survive intact!
    for (no, receipt) in &receipts {
        let key = ReceiptKey::new(
            t.org,
            t.project,
            t.source,
            t.producer,
            s.get() as u8,
            batch_id(*no),
        )
        .expect("receipt key");
        let stored = reopened
            .lookup(&key)
            .map_err(|e| format!("stop={stop:?}: lookup {no}: {e}"))?
            .ok_or_else(|| format!("stop={stop:?}: receipt {no} lost"))?;
        if stored.cursor != receipt.cursor || stored.hash != *receipt.hash.as_bytes() {
            return Err(format!("stop={stop:?}: receipt {no} mutated"));
        }
    }

    // Rerun compaction if we recovered on the old generation, then reclaim and verify clean convergence.
    if recovered_gen == old_gen {
        reopened
            .compact_now(CompactionPolicy::compact_all(
                SegmentEncoding::default_pages_zstd(),
            ))
            .map_err(|e| format!("stop={stop:?}: rerun compact: {e}"))?;
    }
    reopened
        .reclaim(&NoGuard)
        .map_err(|e| format!("stop={stop:?}: reclaim: {e}"))?;
    let residual = reopened.residual().map_err(|e| e.to_string())?;
    if !residual.iter().all(|f| f.live) {
        return Err(format!(
            "stop={stop:?}: superseded files remain after rerun reclaim: {residual:?}"
        ));
    }
    let after_converge = snapshot_all_scans(&reopened, &t, &wl)?;
    if after_converge != expected_rows {
        return Err(format!("stop={stop:?}: rows diverged after convergence"));
    }
    Ok(used)
}

fn crash_sweep_scenario(world: &mut World<SimEvent>) -> Result<(), String> {
    let seed = world.seed().0;
    let mut rng = world.seed().fork("policy").rng();
    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset][rng.below(3) as usize];
    let total = run_crash_case(seed, None, policy)?;
    if total == 0 {
        return Err("compaction executed 0 disk operations".to_owned());
    }
    for stop in 1..=total {
        run_crash_case(seed, Some(stop), policy)?;
    }
    Ok(())
}

// obligation: D7.3-10 kind=sim suite=compact-sim
#[test]
fn a_crash_at_every_compaction_step_leaves_the_old_or_the_new_generation() {
    let suite = Suite::new("compact-sim", crash_sweep_scenario);
    sim::evidence(&suite, 0..16);
}
