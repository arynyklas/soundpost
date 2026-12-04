//! Determinism of the executor: the same seed replays the same trace byte for byte, completions carry the identity
//! that lets a core drop the stale ones, and a failure names its repro.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use sp_sim::sim::{self, Replay};
use sp_sim::{
    Clock, CompletionId, CrashPolicy, Disk, DiskConfig, Event, Faults, NetConfig, Rng, Seed,
    SimRng, Suite, World, WorldConfig,
};

fn ensure(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

fn id(incarnation: u64, seq: u64) -> CompletionId {
    CompletionId {
        incarnation,
        group: 3,
        generation: 2,
        seq,
        op: 9,
    }
}

fn stale_completion(w: &mut World<&'static str>) -> Result<(), String> {
    let issued = id(w.incarnation(), 41);
    w.submit(issued, "persisted");
    let before = w.incarnation();
    let after = w.crash(CrashPolicy::Subset);
    ensure(after == before + 1, "a crash starts the next incarnation")?;
    ensure(
        w.incarnation() == after,
        "the world reports the new incarnation",
    )?;
    match w.next_event() {
        Some(Event::Completion(c)) => {
            ensure(c.id == issued, "all five identity fields arrive unchanged")?;
            ensure(
                c.id.incarnation == before,
                "it names the incarnation that issued it",
            )?;
            ensure(
                c.id.incarnation < w.incarnation(),
                "a core can see it is stale",
            )?;
            ensure(
                (c.id.group, c.id.generation, c.id.seq, c.id.op) == (3, 2, 41, 9),
                "group, generation, seq and op are preserved",
            )?;
            ensure(c.result == "persisted", "the result is delivered")
        }
        other => Err(format!("expected the completion, got {other:?}")),
    }
}

// obligation: I-sim-7
#[test]
fn a_completion_from_a_previous_incarnation_is_delivered_and_identifiable() {
    let suite = Suite::new("stale-completion", stale_completion);
    for seed in sim::seeds(suite.name(), 0..50) {
        sim::run(seed, &suite).assert_ok();
    }
}

// obligation: I-sim-7
#[test]
fn completions_are_delivered_in_a_seeded_order() {
    let order = |seed: u64| -> Vec<u64> {
        let mut w = World::<u64>::new(Seed(seed), WorldConfig::default());
        for seq in 0..8 {
            w.submit(id(w.incarnation(), seq), seq);
        }
        let mut got = Vec::new();
        while let Some(event) = w.next_event() {
            match event {
                Event::Completion(c) => {
                    assert_eq!(c.id.seq, c.result);
                    got.push(c.id.seq);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        got
    };
    let orders: BTreeSet<Vec<u64>> = (0..40).map(order).collect();
    assert!(
        orders.len() > 10,
        "delivery order depends on the seed: {} orders",
        orders.len()
    );
    assert_eq!(order(5), order(5));
    for seed in 0..40 {
        let mut sorted = order(seed);
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            (0..8).collect::<Vec<u64>>(),
            "every completion arrives once"
        );
    }
}

// obligation: I-sim-13
#[test]
fn the_virtual_clock_moves_only_to_the_next_event_and_never_waits() {
    let started = std::time::Instant::now();
    let mut w = World::<()>::new(Seed(1), WorldConfig::default());
    let start = w.now_mono();
    let wall = w.now_wall();

    let late = w.set_timer(Duration::from_secs(3600));
    let early = w.set_timer(Duration::from_millis(5));
    match w.next_event() {
        Some(Event::Timer(t)) => assert_eq!(t, early, "the earlier timer fires first"),
        other => panic!("expected a timer, got {other:?}"),
    }
    assert_eq!(w.now_mono(), start.plus(Duration::from_millis(5)));
    match w.next_event() {
        Some(Event::Timer(t)) => assert_eq!(t, late),
        other => panic!("expected a timer, got {other:?}"),
    }
    assert_eq!(w.now_mono(), start.plus(Duration::from_secs(3600)));
    assert_eq!(
        w.now_wall().as_nanos(),
        wall.as_nanos() + 3_600_000_000_000,
        "the wall clock runs with the virtual clock"
    );
    assert!(
        w.next_event().is_none(),
        "nothing left: the run is quiescent"
    );
    assert_eq!(
        w.now_mono(),
        start.plus(Duration::from_secs(3600)),
        "an empty queue does not move time"
    );

    // A wall-clock step moves the wall clock and leaves the monotonic clock alone.
    let mono = w.now_mono();
    let before = w.now_wall().as_nanos();
    w.clock().step_wall(-1_000_000);
    assert_eq!(w.now_mono(), mono);
    assert_eq!(w.now_wall().as_nanos(), before - 1_000_000);

    assert!(
        started.elapsed() < Duration::from_secs(30),
        "an hour of virtual time took no real time"
    );
}

fn workload(w: &mut World<u64>) -> Result<(), String> {
    let path = Path::new("wal/seg");
    let mut file = w.disk.create(path).map_err(|e| e.to_string())?;
    for step in 0..150u64 {
        match w.rng().below(11) {
            0..=2 => {
                let offset = w.rng().below(8) * 512;
                let len = 1 + w.rng().below(1500) as usize;
                let byte = w.rng().next_u64() as u8;
                let _ = w.disk.write_all_at(file, offset, &vec![byte; len]);
            }
            3 => {
                let _ = w.disk.sync_data(file);
            }
            4 => {
                let _ = w.disk.sync_dir(Path::new("wal"));
            }
            5 => {
                let issued = id(w.incarnation(), step);
                w.submit(issued, step);
            }
            6 => {
                let to = 2 + w.rng().below(2) as u32;
                w.net.send(1, to, vec![step as u8]);
            }
            7 => {
                if w.rng().chance_ppm(150_000) {
                    w.net.partition(&[1], &[2]);
                } else {
                    w.net.heal_all();
                }
            }
            8 => {
                let after = Duration::from_millis(1 + w.rng().below(50));
                w.set_timer(after);
            }
            9 => {
                if w.rng().chance_ppm(250_000) {
                    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset]
                        [w.rng().below(3) as usize];
                    w.crash(policy);
                    file = match w.disk.open(path) {
                        Ok(f) => f,
                        Err(_) => w.disk.create(path).map_err(|e| e.to_string())?,
                    };
                }
            }
            _ => {
                let _ = w.next_event();
            }
        }
    }
    while w.next_event().is_some() {}
    Ok(())
}

fn workload_suite() -> Suite<u64> {
    Suite::new("sim-workload", workload).with_config(WorldConfig {
        disk: DiskConfig {
            sector_size: 512,
            faults: Faults {
                short_write_ppm: 30_000,
                read_error_ppm: 30_000,
                bit_flip_ppm: 10_000,
                misdirected_write_ppm: 20_000,
                sync_error_ppm: 20_000,
            },
            ..DiskConfig::default()
        },
        net: NetConfig {
            drop_ppm: 100_000,
            duplicate_ppm: 50_000,
            min_delay_ns: 1_000_000,
            jitter_ns: 5_000_000,
            reorder_ppm: 50_000,
            reorder_delay_ns: 30_000_000,
        },
        ..WorldConfig::default()
    })
}

// obligation: I-sim-8
#[test]
fn the_same_seed_gives_the_same_trace() {
    let suite = workload_suite();
    for seed in sim::seeds(suite.name(), 0..1000) {
        sim::check_deterministic(&suite, seed).unwrap_or_else(|report| panic!("{report}"));
    }
    let mut text = String::new();
    for seed in 0..20 {
        let sample = sim::run(seed, &suite);
        assert!(
            sample.trace.len() > 2_000,
            "the workload leaves a real trace: {}",
            sample.trace.len()
        );
        text.push_str(&String::from_utf8(sample.trace).expect("the trace is text"));
    }
    for tag in [
        "disk crash",
        "disk write",
        "disk sync_data",
        "net send",
        "event completion",
        "event timer",
        "event message",
    ] {
        assert!(text.contains(tag), "trace lacks `{tag}`");
    }
}

// obligation: I-sim-8
#[test]
fn different_seeds_give_different_traces() {
    let suite = workload_suite();
    let digests: BTreeSet<u64> = (0..100)
        .map(|s| sim::run(s, &suite).trace_digest())
        .collect();
    assert_eq!(digests.len(), 100, "every seed explores a different run");
}

fn failing(w: &mut World<()>) -> Result<(), String> {
    if w.seed().0.is_multiple_of(2) {
        Err(format!("invariant broken at seed {}", w.seed().0))
    } else {
        Ok(())
    }
}

fn panicking(w: &mut World<()>) -> Result<(), String> {
    panic!("boom {}", w.seed().0)
}

// obligation: I-sim-8
#[test]
fn a_failure_prints_the_seed_the_suite_and_the_build_digest() {
    let suite = Suite::new("failing-suite", failing);
    let mut printed = Vec::new();
    let out = sim::run_reporting(4, &suite, &mut |report| printed.push(report.to_owned()));
    assert_eq!(printed.len(), 1, "a failure is reported exactly once");
    let line = format!(
        "SP_SIM_SEED=4 SP_SIM_SUITE=failing-suite SP_BUILD_DIGEST={}",
        sim::build_digest()
    );
    assert!(printed[0].contains(&line), "{}", printed[0]);
    assert!(
        printed[0].contains("invariant broken at seed 4"),
        "{}",
        printed[0]
    );
    let mut quiet = Vec::new();
    sim::run_reporting(5, &suite, &mut |report| quiet.push(report.to_owned()));
    assert!(quiet.is_empty(), "a passing run prints nothing");
    assert_eq!(out.failure.as_deref(), Some("invariant broken at seed 4"));
    assert_eq!(
        out.repro_line("deadbeef"),
        "SP_SIM_SEED=4 SP_SIM_SUITE=failing-suite SP_BUILD_DIGEST=deadbeef"
    );
    let report = out
        .failure_report("deadbeef")
        .expect("a failed run has a report");
    assert!(report.contains("invariant broken at seed 4"), "{report}");
    assert!(
        report.contains("SP_SIM_SEED=4 SP_SIM_SUITE=failing-suite SP_BUILD_DIGEST=deadbeef"),
        "{report}"
    );
    assert!(sim::run(5, &suite).failure.is_none());
    assert!(sim::run(5, &suite).failure_report("x").is_none());

    // A campaign stops at the first failing seed and reports its repro line.
    let err = sim::campaign_over(&suite, 1..10, &Replay::default()).expect_err("seed 2 fails");
    assert!(
        err.contains("SP_SIM_SEED=2 SP_SIM_SUITE=failing-suite"),
        "{err}"
    );
    assert!(err.contains("SP_BUILD_DIGEST="), "{err}");
    assert!(err.contains("invariant broken at seed 2"), "{err}");
    assert_eq!(sim::campaign_over(&suite, 1..2, &Replay::default()), Ok(1));

    // A panic inside the suite is a failure with a repro line too.
    let suite = Suite::new("panicking-suite", panicking);
    let err = sim::campaign_over(&suite, 3..4, &Replay::default()).expect_err("panics");
    assert!(err.contains("boom 3"), "{err}");
    assert!(
        err.contains("SP_SIM_SEED=3 SP_SIM_SUITE=panicking-suite"),
        "{err}"
    );
}

// obligation: I-sim-8
#[test]
fn a_repro_line_replays_exactly_that_seed_and_suite() {
    let suite = Suite::new("failing-suite", failing);
    let replay = Replay {
        seed: Some(4),
        suite: Some("failing-suite".to_owned()),
    };
    let err = sim::campaign_over(&suite, 0..1000, &replay).expect_err("seed 4 fails");
    assert!(err.contains("SP_SIM_SEED=4"), "{err}");
    // A seed that passes replays as a single passing run, whatever the budget.
    let replay = Replay {
        seed: Some(5),
        suite: None,
    };
    assert_eq!(sim::campaign_over(&suite, 0..1000, &replay), Ok(1));
    // A repro line of another suite does not run this one.
    let replay = Replay {
        seed: Some(4),
        suite: Some("some-other-suite".to_owned()),
    };
    assert_eq!(sim::campaign_over(&suite, 0..1000, &replay), Ok(0));
}

// obligation: I-sim-8
#[test]
fn the_generator_is_a_pinned_algorithm_and_forks_are_independent() {
    // SplitMix64 from seed 0: the reference outputs.
    let mut r = SimRng::new(Seed(0));
    assert_eq!(r.next_u64(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(r.next_u64(), 0x6E78_9E6A_A1B9_65F4);

    assert_eq!(Seed(1).fork("disk"), Seed(1).fork("disk"));
    assert_ne!(Seed(1).fork("disk"), Seed(1).fork("net"));
    assert_ne!(Seed(1).fork("disk"), Seed(2).fork("disk"));
    assert_ne!(Seed(1).fork("disk"), Seed(1));

    let mut r = SimRng::new(Seed(9));
    for n in [1u64, 2, 3, 7, 1000, u64::MAX] {
        for _ in 0..200 {
            assert!(r.below(n) < n);
        }
    }
    let seen: BTreeSet<u64> = (0..1000).map(|_| r.between(3, 5)).collect();
    assert_eq!(seen, BTreeSet::from([3, 4, 5]));
    assert!((0..1000).all(|_| !r.chance_ppm(0)));
    assert!((0..1000).all(|_| r.chance_ppm(1_000_000)));
    let hits = (0..10_000).filter(|_| r.chance_ppm(250_000)).count();
    assert!((2_000..3_000).contains(&hits), "{hits}");
    let mut a = [0u8; 13];
    let mut b = [0u8; 13];
    SimRng::new(Seed(4)).fill_bytes(&mut a);
    SimRng::new(Seed(4)).fill_bytes(&mut b);
    assert_eq!(a, b);
    assert_ne!(a, [0u8; 13]);
}

// obligation: I-sim-8
#[test]
fn a_world_built_from_one_seed_forks_a_stable_stream_per_component() {
    // Components draw from streams forked by name: using the network does not change what the disk draws.
    let draw = |use_net: bool| -> Vec<u8> {
        let mut w = World::<()>::new(Seed(3), WorldConfig::default());
        if use_net {
            for i in 0..20u8 {
                w.net.send(1, 2, vec![i]);
            }
        }
        let f = w.disk.create(Path::new("x")).expect("create");
        w.disk.write_all_at(f, 0, &[1u8; 64]).expect("write");
        w.crash(CrashPolicy::Subset);
        let f = w.disk.open(Path::new("x")).ok();
        match f {
            Some(f) => {
                let mut b = vec![0u8; 8];
                let _ = w.disk.read_exact_at(f, 0, &mut b);
                b
            }
            None => Vec::new(),
        }
    };
    assert_eq!(draw(false), draw(true));
}

// obligation: I-sim-8
#[test]
fn the_world_clock_is_the_clock_trait() {
    fn now<C: Clock>(c: &C) -> u64 {
        c.now_mono().as_nanos()
    }
    let w = World::<()>::new(Seed(1), WorldConfig::default());
    assert_eq!(now(w.clock()), 0);
}

fn quiet(_: &mut World<()>) -> Result<(), String> {
    Ok(())
}

// obligation: I-sim-8
#[test]
fn a_world_that_cannot_be_built_is_a_failure_with_a_repro_line() {
    let suite = Suite::new("bad-config", quiet).with_config(WorldConfig {
        disk: DiskConfig {
            sector_size: 3,
            ..DiskConfig::default()
        },
        ..WorldConfig::default()
    });
    let mut printed = Vec::new();
    let out = sim::run_reporting(9, &suite, &mut |report| printed.push(report.to_owned()));
    let failure = out.failure.expect("an invalid sector size fails the run");
    assert!(failure.contains("building the world"), "{failure}");
    assert!(failure.contains("not a power of two"), "{failure}");
    assert!(
        printed[0].contains("SP_SIM_SEED=9 SP_SIM_SUITE=bad-config"),
        "{}",
        printed[0]
    );
}

// obligation: I-sim-8
#[test]
fn evidence_needs_seeds_and_runs_all_of_them() {
    assert_eq!(sim::evidence(&Suite::new("quiet-suite", quiet), 0..7), 7);
    let empty = std::panic::catch_unwind(|| sim::evidence(&Suite::new("quiet-suite", quiet), 5..5));
    assert!(
        empty.is_err(),
        "an evidence campaign without seeds is a failure, not a pass"
    );
    let failed =
        std::panic::catch_unwind(|| sim::evidence(&Suite::new("failing-suite", failing), 0..4));
    assert!(failed.is_err());
}

/// The child of the process tests below: does nothing unless `SP_PROBE` says what to run.
// obligation: I-sim-8
#[test]
fn child_probe() {
    match std::env::var("SP_PROBE").as_deref() {
        Ok("fail") => {
            sim::assert_campaign(&Suite::new("failing-suite", failing), 0..10);
        }
        Ok("evidence") => {
            sim::evidence(&Suite::new("ok-suite", quiet), 0..7);
        }
        Ok("fail-evidence") => {
            sim::evidence(&Suite::new("failing-suite", failing), 0..10);
        }
        _ => {}
    }
}

/// Runs `child_probe` in a child process of this test binary with exactly the given `SP_*` environment.
fn probe(env: &[(&str, &str)]) -> (bool, String) {
    let mut command = std::process::Command::new(std::env::current_exe().expect("current exe"));
    command.args(["--exact", "child_probe", "--nocapture", "--test-threads=1"]);
    for var in [
        "SP_PROBE",
        "SP_SIM_SEED",
        "SP_SIM_SUITE",
        "SP_SIM_EVIDENCE",
        "SP_SIM_CAMPAIGN",
        "SP_BUILD_DIGEST",
    ] {
        command.env_remove(var);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command.output().expect("run the probe");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

// obligation: I-sim-8
#[test]
fn a_failing_run_prints_its_repro_and_the_printed_values_replay_it_through_the_environment() {
    let (ok, text) = probe(&[("SP_PROBE", "fail"), ("SP_BUILD_DIGEST", "abc123")]);
    assert!(!ok, "{text}");
    assert!(
        text.contains("SP_SIM_SEED=0 SP_SIM_SUITE=failing-suite SP_BUILD_DIGEST=abc123"),
        "{text}"
    );

    // The printed values replay exactly that run.
    let (ok, text) = probe(&[
        ("SP_PROBE", "fail"),
        ("SP_BUILD_DIGEST", "abc123"),
        ("SP_SIM_SEED", "4"),
        ("SP_SIM_SUITE", "failing-suite"),
    ]);
    assert!(!ok, "{text}");
    assert!(
        text.contains("SP_SIM_SEED=4 SP_SIM_SUITE=failing-suite"),
        "{text}"
    );
    // A seed that passes replays as a single passing run: the budget was narrowed by the environment.
    let (ok, text) = probe(&[
        ("SP_PROBE", "fail"),
        ("SP_SIM_SEED", "1"),
        ("SP_SIM_SUITE", "failing-suite"),
    ]);
    assert!(ok, "{text}");
    assert!(!text.contains("repro:"), "{text}");
}

// obligation: I-sim-8
#[test]
fn an_evidence_campaign_is_recorded_for_the_gate_and_ignores_the_replay_environment() {
    let file = std::env::temp_dir().join(format!("sp-sim-evidence-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let path = file.to_string_lossy().into_owned();
    let (ok, text) = probe(&[
        ("SP_PROBE", "evidence"),
        ("SP_SIM_EVIDENCE", &path),
        ("SP_BUILD_DIGEST", "abc123"),
        ("SP_SIM_SEED", "3"),
        ("SP_SIM_SUITE", "some-other-suite"),
    ]);
    assert!(ok, "{text}");
    let record = std::fs::read_to_string(&file).expect("the evidence record");
    let _ = std::fs::remove_file(&file);
    assert_eq!(record, "suite=ok-suite runs=7 seeds=0..7 digest=abc123\n");

    // Without a digest the record says so: it is not evidence of any build.
    let (ok, text) = probe(&[("SP_PROBE", "evidence"), ("SP_SIM_EVIDENCE", &path)]);
    assert!(ok, "{text}");
    let record = std::fs::read_to_string(&file).expect("the evidence record");
    let _ = std::fs::remove_file(&file);
    assert_eq!(record, "suite=ok-suite runs=7 seeds=0..7 digest=unbound\n");
}

// obligation: I-sim-8
#[test]
fn a_run_without_a_build_digest_is_labeled_unbound() {
    let (ok, text) = probe(&[("SP_PROBE", "fail")]);
    assert!(!ok, "{text}");
    assert!(
        text.contains("SP_SIM_SEED=0 SP_SIM_SUITE=failing-suite SP_BUILD_DIGEST=unbound"),
        "{text}"
    );
    assert!(text.contains("not bound to a build"), "{text}");
    assert!(!text.contains("SP_BUILD_DIGEST=unknown"), "{text}");
    // With a digest there is no such note.
    let (_, text) = probe(&[("SP_PROBE", "fail"), ("SP_BUILD_DIGEST", "abc123")]);
    assert!(!text.contains("not bound to a build"), "{text}");
    let failed = sim::run_reporting(0, &Suite::new("failing-suite", failing), &mut |_| {});
    assert!(
        failed
            .failure_report("unbound")
            .expect("a report")
            .contains("not bound to a build")
    );
}

static FLAKY_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A suite that leaks ambient state into its trace: the second run of a seed differs from the first.
fn flaky(w: &mut World<()>) -> Result<(), String> {
    let n = FLAKY_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    w.trace().event("flaky", format_args!("ambient {n}"));
    Ok(())
}

// obligation: I-sim-8
#[test]
fn a_trace_mismatch_prints_the_full_repro_line() {
    let suite = Suite::new("flaky-suite", flaky);
    let report = sim::check_deterministic(&suite, 3).expect_err("the traces differ");
    assert!(report.contains("different traces"), "{report}");
    assert!(report.contains("first difference at byte"), "{report}");
    assert!(
        report.contains(&format!(
            "SP_SIM_SEED=3 SP_SIM_SUITE=flaky-suite SP_BUILD_DIGEST={}",
            sim::build_digest()
        )),
        "{report}"
    );
    // A deterministic suite passes, and a failing one reports its own failure and repro.
    assert_eq!(
        sim::check_deterministic(&Suite::new("quiet-suite", quiet), 3),
        Ok(())
    );
    let report = sim::check_deterministic(&Suite::new("failing-suite", failing), 4)
        .expect_err("the suite fails");
    assert!(report.contains("invariant broken at seed 4"), "{report}");
    assert!(
        report.contains("SP_SIM_SEED=4 SP_SIM_SUITE=failing-suite"),
        "{report}"
    );
}

// obligation: I-sim-14
#[test]
fn a_campaign_shard_replaces_the_budget_of_an_evidence_run_and_the_record_names_it() {
    let file = std::env::temp_dir().join(format!("sp-sim-shard-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let path = file.to_string_lossy().into_owned();
    // The shard is run whatever the replay variables say, and the record names the seeds that ran.
    let (ok, text) = probe(&[
        ("SP_PROBE", "evidence"),
        ("SP_SIM_EVIDENCE", &path),
        ("SP_BUILD_DIGEST", "abc123"),
        ("SP_SIM_CAMPAIGN", "100..103"),
        ("SP_SIM_SEED", "3"),
        ("SP_SIM_SUITE", "some-other-suite"),
    ]);
    assert!(ok, "{text}");
    let record = std::fs::read_to_string(&file).expect("the evidence record");
    let _ = std::fs::remove_file(&file);
    assert_eq!(
        record,
        "suite=ok-suite runs=3 seeds=100..103 digest=abc123\n"
    );

    // A shard that is not `<first>..<end>` or holds no seed is a failure, never a pass with fewer seeds.
    for bad in ["5", "a..b", "7..7", "9..2", ""] {
        let (ok, text) = probe(&[
            ("SP_PROBE", "evidence"),
            ("SP_SIM_EVIDENCE", &path),
            ("SP_SIM_CAMPAIGN", bad),
        ]);
        let _ = std::fs::remove_file(&file);
        assert!(!ok, "SP_SIM_CAMPAIGN={bad:?} must fail: {text}");
        assert!(text.contains("SP_SIM_CAMPAIGN"), "{text}");
    }
}

// obligation: I-sim-14
#[test]
fn a_campaign_shard_runs_its_seeds_and_a_failure_in_it_prints_its_repro() {
    let (ok, text) = probe(&[("SP_PROBE", "fail-evidence"), ("SP_SIM_CAMPAIGN", "2..6")]);
    assert!(!ok, "{text}");
    assert!(
        text.contains("SP_SIM_SEED=2 SP_SIM_SUITE=failing-suite"),
        "{text}"
    );
}
