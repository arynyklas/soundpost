//! Process-kill snapshot install tests on real Linux ext4 (`KillHarness`, Task 2.13).
//!
//! Suite: `snap-install-kill` (`kind=process-kill`).
//! Covers obligation `D7.1-19`: kills the child process with `SIGKILL` at every named crash point
//! (`chunk_received`, `staged`, `files_synced`, `dirs_synced`, `selected`, `acked`), then reopens
//! in a fresh process and asserts the whole old generation tuple or the whole new generation tuple
//! is served, never a torn state, and no `SnapAck` is witnessed before `selected`.

mod kill {
    #[cfg(target_os = "linux")]
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::sync::Arc;

    #[cfg(target_os = "linux")]
    use sp_durablefs::{
        CrashPoints, Domain, HookCrash, LinuxDisk, Member, child_scenario, read_file, report_result,
    };
    #[cfg(target_os = "linux")]
    use sp_model::{
        Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, hash_canonical,
    };
    #[cfg(target_os = "linux")]
    use sp_storage::apply::EntryRef;
    #[cfg(target_os = "linux")]
    use sp_storage::entry::encode_batch;
    #[cfg(target_os = "linux")]
    use sp_storage::meta::ReceiptKey;
    #[cfg(target_os = "linux")]
    use sp_storage::segment;
    #[cfg(target_os = "linux")]
    use sp_storage::snapshot::SnapshotConfState;
    #[cfg(target_os = "linux")]
    use sp_storage::snapshot_install::{SNAPSHOT_INSTALL_POINTS, SnapshotReceiver};
    #[cfg(target_os = "linux")]
    use sp_storage::snapshot_send::SnapshotPinTracker;
    #[cfg(target_os = "linux")]
    use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
    #[cfg(target_os = "linux")]
    use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

    pub const POINTS: [&str; 6] = [
        "chunk_received",
        "staged",
        "files_synced",
        "dirs_synced",
        "selected",
        "acked",
    ];

    pub const ACK_WITNESS: &str = "SNAP_ACK_EMITTED";

    #[cfg(target_os = "linux")]
    const SLOT: u16 = 9;
    #[cfg(target_os = "linux")]
    const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
    #[cfg(target_os = "linux")]
    const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
    #[cfg(target_os = "linux")]
    const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

    #[cfg(target_os = "linux")]
    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16]).expect("nonzero id")
    }

    #[cfg(target_os = "linux")]
    fn slot() -> RouteSlot {
        RouteSlot::new(SLOT).expect("slot")
    }

    #[cfg(target_os = "linux")]
    fn routed_key(org: Id, project: Id, n: usize) -> Vec<u8> {
        for i in 0u64.. {
            let key = format!("kill-log-{n}-{i}").into_bytes();
            if RouteSlot::owner(&org, &project, Signal::Log, &key) == slot() {
                return key;
            }
        }
        unreachable!("routing covers every slot")
    }

    #[cfg(target_os = "linux")]
    fn make_batch(no: u64, body: &[u8]) -> NormalizedBatch {
        let org = id(1);
        let project = id(2);
        let source = id(3);
        let producer = id(4);
        let batch_id = {
            let mut b = [0u8; 16];
            b[0] = 0x44;
            b[8..16].copy_from_slice(&no.to_be_bytes());
            Id::from_bytes(b).expect("batch")
        };
        let res_id = {
            let mut b = [0u8; 16];
            b[0] = 0x66;
            b[8..16].copy_from_slice(&no.to_be_bytes());
            Id::from_bytes(b).expect("res")
        };
        let rec = Record {
            kind: Signal::Log,
            owner_key: routed_key(org, project, no as usize),
            time_ns: 2_000_000 + (no as i64) * 100,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload: Payload::Body(body.to_vec()),
        };
        let records = vec![rec];
        let consumption = QuotaConsumption::for_records(res_id, &records);
        NormalizedBatch {
            org,
            project,
            source,
            producer,
            slot: slot(),
            batch: batch_id,
            hash: hash_canonical(format!("{{\"k\":{no}}}").as_bytes()).expect("hash"),
            policy_epoch: 1,
            policy_hash: [0xef; 32],
            source_class: 1,
            consumption,
            admitted_ns: ADMITTED_NS,
            dedup_until_ns: ADMITTED_NS + DEDUP_NS,
            records,
        }
    }

    #[cfg(target_os = "linux")]
    fn encode_range_fence(
        org: Id,
        principal: Id,
        op: Id,
        policy_epoch: u64,
        project: Id,
        signal: Signal,
        range: (i64, i64),
    ) -> Vec<u8> {
        let (start_ns, end_ns) = range;
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(b"SPDN");
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(org.as_bytes());
        out.extend_from_slice(principal.as_bytes());
        out.extend_from_slice(op.as_bytes());
        out.extend_from_slice(&policy_epoch.to_le_bytes());
        out.push(2u8); // TAG_RANGE
        out.extend_from_slice(project.as_bytes());
        out.push(signal.code());
        out.extend_from_slice(&((start_ns as u64) ^ (1u64 << 63)).to_le_bytes());
        out.extend_from_slice(&((end_ns as u64) ^ (1u64 << 63)).to_le_bytes());
        out
    }

    #[cfg(target_os = "linux")]
    fn open_linux(
        dir: &Path,
        domain_name: &str,
        inc: u64,
        crash: SharedCrash,
    ) -> (Domain<LinuxDisk>, Opened<LinuxDisk>) {
        let disk = LinuxDisk::new(dir).expect("linux disk");
        let dom = Domain::open(disk, Path::new("dom")).expect("open linux domain");
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: inc,
            segment_bytes: 16 * 512,
            domain: domain_name.to_owned(),
        };
        let opened = GroupStore::open(dom.disk(), &cfg, crash, None).expect("open group store");
        (dom, opened)
    }

    #[cfg(target_os = "linux")]
    fn apply_entry(
        opened: &mut Opened<LinuxDisk>,
        core: &mut WalCore,
        index: u64,
        term: u64,
        payload: Vec<u8>,
    ) {
        let hs = HardState {
            term,
            vote: 1,
            commit: index,
        };
        let (_, mut pending) = core
            .append(vec![
                Input::Entry {
                    index,
                    term,
                    payload: payload.clone(),
                },
                Input::HardState(hs),
            ])
            .expect("wal append");
        while !pending.actions.is_empty() {
            let mut next = Actions::default();
            for action in &pending.actions {
                let comp = opened.wal.execute(action).expect("wal execute");
                let more = core.on_completion(comp);
                next.actions.extend(more.actions);
            }
            pending = next;
        }
        let loc = core.log_index().locator_of(index).expect("locator");
        opened
            .meta
            .apply(&[EntryRef {
                index,
                term,
                locator: loc,
                payload: Arc::new(payload),
            }])
            .expect("meta apply");
    }

    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str) -> String {
        assert_eq!(POINTS, SNAPSHOT_INSTALL_POINTS);
        let sender_dir = Path::new(root).join("sender");
        let recv_dir = Path::new(root).join("receiver");

        // 1. Build real sender snapshot on LinuxDisk (cut = 4: 3 batches + 1 deny fence).
        let (s_dom, mut s_open) = open_linux(&sender_dir, "sender-dom", 1, SharedCrash::none());
        let mut s_core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes: 16 * 512,
            },
            &s_open.proven,
        );
        for i in 1..=3u64 {
            apply_entry(
                &mut s_open,
                &mut s_core,
                i,
                1,
                encode_batch(&make_batch(i, format!("new-gen-row-{i}").as_bytes())),
            );
        }
        let deny = encode_range_fence(id(1), id(3), id(77), 2, id(2), Signal::Log, (0, 50));
        apply_entry(&mut s_open, &mut s_core, 4, 1, deny);
        s_open.meta.cut(4).expect("sender cut");

        let new_conf = SnapshotConfState {
            voters: vec![1, 2, 3],
            learners: vec![],
            voters_outgoing: vec![],
            learners_next: vec![],
            auto_leave: false,
        };
        let pins = SnapshotPinTracker::new();
        let plan = s_open
            .meta
            .capture_snapshot_pin(
                4,
                1,
                HardState {
                    term: 1,
                    vote: 1,
                    commit: 4,
                },
                new_conf,
                pins,
            )
            .expect("pin")
            .build_plan(1)
            .expect("plan");
        let chunks = plan.into_chunks(256, 2).expect("chunks");
        drop(plan);
        {
            let Opened {
                meta,
                wal,
                source,
                view,
                serving,
                ..
            } = s_open;
            let _ = meta.close();
            drop(wal);
            drop(source);
            drop(view);
            drop(serving);
        }
        drop(s_dom);

        // 2. Seed receiver with durable OLD generation (entry 1, cut = 1) using NoCrash.
        {
            let (r_dom0, mut r_open0) =
                open_linux(&recv_dir, "receiver-dom", 2, SharedCrash::none());
            let mut r_core0 = WalCore::new(
                CoreConfig {
                    incarnation: 2,
                    segment_bytes: 16 * 512,
                },
                &r_open0.proven,
            );
            apply_entry(
                &mut r_open0,
                &mut r_core0,
                1,
                1,
                encode_batch(&make_batch(1, b"old-gen-row-1")),
            );
            r_open0.meta.cut(1).expect("receiver old cut");
            let Opened {
                meta,
                wal,
                source,
                view,
                serving,
                ..
            } = r_open0;
            let _ = meta.close();
            drop(wal);
            drop(source);
            drop(view);
            drop(serving);
            drop(r_dom0);
        }

        // 3. Reopen receiver armed with `HookCrash` at `point` and run full snapshot install!
        let hook = SharedCrash::new(HookCrash::new(point, std::io::stdout()));
        let (_r_dom, mut r_open) = open_linux(&recv_dir, "receiver-dom", 2, hook.clone());
        let mut receiver = SnapshotReceiver::new(group_id(slot()), 2, 2, 1, 1);
        for ch in chunks {
            receiver.accept_chunk(ch, &hook).expect("accept chunk");
        }
        let staged = receiver
            .stage_and_sync(&mut r_open.meta, &hook)
            .expect("stage and sync");
        let _installed = r_open
            .meta
            .commit_snapshot_install(staged, &mut r_open.wal, &r_open.source, &hook)
            .expect("commit snapshot install");
        // Only AFTER durable `selected` is SnapAck emitted and `acked` hit!
        println!("\n{ACK_WITNESS}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        hook.hit("acked");
        format!("finished without blocking at {point}")
    }

    #[cfg(target_os = "linux")]
    fn check(root: &str, point: &str) -> String {
        let recv_dir = Path::new(root).join("receiver");
        let (dom, mut opened) = open_linux(&recv_dir, "receiver-dom", 3, SharedCrash::none());
        let expected_new = matches!(point, "selected" | "acked");
        let want_conf = SnapshotConfState {
            voters: vec![1, 2, 3],
            ..SnapshotConfState::default()
        };

        if expected_new {
            if opened.applied != 4
                || opened.report.base_index != 4
                || opened.report.hard_state.commit != 4
                || opened.report.conf_state != Some(want_conf)
            {
                return format!(
                    "error: after {point} expected complete NEW tuple at cut 4, got applied={} report={:?}",
                    opened.applied, opened.report
                );
            }
            // Verify all 3 receipts and all 3 segment rows exist in the new generation.
            for i in 1..=3u64 {
                let b = make_batch(i, b"x");
                let key = ReceiptKey::new(
                    b.org,
                    b.project,
                    b.source,
                    b.producer,
                    b.slot.get() as u8,
                    b.batch,
                )
                .expect("key");
                if opened.meta.lookup(&key).ok().flatten().is_none() {
                    return format!("error: after {point} missing receipt {i}");
                }
            }
            let mut row_count = 0usize;
            let mut d = dom.disk();
            let base = d.root();
            for seg in &opened.view.segments.segments {
                let bytes = match read_file(&mut d, &base.join(&seg.path)) {
                    Ok(b) => b,
                    Err(e) => return format!("error: read seg after {point}: {e:?}"),
                };
                match segment::decode(&bytes) {
                    Ok((_, rows)) => row_count += rows.len(),
                    Err(e) => return format!("error: decode seg after {point}: {e:?}"),
                }
            }
            if row_count != 3 {
                return format!("error: after {point} expected 3 rows, got {row_count}");
            }
        } else {
            if opened.applied != 1 || opened.report.base_index != 0 {
                return format!(
                    "error: after {point} expected complete OLD tuple (applied=1, base=0), got applied={} report={:?}",
                    opened.applied, opened.report
                );
            }
            // Verify old receipt 1 is intact and new receipt 3 is absent.
            let b1 = make_batch(1, b"x");
            let k1 = ReceiptKey::new(
                b1.org,
                b1.project,
                b1.source,
                b1.producer,
                b1.slot.get() as u8,
                b1.batch,
            )
            .expect("k1");
            let b3 = make_batch(3, b"x");
            let k3 = ReceiptKey::new(
                b3.org,
                b3.project,
                b3.source,
                b3.producer,
                b3.slot.get() as u8,
                b3.batch,
            )
            .expect("k3");
            if opened.meta.lookup(&k1).ok().flatten().is_none() {
                return format!("error: after {point} old receipt 1 vanished");
            }
            if opened.meta.lookup(&k3).ok().flatten().is_some() {
                return format!("error: after {point} new receipt 3 leaked before select");
            }
        }

        let _ = opened.meta.close();
        drop(opened.wal);
        drop(opened.source);
        drop(dom);
        format!("ok {point}")
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["kill", root, point] => panic!("{}", blocked_run(root, point)),
            ["check", root, point] => report_result(&check(root, point)),
            _ => panic!("unknown snapshot-kill scenario {scenario:?}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "process-kill children run on Linux only"
        );
    }
}

/// Crash-child entrypoint re-executed by `KillHarness`.
#[test]
#[ignore = "crash child of snap-install-kill, run by KillHarness"]
fn snapshot_kill_child_entry() {
    kill::run_from_env();
}

// obligation: D7.1-19 kind=process-kill suite=snap-install-kill
#[test]
fn an_install_after_a_process_kill_at_chunk_received_staged_files_synced_dirs_synced_selected_and_acked_serves_the_old_or_the_whole_new_generation()
 {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let harness = KillHarness::reexec("snapshot_kill_child_entry").expect("test binary path");
        let base_scratch = std::env::temp_dir().join(format!(
            "sp-snap-kill-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        for point in kill::POINTS {
            let root = base_scratch.join(point);
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create scratch");
            let root_str = root.to_str().expect("UTF-8 scratch path").to_owned();
            let seen = harness
                .kill_at_seen(&["kill", &root_str, point].join("|"), point)
                .unwrap_or_else(|e| panic!("kill at {point}: {e}"));
            let saw_ack = seen.iter().any(|line| line.trim() == kill::ACK_WITNESS);
            if point == "acked" {
                assert!(saw_ack, "expected ACK witness before `acked` crash point");
            } else {
                assert!(
                    !saw_ack,
                    "SnapAck MUST NOT be emitted before `acked` (killed at {point}, seen={seen:?})"
                );
            }
            let answer = harness
                .run(&["check", &root_str, point].join("|"))
                .unwrap_or_else(|e| panic!("reopen check after {point}: {e}"));
            assert!(
                answer.starts_with("ok"),
                "reopen check after {point} failed: {answer}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let _ = std::fs::remove_dir_all(&base_scratch);
    }
}
