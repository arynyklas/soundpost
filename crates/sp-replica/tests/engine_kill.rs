//! Process-kill replicated engine tests on real Linux ext4 (`KillHarness`, `plan2` Task 2.16).
//!
//! Suite: `repl-engine-kill` (`kind=process-kill`).
//! Covers obligation `D7.1-20` with real `SIGKILL` crashes across persist, send, apply, view,
//! pre-reply, and post-ACK boundaries on a 3-voter `LinuxDisk` cluster:
//! * `a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry`
//! * `no_message_leaves_before_its_entries_are_durable`

mod kill {
    #[cfg(target_os = "linux")]
    use core::time::Duration;
    #[cfg(target_os = "linux")]
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    #[cfg(target_os = "linux")]
    use std::io::Write;
    #[cfg(target_os = "linux")]
    use std::path::Path;
    #[cfg(target_os = "linux")]
    use std::sync::Arc;
    #[cfg(target_os = "linux")]
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(target_os = "linux")]
    use raft::StateRole;
    #[cfg(target_os = "linux")]
    use raft::eraftpb::MessageType;
    #[cfg(target_os = "linux")]
    use sp_auth::testing::issue_scope;
    #[cfg(target_os = "linux")]
    use sp_auth::{Permission, PolicyEpoch, Scope};
    #[cfg(target_os = "linux")]
    use sp_durablefs::{CrashPoints, Domain, HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use sp_model::{
        Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Receipt, Record, RouteSlot,
        Signal, hash_canonical,
    };
    #[cfg(target_os = "linux")]
    use sp_replica::engine::{
        GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, StepOutput,
    };
    #[cfg(target_os = "linux")]
    use sp_replica::node::PeerMessage;
    #[cfg(target_os = "linux")]
    use sp_replica::seam::RngTimeouts;
    #[cfg(target_os = "linux")]
    use sp_sim::{Clock, Seed, SimClock, Wall};
    #[cfg(target_os = "linux")]
    use sp_storage::receipt::ReceiptRequest;
    #[cfg(target_os = "linux")]
    use sp_storage::store::{GroupStore, SharedCrash, StoreConfig, group_id};
    #[cfg(target_os = "linux")]
    use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};

    pub const ACK_POINTS: [&str; 10] = [
        "frame_written",
        "frames_synced",
        "frontier_written",
        "frontier_synced",
        "after_persist_before_send",
        "meta_committed",
        "view_published",
        "release_ready",
        "reply_sent",
        "after_ack",
    ];

    pub const LEADER_MSG_POINTS: [&str; 4] = [
        "frame_written",
        "frames_synced",
        "frontier_written",
        "leader_msg_sent",
    ];

    pub const FOLLOWER_MSG_POINTS: [&str; 4] = [
        "frame_written",
        "frames_synced",
        "frontier_written",
        "follower_msg_sent",
    ];

    pub const ACK_WITNESS_PREFIX: &str = "ACK_WITNESS:";
    pub const MSG_WITNESS_PREFIX: &str = "MSG_SENT:";

    #[cfg(target_os = "linux")]
    const SLOT: u16 = 9;
    #[cfg(target_os = "linux")]
    const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
    #[cfg(target_os = "linux")]
    const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
    #[cfg(target_os = "linux")]
    const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

    #[cfg(target_os = "linux")]
    struct ArmedCrash {
        armed: Arc<AtomicBool>,
        inner: HookCrash<std::io::Stdout>,
    }

    #[cfg(target_os = "linux")]
    impl CrashPoints for ArmedCrash {
        fn hit(&self, point: &'static str) {
            if self.armed.load(Ordering::SeqCst) {
                self.inner.hit(point);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn id(n: u8) -> Id {
        Id::from_bytes([n; 16]).expect("nonzero id")
    }

    #[cfg(target_os = "linux")]
    fn numbered_id(tag: u8, n: u64) -> Id {
        let mut b = [0u8; 16];
        b[0] = tag;
        b[8..16].copy_from_slice(&n.to_be_bytes());
        Id::from_bytes(b).expect("nonzero id")
    }

    #[cfg(target_os = "linux")]
    fn slot() -> RouteSlot {
        RouteSlot::new(SLOT).expect("slot")
    }

    #[cfg(target_os = "linux")]
    fn scope() -> Scope {
        issue_scope(
            id(1),
            id(3),
            PolicyEpoch::new(1),
            &[
                (id(2), Permission::TelemetryIngest),
                (id(2), Permission::TelemetryRead),
            ],
            &[],
        )
    }

    #[cfg(target_os = "linux")]
    fn authority() -> Arc<AuthorityCell> {
        Arc::new(AuthorityCell::with_view(AuthorityView {
            watermark: AuthorityWatermark {
                control_group: id(0xC0),
                term: 1,
                applied_index: 10,
            },
            org_epochs: BTreeMap::new(),
            closing_orgs: BTreeSet::new(),
            closing_projects: BTreeSet::new(),
        }))
    }

    #[cfg(target_os = "linux")]
    fn routed_key(no: u64) -> Vec<u8> {
        for i in 0u64.. {
            let key = format!("kill-eng-{no}-{i}").into_bytes();
            if RouteSlot::owner(&id(1), &id(2), Signal::Log, &key) == slot() {
                return key;
            }
        }
        unreachable!("routing covers every slot")
    }

    #[cfg(target_os = "linux")]
    fn make_batch(no: u64, body: &[u8]) -> NormalizedBatch {
        let rec = Record {
            kind: Signal::Log,
            owner_key: routed_key(no),
            time_ns: 2_000_000 + (no as i64) * 100,
            admitted_ns: ADMITTED_NS,
            retain_until_ns: RETAIN_NS,
            payload: Payload::Body(body.to_vec()),
        };
        let records = vec![rec];
        let consumption = QuotaConsumption::for_records(numbered_id(0x55, no), &records);
        NormalizedBatch {
            org: id(1),
            project: id(2),
            source: id(3),
            producer: id(4),
            slot: slot(),
            batch: numbered_id(0x44, no),
            hash: hash_canonical(format!("{{\"k\":{no}}}").as_bytes()).expect("hash"),
            policy_epoch: 1,
            policy_hash: [0xAB; 32],
            source_class: 1,
            consumption,
            admitted_ns: ADMITTED_NS,
            dedup_until_ns: ADMITTED_NS + DEDUP_NS,
            records,
        }
    }

    #[cfg(target_os = "linux")]
    fn receipt_request(b: &NormalizedBatch) -> ReceiptRequest {
        ReceiptRequest {
            project: b.project,
            source: b.source,
            producer: b.producer,
            slot: b.slot,
            batch: b.batch,
            original_hash: b.hash,
        }
    }

    #[cfg(target_os = "linux")]
    fn open_voter(
        root: &Path,
        voter_id: u64,
        auth: Arc<AuthorityCell>,
        crash: SharedCrash,
    ) -> Result<(ReplicatedGroup<LinuxDisk>, StepOutput), String> {
        let node_dir = root.join(format!("v{voter_id}"));
        std::fs::create_dir_all(&node_dir).map_err(|e| format!("mkdir v{voter_id}: {e}"))?;
        let disk = LinuxDisk::new(&node_dir).map_err(|e| format!("linux disk v{voter_id}: {e}"))?;
        let cfg = ReplicatedGroupConfig {
            slot: slot(),
            raft_id: voter_id,
            voters: vec![1, 2, 3],
            incarnation: 1,
            owner_generation: 1,
            segment_bytes: 16 * 512,
            cut_every: u64::MAX,
            domain_name: format!("kill-v{voter_id}"),
            acknowledge: false,
        };
        ReplicatedGroup::open(
            disk,
            "g09",
            &cfg,
            Some(auth),
            Box::new(RngTimeouts::new(Seed(100 + voter_id).rng())),
            crash,
        )
        .map_err(|e| format!("open v{voter_id}: {e}"))
    }

    #[cfg(target_os = "linux")]
    struct LinuxCluster {
        clock: SimClock,
        voters: BTreeMap<u64, ReplicatedGroup<LinuxDisk>>,
        io_q: BTreeMap<u64, VecDeque<GroupIoWork>>,
        net_q: VecDeque<(u64, u64, PeerMessage)>,
        replies: BTreeMap<u64, Outcome<Receipt>>,
    }

    #[cfg(target_os = "linux")]
    impl LinuxCluster {
        fn open_subset(
            root: &Path,
            vids: &[u64],
            crashes: BTreeMap<u64, SharedCrash>,
        ) -> Result<LinuxCluster, String> {
            let auth = authority();
            let mut cl = LinuxCluster {
                clock: SimClock::new(Wall::from_nanos(ADMITTED_NS)),
                voters: BTreeMap::new(),
                io_q: BTreeMap::new(),
                net_q: VecDeque::new(),
                replies: BTreeMap::new(),
            };
            for &vid in vids {
                let crash = crashes.get(&vid).cloned().unwrap_or_else(SharedCrash::none);
                let (rg, init_out) = open_voter(root, vid, auth.clone(), crash)?;
                cl.voters.insert(vid, rg);
                cl.io_q.insert(vid, VecDeque::new());
                cl.absorb(vid, init_out);
            }
            Ok(cl)
        }

        fn open(root: &Path, crashes: BTreeMap<u64, SharedCrash>) -> Result<LinuxCluster, String> {
            Self::open_subset(root, &[1, 2, 3], crashes)
        }

        fn add_voter(&mut self, root: &Path, vid: u64, crash: SharedCrash) -> Result<(), String> {
            let (rg, init_out) = open_voter(root, vid, authority(), crash)?;
            self.voters.insert(vid, rg);
            self.io_q.insert(vid, VecDeque::new());
            self.absorb(vid, init_out);
            Ok(())
        }

        fn absorb(&mut self, from: u64, out: StepOutput) {
            if let Some(q) = self.io_q.get_mut(&from) {
                q.extend(out.io);
            }
            for ev in out.events {
                match ev {
                    GroupOutEvent::Send { to, message } => {
                        self.net_q.push_back((from, to, message));
                    }
                    GroupOutEvent::Reply { token, outcome } => {
                        self.replies.insert(token, outcome);
                    }
                    _ => {}
                }
            }
        }

        fn pump<F>(&mut self, mut on_send: F)
        where
            F: FnMut(u64, u64, &PeerMessage),
        {
            for _ in 0..2048 {
                let mut progress = false;
                for vid in 1..=3u64 {
                    while let Some(work) = self.io_q.get_mut(&vid).and_then(VecDeque::pop_front) {
                        progress = true;
                        let out = self
                            .voters
                            .get_mut(&vid)
                            .expect("voter")
                            .execute_io(work, &self.clock);
                        self.absorb(vid, out);
                    }
                }
                if let Some((from, to, msg)) = self.net_q.pop_front() {
                    progress = true;
                    on_send(from, to, &msg);
                    if let Some(target) = self.voters.get_mut(&to) {
                        let out = target.on_message(msg, Some(&self.clock));
                        self.absorb(to, out);
                    }
                }
                if !progress {
                    break;
                }
            }
        }

        fn tick_all<F>(&mut self, rounds: usize, mut on_send: F)
        where
            F: FnMut(u64, u64, &PeerMessage),
        {
            for _ in 0..rounds {
                let next = self.clock.now_mono().plus(Duration::from_millis(100));
                self.clock.advance_to(next);
                let vids: Vec<u64> = self.voters.keys().copied().collect();
                for vid in vids {
                    let out = self
                        .voters
                        .get_mut(&vid)
                        .expect("voter")
                        .tick(Some(&self.clock));
                    self.absorb(vid, out);
                }
                self.pump(&mut on_send);
            }
        }

        fn elect(&mut self, candidate: u64) -> Result<(), String> {
            let out = self
                .voters
                .get_mut(&candidate)
                .expect("cand")
                .campaign(Some(&self.clock));
            self.absorb(candidate, out);
            self.pump(|_, _, _| {});
            for _ in 0..12 {
                if self.voters[&candidate].role() == StateRole::Leader
                    && self.voters[&candidate].applied_index() >= 1
                {
                    return Ok(());
                }
                self.tick_all(1, |_, _, _| {});
            }
            Err(format!(
                "candidate {candidate} failed to elect and apply no-op"
            ))
        }
    }

    #[cfg(target_os = "linux")]
    fn flush_line(line: &str) {
        let mut out = std::io::stdout();
        let _ = writeln!(out, "\n{line}");
        let _ = out.flush();
    }

    #[cfg(target_os = "linux")]
    fn kill_ack_scenario(root: &str, point: &str) -> String {
        let armed = Arc::new(AtomicBool::new(false));
        let hook = SharedCrash::new(ArmedCrash {
            armed: armed.clone(),
            inner: HookCrash::new(point, std::io::stdout()),
        });
        let mut crashes = BTreeMap::new();
        crashes.insert(1, hook.clone());

        let mut cl = match LinuxCluster::open(Path::new(root), crashes) {
            Ok(c) => c,
            Err(e) => return format!("open failed: {e}"),
        };
        if let Err(e) = cl.elect(1) {
            return format!("bootstrap elect failed: {e}");
        }
        cl.tick_all(2, |_, _, _| {});

        let base_last = cl.voters[&1].persisted_index();
        let b1 = make_batch(1, b"kill-acked-payload");

        // Arm the crash hook strictly for the target batch write.
        armed.store(true, Ordering::SeqCst);
        let out =
            cl.voters
                .get_mut(&1)
                .expect("v1")
                .propose_batch(1, &scope(), &b1, 0, Some(&cl.clock));
        cl.absorb(1, out);

        for _ in 0..16 {
            cl.pump(|from, _to, msg| {
                if from == 1
                    && msg.get_msg_type() == MessageType::MsgAppend
                    && msg.entries.iter().any(|e| e.index > base_last)
                {
                    hook.hit("after_persist_before_send");
                }
            });
            if let Some(Outcome::Applied(r)) = cl.replies.get(&1) {
                flush_line(&format!(
                    "{ACK_WITNESS_PREFIX}{}:{}",
                    r.cursor.index, r.retain_until_ns
                ));
                hook.hit("after_ack");
                break;
            }
            cl.tick_all(1, |_, _, _| {});
        }
        format!("did not block at {point}")
    }

    #[cfg(target_os = "linux")]
    fn check_ack_scenario(root: &str, point: &str, acked_index: u64, acked_ts: u64) -> String {
        let b1 = make_batch(1, b"kill-acked-payload");
        let req = receipt_request(&b1);

        if acked_index > 0 {
            // First open ONLY the 2 surviving followers (v2, v3) while crashed leader v1 stays DOWN,
            // elect v2, and prove the witnessed ACK already survived on the surviving 2-of-3 quorum!
            let mut cl = match LinuxCluster::open_subset(Path::new(root), &[2, 3], BTreeMap::new())
            {
                Ok(c) => c,
                Err(e) => return format!("error: reopen survivors after {point}: {e}"),
            };
            if let Err(e) = cl.elect(2) {
                return format!("error: elect surviving v2 after {point}: {e}");
            }
            cl.tick_all(4, |_, _, _| {});
            for vid in [2u64, 3] {
                let g = cl.voters.get_mut(&vid).expect("survivor");
                let got = match g.lookup_receipt_fenced(acked_index, &scope(), &req, ADMITTED_NS) {
                    Ok(r) => r,
                    Err(e) => {
                        return format!(
                            "error: after {point} surviving voter {vid} (before v1 rejoin) lost witnessed ACK idx={acked_index}: {e}"
                        );
                    }
                };
                if got.cursor.index != acked_index || got.retain_until_ns != acked_ts {
                    return format!(
                        "error: after {point} surviving voter {vid} receipt mismatch: got ({}, {}) want ({acked_index}, {acked_ts})",
                        got.cursor.index, got.retain_until_ns
                    );
                }
            }
            // Now reopen crashed leader v1, let it rejoin, and verify all 3 voters match + idempotent retry.
            if let Err(e) = cl.add_voter(Path::new(root), 1, SharedCrash::none()) {
                return format!("error: reopen crashed v1 after {point}: {e}");
            }
            cl.tick_all(4, |_, _, _| {});

            for vid in 1..=3u64 {
                let g = cl.voters.get_mut(&vid).expect("voter");
                let got = match g.lookup_receipt_fenced(acked_index, &scope(), &req, ADMITTED_NS) {
                    Ok(r) => r,
                    Err(e) => {
                        return format!(
                            "error: after {point} voter {vid} lost witnessed ACK idx={acked_index}: {e}"
                        );
                    }
                };
                if got.cursor.index != acked_index || got.retain_until_ns != acked_ts {
                    return format!(
                        "error: after {point} voter {vid} receipt mismatch: got ({}, {}) want ({acked_index}, {acked_ts})",
                        got.cursor.index, got.retain_until_ns
                    );
                }
                let (rows, _) = match g.scan_fenced(
                    acked_index,
                    &scope(),
                    &[id(2)],
                    Signal::Log,
                    i64::MIN / 2,
                    i64::MAX / 2,
                    ADMITTED_NS,
                ) {
                    Ok(v) => v,
                    Err(e) => return format!("error: after {point} voter {vid} scan failed: {e}"),
                };
                if rows.len() != 1
                    || rows[0].record.payload != Payload::Body(b"kill-acked-payload".to_vec())
                {
                    return format!(
                        "error: after {point} voter {vid} unexpected rows: {:?}",
                        rows.len()
                    );
                }
            }
            // Retry of the exact same BatchId on new leader v2 must return the original receipt without duplicating rows.
            let out = cl.voters.get_mut(&2).expect("v2").propose_batch(
                2,
                &scope(),
                &b1,
                0,
                Some(&cl.clock),
            );
            cl.absorb(2, out);
            for _ in 0..16 {
                cl.pump(|_, _, _| {});
                if cl.replies.contains_key(&2) {
                    break;
                }
                cl.tick_all(1, |_, _, _| {});
            }
            match cl.replies.get(&2) {
                Some(Outcome::Applied(r))
                    if r.cursor.index == acked_index && r.retain_until_ns == acked_ts => {}
                other => {
                    return format!(
                        "error: after {point} retry returned {other:?}, expected original ({acked_index}, {acked_ts})"
                    );
                }
            }
            let (rows_after, _) = match cl.voters[&2].scan_fenced(
                acked_index,
                &scope(),
                &[id(2)],
                Signal::Log,
                i64::MIN / 2,
                i64::MAX / 2,
                ADMITTED_NS,
            ) {
                Ok(v) => v,
                Err(e) => return format!("error: after {point} post-retry scan failed: {e}"),
            };
            if rows_after.len() != 1 {
                return format!(
                    "error: after {point} retry duplicated rows: {}",
                    rows_after.len()
                );
            }
        } else {
            let mut cl = match LinuxCluster::open(Path::new(root), BTreeMap::new()) {
                Ok(c) => c,
                Err(e) => return format!("error: reopen after {point}: {e}"),
            };
            if let Err(e) = cl.elect(2) {
                return format!("error: elect v2 after {point}: {e}");
            }
            cl.tick_all(4, |_, _, _| {});
            // No ACK was witnessed before SIGKILL: cluster must be consistent (either cleanly absent
            // everywhere or cleanly identical across all voters if quorum committed before kill).
            let mut found_receipts = Vec::new();
            for vid in 1..=3u64 {
                let g = cl.voters.get_mut(&vid).expect("voter");
                let applied = g.applied_index();
                match g.lookup_receipt_fenced(applied, &scope(), &req, ADMITTED_NS) {
                    Ok(r) => found_receipts.push(Some((r.cursor.index, r.retain_until_ns))),
                    Err(f) if f.code() == sp_model::Code::NotFound => found_receipts.push(None),
                    Err(e) => {
                        return format!(
                            "error: after {point} voter {vid} unexpected lookup error: {e}"
                        );
                    }
                }
            }
            if !found_receipts.windows(2).all(|w| w[0] == w[1]) {
                return format!(
                    "error: after {point} voters disagreed after recovery: {found_receipts:?}"
                );
            }
        }

        format!("ok {point}")
    }

    #[cfg(target_os = "linux")]
    fn kill_msg_scenario(root: &str, role: &str, point: &str) -> String {
        let armed = Arc::new(AtomicBool::new(false));
        let hook = SharedCrash::new(ArmedCrash {
            armed: armed.clone(),
            inner: HookCrash::new(point, std::io::stdout()),
        });
        let target_voter = if role == "leader" { 1u64 } else { 2u64 };
        let mut crashes = BTreeMap::new();
        crashes.insert(target_voter, hook.clone());

        let mut cl = match LinuxCluster::open(Path::new(root), crashes) {
            Ok(c) => c,
            Err(e) => return format!("open failed: {e}"),
        };
        if let Err(e) = cl.elect(1) {
            return format!("bootstrap elect failed: {e}");
        }
        cl.tick_all(2, |_, _, _| {});

        let base_last = cl.voters[&1].persisted_index();
        let target_idx = base_last + 1;
        let b1 = make_batch(1, b"kill-durable-msg-payload");

        if role == "leader" {
            // Arm leader v1 BEFORE proposing b1 so every WAL step before leader MsgAppend is tested.
            armed.store(true, Ordering::SeqCst);
        }

        let out =
            cl.voters
                .get_mut(&1)
                .expect("v1")
                .propose_batch(1, &scope(), &b1, 0, Some(&cl.clock));
        cl.absorb(1, out);

        for _ in 0..16 {
            cl.pump(|from, to, msg| {
                if role == "leader"
                    && from == 1
                    && msg.get_msg_type() == MessageType::MsgAppend
                    && let Some(last) = msg.entries.last()
                    && last.index >= target_idx
                {
                    flush_line(&format!(
                        "{MSG_WITNESS_PREFIX}leader:{}:{}",
                        msg.term, last.index
                    ));
                    hook.hit("leader_msg_sent");
                }
                if role == "follower"
                    && from == 1
                    && to == 2
                    && msg.get_msg_type() == MessageType::MsgAppend
                    && msg.entries.iter().any(|e| e.index >= target_idx)
                {
                    // Arm follower v2 right before delivering the MsgAppend carrying b1!
                    armed.store(true, Ordering::SeqCst);
                }
                if role == "follower"
                    && from == 2
                    && msg.get_msg_type() == MessageType::MsgAppendResponse
                    && !msg.reject
                    && msg.index >= target_idx
                {
                    flush_line(&format!(
                        "{MSG_WITNESS_PREFIX}follower:{}:{}",
                        msg.term, msg.index
                    ));
                    hook.hit("follower_msg_sent");
                }
            });
            cl.tick_all(1, |_, _, _| {});
        }
        format!("did not block at {role}:{point}")
    }

    #[cfg(target_os = "linux")]
    fn check_msg_scenario(
        root: &str,
        role: &str,
        point: &str,
        want_term: u64,
        want_idx: u64,
    ) -> String {
        let voter_id = if role == "leader" { 1u64 } else { 2u64 };
        let node_dir = Path::new(root).join(format!("v{voter_id}"));
        let disk = match LinuxDisk::new(&node_dir) {
            Ok(d) => d,
            Err(e) => return format!("error: linux disk v{voter_id}: {e}"),
        };
        let dom = match Domain::open(disk, Path::new("g09")) {
            Ok(d) => d,
            Err(e) => return format!("error: domain open v{voter_id}: {e}"),
        };
        let cfg = StoreConfig {
            slot: slot(),
            group: group_id(slot()),
            incarnation: 1,
            segment_bytes: 16 * 512,
            domain: format!("kill-v{voter_id}"),
        };
        let opened = match GroupStore::open_replicated(dom.disk(), &cfg, SharedCrash::none(), None)
        {
            Ok(o) => o,
            Err(e) => return format!("error: reopen WAL v{voter_id} after {role}:{point}: {e}"),
        };

        if want_idx > 0 {
            if opened.proven.hard_state.term < want_term {
                return format!(
                    "error: {role}:{point} sent msg at term {want_term} but durable term is {}",
                    opened.proven.hard_state.term
                );
            }
            if opened.proven.last_index < want_idx {
                return format!(
                    "error: {role}:{point} sent msg with idx {want_idx} but durable WAL last_index is {}",
                    opened.proven.last_index
                );
            }
            let has_entry = opened
                .wal_entries
                .iter()
                .any(|(idx, _, _, payload)| *idx == want_idx && !payload.is_empty());
            if !has_entry {
                return format!(
                    "error: {role}:{point} sent msg with idx {want_idx} but entry is absent from recovered WAL"
                );
            }
        }
        let _ = opened.meta.close();
        drop(opened.wal);
        drop(opened.source);
        drop(dom);
        format!("ok {role}:{point}")
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["kill_ack", root, point] => panic!("{}", kill_ack_scenario(root, point)),
            ["check_ack", root, point, idx, term] => {
                let idx: u64 = idx.parse().expect("idx");
                let term: u64 = term.parse().expect("term");
                report_result(&check_ack_scenario(root, point, idx, term));
            }
            ["kill_msg", root, role, point] => panic!("{}", kill_msg_scenario(root, role, point)),
            ["check_msg", root, role, point, term, idx] => {
                let term: u64 = term.parse().expect("term");
                let idx: u64 = idx.parse().expect("idx");
                report_result(&check_msg_scenario(root, role, point, term, idx));
            }
            _ => panic!("unknown engine-kill scenario {scenario:?}"),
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
#[ignore = "crash child of repl-engine-kill, run by KillHarness"]
fn engine_kill_child_entry() {
    kill::run_from_env();
}

// obligation: D7.1-20 kind=process-kill suite=repl-engine-kill
#[test]
fn a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let harness = KillHarness::reexec("engine_kill_child_entry").expect("test binary path");
        let base_scratch = std::env::temp_dir().join(format!(
            "sp-eng-ack-kill-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        for point in kill::ACK_POINTS {
            let root = base_scratch.join(point);
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create scratch");
            let root_str = root.to_str().expect("UTF-8 scratch path").to_owned();
            let seen = harness
                .kill_at_seen(&["kill_ack", &root_str, point].join("|"), point)
                .unwrap_or_else(|e| panic!("kill_ack at {point}: {e}"));
            let witnessed: Option<(u64, u64)> = seen.iter().find_map(|line| {
                let rest = line.trim().strip_prefix(kill::ACK_WITNESS_PREFIX)?;
                let (idx, term) = rest.split_once(':')?;
                Some((idx.parse().ok()?, term.parse().ok()?))
            });
            if point == "after_ack" {
                assert!(
                    witnessed.is_some(),
                    "expected ACK_WITNESS before `after_ack` crash point (seen={seen:?})"
                );
            } else {
                assert!(
                    witnessed.is_none(),
                    "ACK MUST NOT be released before `after_ack` (killed at {point}, seen={seen:?})"
                );
            }
            let (idx, term) = witnessed.unwrap_or((0, 0));
            let answer = harness
                .run(
                    &[
                        "check_ack",
                        &root_str,
                        point,
                        &idx.to_string(),
                        &term.to_string(),
                    ]
                    .join("|"),
                )
                .unwrap_or_else(|e| panic!("reopen check_ack after {point}: {e}"));
            assert!(
                answer.starts_with("ok"),
                "reopen check_ack after {point} failed: {answer}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let _ = std::fs::remove_dir_all(&base_scratch);
    }
}

// obligation: D7.1-20 kind=process-kill suite=repl-engine-kill
#[test]
fn no_message_leaves_before_its_entries_are_durable() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use sp_durablefs::KillHarness;
        let harness = KillHarness::reexec("engine_kill_child_entry").expect("test binary path");
        let base_scratch = std::env::temp_dir().join(format!(
            "sp-eng-msg-kill-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let cases: Vec<(&str, &str)> = kill::LEADER_MSG_POINTS
            .iter()
            .map(|&p| ("leader", p))
            .chain(kill::FOLLOWER_MSG_POINTS.iter().map(|&p| ("follower", p)))
            .collect();
        for (role, point) in cases {
            let root = base_scratch.join(format!("{role}-{point}"));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create scratch");
            let root_str = root.to_str().expect("UTF-8 scratch path").to_owned();
            let seen = harness
                .kill_at_seen(&["kill_msg", &root_str, role, point].join("|"), point)
                .unwrap_or_else(|e| panic!("kill_msg at {role}:{point}: {e}"));
            let witnessed: Option<(u64, u64)> = seen.iter().find_map(|line| {
                let rest = line.trim().strip_prefix(kill::MSG_WITNESS_PREFIX)?;
                let mut parts = rest.split(':');
                let r = parts.next()?;
                if r != role {
                    return None;
                }
                let term: u64 = parts.next()?.parse().ok()?;
                let idx: u64 = parts.next()?.parse().ok()?;
                Some((term, idx))
            });
            let is_post_send = point == "leader_msg_sent" || point == "follower_msg_sent";
            if is_post_send {
                assert!(
                    witnessed.is_some(),
                    "expected MSG_SENT witness before {role}:{point} (seen={seen:?})"
                );
            } else {
                assert!(
                    witnessed.is_none(),
                    "PR-2 VIOLATION: {role} emitted message before WAL durability (killed at {point}, seen={seen:?})"
                );
            }
            let (term, idx) = witnessed.unwrap_or((0, 0));
            let answer = harness
                .run(
                    &[
                        "check_msg",
                        &root_str,
                        role,
                        point,
                        &term.to_string(),
                        &idx.to_string(),
                    ]
                    .join("|"),
                )
                .unwrap_or_else(|e| panic!("reopen check_msg after {role}:{point}: {e}"));
            assert!(
                answer.starts_with("ok"),
                "reopen check_msg after {role}:{point} failed: {answer}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
        let _ = std::fs::remove_dir_all(&base_scratch);
    }
}
