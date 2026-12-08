//! Compact chunked control snapshots, atomic generation installation, and typed missing/mismatched
//! state-store refusals naming `replace-node` or `restore` (`plan2` Task 2.17).
//!
//! Covers obligations `O86-1` and `I-ctl-4`.

use std::path::Path;

use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::retry::RetryConfig;
use sp_control::snapshot::{
    CONTROL_SNAPSHOT_RECORD_LIMIT, SnapshotError, build_control_snapshot,
    verify_and_restore_snapshot,
};
use sp_control::store::{
    ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity, ControlStoreError,
};
use sp_model::{Code, Id, Outcome};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    )
}

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

// obligation: O86-1, I-ctl-4
#[test]
fn a_control_snapshot_is_chunked_below_the_record_limit_and_installs_atomically() {
    let cluster_id = id(0xAA, 30);
    let ctl_group = id(0xC0, 30);
    let org = id(0x01, 30);

    let cfg_sender = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut sender =
        ControlDomain::create(sim_disk(301), Path::new("ctl"), cfg_sender).expect("create sender");

    // Populate 120 book records of 900 bytes each (~108 KiB) so the snapshot MUST span multiple chunks.
    for i in 1..=120u64 {
        let cmd = Command {
            id: id(0x90, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: vec![(i % 251) as u8; 900],
            },
        };
        let (out, _) = sender
            .commit_command(cmd, 1_000 + i as i64, 2)
            .expect("commit");
        assert!(matches!(out, Outcome::Applied(_)));
    }

    // Build snapshot with 16 KiB chunk limit (well below CONTROL_SNAPSHOT_RECORD_LIMIT = 64 KiB).
    let chunk_limit = 16 * 1024;
    let snap = sender.build_snapshot(chunk_limit).expect("build snapshot");
    assert!(
        snap.chunks.len() >= 6,
        "expected multiple chunks, got {}",
        snap.chunks.len()
    );
    for (idx, chunk) in snap.chunks.iter().enumerate() {
        assert_eq!(chunk.chunk_index, idx as u32);
        assert_eq!(chunk.total_chunks, snap.chunks.len() as u32);
        assert!(
            chunk.encoded_len() <= chunk_limit
                && chunk.encoded_len() <= CONTROL_SNAPSHOT_RECORD_LIMIT,
            "chunk {idx} exceeded limit: {} > {chunk_limit}",
            chunk.encoded_len()
        );
    }

    // Standalone verification reproduces identical table digests.
    let restored_state =
        verify_and_restore_snapshot(&snap, RetryConfig::default()).expect("verify");
    assert_eq!(
        restored_state.table_digests(),
        sender.state().table_digests()
    );

    // Prepare receiver on an older state with 1 record; corrupted snapshot leaves receiver untouched!
    let cfg_recv = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 2, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let mut receiver = ControlDomain::create(sim_disk(302), Path::new("ctl"), cfg_recv.clone())
        .expect("create receiver");
    let seed_cmd = Command {
        id: id(0x91, 1),
        issued_at_ns: 500,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org,
            book_id: id(0x09, 1),
            value: b"old-state".to_vec(),
        },
    };
    receiver.commit_command(seed_cmd, 500, 1).expect("seed old");
    let old_digest = receiver.state().state_digest();

    let mut bad_snap = snap.clone();
    bad_snap.chunks[1].payload[0] ^= 0xFF;
    let err = receiver
        .install_snapshot(&bad_snap)
        .expect_err("corrupt chunk refused");
    assert!(matches!(
        err,
        ControlStoreError::Snapshot(SnapshotError::ChunkDigestMismatch { .. })
    ));
    assert_eq!(
        receiver.state().state_digest(),
        old_digest,
        "failed install leaves old state intact"
    );

    // Atomic install of valid snapshot switches generation, clears authority view (PR-5), and persists across reopen!
    let install_report = receiver.install_snapshot(&snap).expect("install snapshot");
    assert!(install_report.recovered_from_snapshot);
    assert_eq!(
        receiver.state().table_digests(),
        sender.state().table_digests()
    );
    assert!(
        receiver.authority().current().is_none(),
        "authority cell must start empty after snapshot install until published (PR-5)"
    );

    let disk = receiver.into_disk().expect("into_disk");
    let (reopened, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg_recv).expect("reopen");
    assert_eq!(
        reopened.state().table_digests(),
        sender.state().table_digests()
    );
    assert_eq!(reopened.state().applied_index(), 120);
    // Retry metadata survived snapshot install!
    assert!(reopened.state().retry().get(&id(0x90, 1)).is_some());

    // Attempting to build with chunk_limit > CONTROL_SNAPSHOT_RECORD_LIMIT is refused.
    assert!(matches!(
        build_control_snapshot(
            cluster_id,
            1,
            sender.state(),
            CONTROL_SNAPSHOT_RECORD_LIMIT + 1
        ),
        Err(SnapshotError::ChunkLimitExceeded { .. })
    ));
}

// obligation: O86-1
#[test]
fn a_missing_or_mismatched_state_store_refuses_with_a_typed_error_naming_replace_node_or_restore() {
    let cluster_id = id(0xAA, 31);
    let ctl_group = id(0xC0, 31);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };

    // 1. Missing state store (empty disk opened as existing voter) refuses naming replace-node or restore.
    let empty_disk = sim_disk(311);
    let err = ControlDomain::open_existing(empty_disk, Path::new("ctl"), cfg.clone())
        .err()
        .expect("missing state store must refuse");
    assert!(
        matches!(err, ControlStoreError::MissingStateStore { .. }),
        "got {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("replace-node") && msg.contains("restore"),
        "missing state store error must name replace-node or restore: {msg}"
    );
    let fault = err.to_fault();
    assert!(!fault.retryable());
    assert_eq!(fault.code(), Code::Unavailable);

    // 2. Mismatched identity (wrong cluster_id and wrong incarnation) refuses naming replace-node or restore.
    let disk1 = sim_disk(312);
    let dom1 = ControlDomain::create(disk1, Path::new("ctl"), cfg.clone()).expect("create");
    let disk1 = dom1.into_disk().expect("into_disk");

    let mut wrong_cluster = cfg.clone();
    wrong_cluster.identity.cluster_id = id(0xBB, 99);
    let err_cluster = ControlDomain::open_existing(disk1, Path::new("ctl"), wrong_cluster)
        .err()
        .expect("mismatched cluster must refuse");
    assert!(matches!(
        err_cluster,
        ControlStoreError::MismatchedStateStore { .. }
    ));
    let msg_c = err_cluster.to_string();
    assert!(
        msg_c.contains("replace-node") && msg_c.contains("restore"),
        "mismatched cluster error must name replace-node or restore: {msg_c}"
    );

    let disk2 = sim_disk(313);
    let dom2 = ControlDomain::create(disk2, Path::new("ctl"), cfg.clone()).expect("create 2");
    let disk2 = dom2.into_disk().expect("into_disk 2");

    let mut wrong_incarnation = cfg;
    wrong_incarnation.identity.incarnation = 2;
    let err_inc = ControlDomain::open_existing(disk2, Path::new("ctl"), wrong_incarnation)
        .err()
        .expect("mismatched incarnation must refuse");
    assert!(matches!(
        err_inc,
        ControlStoreError::MismatchedStateStore { .. }
    ));
    let msg_i = err_inc.to_string();
    assert!(
        msg_i.contains("replace-node") && msg_i.contains("restore"),
        "mismatched incarnation error must name replace-node or restore: {msg_i}"
    );
}

#[test]
fn mismatched_redb_behind_cut_or_ahead_of_wal_refuses_naming_replace_node_or_restore() {
    use sp_durablefs::DurableDisk;
    use sp_sim::Disk;
    let cluster_id = id(0xAA, 32);
    let ctl_group = id(0xC0, 32);
    let org = id(0x01, 32);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 8,
            max_tail_bytes: 1024 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };

    // 1. Save a copy of control.redb at applied_index = 4 (before cut at 8), then advance past cut at 8,
    //    then replace control.redb with the older copy (simulating R-20 rollback behind cut_meta.cut_index).
    let mut dom =
        ControlDomain::create(sim_disk(321), Path::new("ctl"), cfg.clone()).expect("create");
    for i in 1..=4u64 {
        let cmd = Command {
            id: id(0x92, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: b"pre-cut".to_vec(),
            },
        };
        dom.commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
    }
    let mut disk = dom.into_disk().expect("into_disk 1");
    let db_path = Path::new("ctl/ctl-1/control.redb");
    let old_db_bytes = {
        let f = disk.open(db_path).expect("open db");
        let len = disk.len(f).expect("len") as usize;
        let mut buf = vec![0u8; len];
        disk.read_exact_at(f, 0, &mut buf).expect("read");
        disk.close(f);
        buf
    };

    let (mut dom, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg.clone()).expect("reopen 1");
    for i in 5..=10u64 {
        let cmd = Command {
            id: id(0x92, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: b"post-cut".to_vec(),
            },
        };
        dom.commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
    }
    assert_eq!(dom.last_cut_index(), 8);
    let mut disk = dom.into_disk().expect("into_disk 2");

    // Overwrite ctl-1/control.redb with the pre-cut copy (applied_index = 4 < cut_index = 8).
    let f = disk.open(db_path).expect("open db write");
    disk.set_len(f, old_db_bytes.len() as u64).expect("set_len");
    disk.write_all_at(f, 0, &old_db_bytes).expect("write");
    disk.sync_data(f).expect("sync");
    disk.close(f);

    let err = ControlDomain::open_existing(disk, Path::new("ctl"), cfg.clone())
        .err()
        .expect("redb behind cut_index must refuse");
    assert!(
        matches!(err, ControlStoreError::MismatchedStateStore { .. }),
        "expected MismatchedStateStore for redb behind cut_index, got {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("replace-node") && msg.contains("restore"),
        "error must name replace-node or restore: {msg}"
    );

    // 2. Mismatched WAL behind redb (header.applied_index > wal.last_index) MUST refuse MismatchedStateStore!
    let mut dom2 =
        ControlDomain::create(sim_disk(322), Path::new("ctl"), cfg.clone()).expect("create 2");
    for i in 1..=3u64 {
        let cmd = Command {
            id: id(0x93, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: b"wal-check".to_vec(),
            },
        };
        dom2.commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
    }
    let mut disk2 = dom2.into_disk().expect("into_disk 2");
    let frontier_snapshot = {
        let p = Path::new("ctl/wal-1/frontier");
        let f = disk2.open(p).expect("open frontier");
        let len = disk2.len(f).expect("len") as usize;
        let mut buf = vec![0u8; len];
        disk2.read_exact_at(f, 0, &mut buf).expect("read");
        disk2.close(f);
        buf
    };
    let (mut dom2, _) =
        ControlDomain::open_existing(disk2, Path::new("ctl"), cfg.clone()).expect("reopen 2");
    for i in 4..=6u64 {
        let cmd = Command {
            id: id(0x93, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: b"wal-check-2".to_vec(),
            },
        };
        dom2.commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
    }
    let mut disk2 = dom2.into_disk().expect("into_disk 3");
    // Roll back WAL frontier to index 3 while control.redb is at applied_index 6!
    {
        let p = Path::new("ctl/wal-1/frontier");
        let f = disk2.open(p).expect("open frontier");
        disk2.write_all_at(f, 0, &frontier_snapshot).expect("write");
        disk2.sync_data(f).expect("sync");
        disk2.close(f);
    }
    let err2 = ControlDomain::open_existing(disk2, Path::new("ctl"), cfg.clone())
        .err()
        .expect("redb ahead of WAL must refuse");
    assert!(
        matches!(err2, ControlStoreError::MismatchedStateStore { .. }),
        "expected MismatchedStateStore for redb ahead of WAL, got {err2:?}"
    );
    let msg2 = err2.to_string();
    assert!(
        msg2.contains("replace-node") && msg2.contains("restore"),
        "error must name replace-node or restore: {msg2}"
    );

    // 3. Missing WAL frontier while CONTROL_ID + control.redb exist refuses MissingStateStore naming replace-node or restore.
    let mut dom3 =
        ControlDomain::create(sim_disk(323), Path::new("ctl"), cfg.clone()).expect("create 3");
    let cmd3 = Command {
        id: id(0x93, 99),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PutBookRecord {
            org,
            book_id: id(0x02, 99),
            value: b"wal-missing".to_vec(),
        },
    };
    dom3.commit_command(cmd3, 1_000, 1).expect("commit");
    let mut disk3 = dom3.into_disk().expect("into_disk 4");
    disk3
        .remove(Path::new("ctl/wal-1/frontier"))
        .expect("remove frontier");
    let err3 = ControlDomain::open_existing(disk3, Path::new("ctl"), cfg)
        .err()
        .expect("missing WAL frontier must refuse");
    assert!(
        matches!(err3, ControlStoreError::MissingStateStore { .. }),
        "expected MissingStateStore for missing WAL, got {err3:?}"
    );
    let msg3 = err3.to_string();
    assert!(
        msg3.contains("replace-node") && msg3.contains("restore"),
        "missing WAL error must name replace-node or restore: {msg3}"
    );
}

#[test]
fn control_snapshot_decode_rejects_hostile_truncation_trailing_and_repeated_installs_merge_manifest()
 {
    use sp_control::snapshot::{
        CONTROL_SNAPSHOT_CHUNK_MAGIC, CONTROL_SNAPSHOT_CHUNK_TARGET, ControlSnapshotChunk,
        ControlSnapshotManifest,
    };
    // 1. Short buffer with valid "SPCK" magic returns Truncated (not BadMagic).
    let mut short_chunk = Vec::from(CONTROL_SNAPSHOT_CHUNK_MAGIC);
    short_chunk.extend_from_slice(&[1, 0, 0, 0]);
    assert_eq!(
        ControlSnapshotChunk::decode(&short_chunk),
        Err(SnapshotError::Truncated)
    );

    // 2. Trailing byte on chunk returns TrailingBytes (not Truncated).
    let cluster_id = id(0xAA, 33);
    let ctl_group = id(0xC0, 33);
    let org = id(0x01, 33);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(331), Path::new("ctl"), cfg.clone()).expect("create");
    let snap = dom
        .build_snapshot(CONTROL_SNAPSHOT_CHUNK_TARGET)
        .expect("build");
    let mut with_trailing = snap.chunks[0].encode();
    with_trailing.push(0x99);
    assert_eq!(
        ControlSnapshotChunk::decode(&with_trailing),
        Err(SnapshotError::TrailingBytes)
    );

    // 3. Manifest with all-zero cluster_id returns CorruptRecord (not Truncated).
    let mut zero_id_manifest = snap.manifest.encode();
    zero_id_manifest[6..22].fill(0);
    assert!(matches!(
        ControlSnapshotManifest::decode(&zero_id_manifest),
        Err(SnapshotError::CorruptRecord(_))
    ));

    // 4. Repeated install_snapshot past MAX_MANIFEST_SEGMENTS merges manifest (R-24) and never hits ManifestFull!
    let mut sender =
        ControlDomain::create(sim_disk(332), Path::new("ctl"), cfg).expect("create sender");
    for i in 1..=(sp_durablefs::MAX_MANIFEST_SEGMENTS as u64 + 4) {
        let cmd = Command {
            id: id(0x94, i),
            issued_at_ns: 1_000 + i as i64,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org,
                book_id: id(0x02, i),
                value: b"snap-repeat".to_vec(),
            },
        };
        sender
            .commit_command(cmd, 1_000 + i as i64, 1)
            .expect("commit");
        let s = sender
            .build_snapshot(CONTROL_SNAPSHOT_CHUNK_TARGET)
            .expect("build");
        dom.install_snapshot(&s)
            .unwrap_or_else(|e| panic!("install #{i} failed: {e}"));
    }
}

#[test]
fn cut_now_and_install_snapshot_are_crash_atomic_at_every_operation_boundary() {
    use std::sync::{Arc, Mutex};

    use sp_durablefs::{DurableDisk, Owner};
    use sp_sim::{CrashPolicy, Disk, DiskError, DiskResult};

    struct CrashHandle {
        inner: Arc<Mutex<SimDisk>>,
        ops: Arc<Mutex<usize>>,
        armed: Arc<Mutex<Option<usize>>>,
    }

    struct SharedCrashDisk {
        inner: Arc<Mutex<SimDisk>>,
        ops: Arc<Mutex<usize>>,
        armed: Arc<Mutex<Option<usize>>>,
        frozen: Arc<Mutex<bool>>,
    }

    impl SharedCrashDisk {
        fn new(disk: SimDisk) -> (SharedCrashDisk, CrashHandle) {
            let inner = Arc::new(Mutex::new(disk));
            let ops = Arc::new(Mutex::new(0usize));
            let armed = Arc::new(Mutex::new(None));
            let frozen = Arc::new(Mutex::new(false));
            (
                SharedCrashDisk {
                    inner: inner.clone(),
                    ops: ops.clone(),
                    armed: armed.clone(),
                    frozen,
                },
                CrashHandle { inner, ops, armed },
            )
        }

        fn is_frozen(&self) -> bool {
            *self
                .frozen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn bump_and_maybe_crash(&self) -> DiskResult<()> {
            if self.is_frozen() {
                return Err(DiskError::StaleHandle);
            }
            let mut ops = self
                .ops
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cur = *ops;
            *ops += 1;
            let target = *self
                .armed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if Some(cur) == target {
                drop(ops);
                // Freeze immediately after power-loss crash so no destructor or latch write can
                // touch the post-crash disk image (modeling abrupt power loss at op `cur`).
                *self
                    .frozen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                self.inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .crash(CrashPolicy::Subset);
                return Err(DiskError::DiskLost);
            }
            Ok(())
        }
    }

    impl Disk for SharedCrashDisk {
        type File = <SimDisk as Disk>::File;

        fn create(&mut self, path: &Path) -> DiskResult<Self::File> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .create(path)
        }
        fn open(&mut self, path: &Path) -> DiskResult<Self::File> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(path)
        }
        fn write_all_at(&mut self, file: Self::File, offset: u64, data: &[u8]) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .write_all_at(file, offset, data)
        }
        fn read_exact_at(
            &mut self,
            file: Self::File,
            offset: u64,
            buf: &mut [u8],
        ) -> DiskResult<()> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .read_exact_at(file, offset, buf)
        }
        fn len(&self, file: Self::File) -> DiskResult<u64> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(file)
        }
        fn set_len(&mut self, file: Self::File, len: u64) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .set_len(file, len)
        }
        fn sync_data(&mut self, file: Self::File) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sync_data(file)
        }
        fn rename(&mut self, from: &Path, to: &Path) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .rename(from, to)
        }
        fn remove(&mut self, path: &Path) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(path)
        }
        fn sync_dir(&mut self, path: &Path) -> DiskResult<()> {
            self.bump_and_maybe_crash()?;
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sync_dir(path)
        }
        fn list(&self, dir: &Path) -> DiskResult<Vec<String>> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .list(dir)
        }
        fn bytes_submitted(&self) -> u64 {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .bytes_submitted()
        }
    }

    impl DurableDisk for SharedCrashDisk {
        fn close(&mut self, file: Self::File) {
            if self.is_frozen() {
                return;
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close(file);
        }
        fn lock_owner(&mut self, path: &Path) -> DiskResult<Option<Owner>> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .lock_owner(path)
        }
        fn list_other(&self, dir: &Path) -> DiskResult<Vec<String>> {
            if self.is_frozen() {
                return Err(sp_sim::DiskError::StaleHandle);
            }
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .list_other(dir)
        }
    }

    let cluster_id = id(0xAA, 34);
    let ctl_group = id(0xC0, 34);
    let org = id(0x01, 34);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy {
            max_tail_commands: 1000,
            max_tail_bytes: 16 * 1024 * 1024,
        },
        segment_bytes: 1024 * 1024,
        initial_layout: None,
    };

    // Build a target snapshot with 10 records for the install_snapshot crash sweep.
    let snap = {
        let mut s = ControlDomain::create(sim_disk(340), Path::new("ctl"), cfg.clone()).expect("s");
        for i in 1..=10u64 {
            let cmd = Command {
                id: id(0x95, i),
                issued_at_ns: 2_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: id(0x02, i),
                    value: vec![0xCC; 128],
                },
            };
            s.commit_command(cmd, 2_000 + i as i64, 2).expect("commit");
        }
        s.build_snapshot(sp_control::snapshot::CONTROL_SNAPSHOT_CHUNK_TARGET)
            .expect("build snap")
    };
    let snap_digests = verify_and_restore_snapshot(&snap, RetryConfig::default())
        .expect("verify snap")
        .table_digests();

    let setup_dom = |seed: u64| {
        let (disk, h) = SharedCrashDisk::new(sim_disk(seed));
        let mut dom = ControlDomain::create(disk, Path::new("ctl"), cfg.clone()).expect("create");
        for i in 1..=4u64 {
            let cmd = Command {
                id: id(0x96, i),
                issued_at_ns: 1_000 + i as i64,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: id(0x09, i),
                    value: b"before".to_vec(),
                },
            };
            dom.commit_command(cmd, 1_000 + i as i64, 1)
                .expect("commit");
        }
        let pre_digests = dom.state().table_digests();
        (dom, h.inner, h.ops, h.armed, pre_digests)
    };

    // 1. Crash-at-every-operation sweep over ControlDomain::cut_now().
    let cut_total_ops = {
        let (mut dom, _, ops, _, _) = setup_dom(341);
        *ops.lock().unwrap() = 0;
        dom.cut_now().expect("probe cut");
        *ops.lock().unwrap()
    };
    assert!(
        cut_total_ops >= 8,
        "expected >= 8 mutating disk ops in cut_now"
    );
    for k in 0..cut_total_ops {
        let (mut dom, inner, ops, armed, pre_digests) = setup_dom(341 + k as u64);
        *ops.lock().unwrap() = 0;
        *armed.lock().unwrap() = Some(k);
        let _ = dom.cut_now();
        *armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        drop(dom);
        let crashed_disk = Arc::try_unwrap(inner)
            .expect("unique disk")
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (reopened, _) =
            ControlDomain::open_existing(crashed_disk, Path::new("ctl"), cfg.clone())
                .unwrap_or_else(|e| {
                    panic!("cut_now crash at op {k}/{cut_total_ops} failed reopen: {e}")
                });
        assert_eq!(
            reopened.state().table_digests(),
            pre_digests,
            "cut_now crash at op {k} must recover exact state"
        );
        assert!(
            reopened.authority().current().is_none(),
            "authority must start empty after crash reopen"
        );
    }

    // 2. Crash-at-every-operation sweep over ControlDomain::install_snapshot().
    let install_total_ops = {
        let (mut dom, _, ops, _, _) = setup_dom(500);
        *ops.lock().unwrap() = 0;
        dom.install_snapshot(&snap).expect("probe install");
        *ops.lock().unwrap()
    };
    assert!(
        install_total_ops >= 12,
        "expected >= 12 mutating disk ops in install_snapshot"
    );
    for k in 0..install_total_ops {
        let (mut dom, inner, ops, armed, pre_digests) = setup_dom(500 + k as u64);
        *ops.lock().unwrap() = 0;
        *armed.lock().unwrap() = Some(k);
        let _ = dom.install_snapshot(&snap);
        *armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        drop(dom);
        let crashed_disk = Arc::try_unwrap(inner)
            .expect("unique disk")
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (reopened, _) =
            ControlDomain::open_existing(crashed_disk, Path::new("ctl"), cfg.clone())
                .unwrap_or_else(|e| {
                    panic!(
                        "install_snapshot crash at op {k}/{install_total_ops} failed reopen: {e}"
                    )
                });
        let got = reopened.state().table_digests();
        assert!(
            got == pre_digests || got == snap_digests,
            "install_snapshot crash at op {k}/{install_total_ops} left torn state!"
        );
        assert!(
            reopened.authority().current().is_none(),
            "authority must start empty after crash reopen"
        );
    }
}
