//! The group WAL: frames, the two-slot frontier and the proven-boundary recovery rule (Task 1.4).
//!
//! Evidence kinds are named honestly: `sim` tests crash a simulated disk at every operation boundary and replay the
//! TLC schedules through the simulator's executor against the real core; the `process-kill` test kills a re-executed
//! test binary at the named crash points of the driver and reopens in a fresh process (restart, not power loss);
//! everything else is a production test of the real code.

mod common;

use common::{
    Ctl, FrameKind, GENERATION, GROUP, Gate, Recorder, Scenario, bytes, check_recovered,
    create_wal, drive_until, file_len, open_wal, paths, peek, poke, replay, run_batches, scenario,
    schedule, serial, snapshot, verify_frames,
};
use sp_durablefs::{DurableDisk, KillHarness, NoCrash};
use sp_sim::sim;
use sp_sim::{
    Completion, CompletionId, CrashPolicy, Disk, DiskConfig, DiskError, Rng, Seed, SimDisk, Suite,
    World, WorldConfig,
};
use sp_storage::wal::{
    Action, AppendError, CertifiedFrame, CoreConfig, Corruption, CreateError, CreateParams,
    FrameError, FrontierError, FrontierHeader, HardState, Input, IoResult, Kind, Locator,
    MAX_PAYLOAD, OpenError, Position, RECORD_LEN, REGION, ReadError, Slot, Status, WAL_POINTS,
    WalCore, WalDriver, WalEvent, crc32c, create, decode, decode_frontier_header, decode_header,
    decode_slot, encode, encode_frontier_header, encode_slot_region, frame_len, read_frame,
    slot_offset,
};

// ---------------------------------------------------------------------------------------------------------------
// Small builders

fn e(index: u64, term: u64, tag: u8, len: usize) -> Input {
    Input::Entry {
        index,
        term,
        payload: vec![tag; len],
    }
}

fn h(term: u64, vote: u64, commit: u64) -> Input {
    Input::HardState(HardState { term, vote, commit })
}

fn sim_disk(sector: usize, seed: u64) -> SimDisk {
    SimDisk::standalone(
        DiskConfig {
            sector_size: sector,
            ..DiskConfig::default()
        },
        Seed(seed),
    )
}

fn params(base_index: u64, base_term: u64, hard_state: HardState) -> CreateParams {
    CreateParams {
        group: GROUP,
        generation: GENERATION,
        base_index,
        base_term,
        hard_state,
    }
}

/// A scenario with the given batches and no base, for `flat` and `cum`.
fn plan(sector: usize, segment_bytes: u64, batches: Vec<Vec<Input>>) -> Scenario {
    Scenario {
        sector,
        tear: false,
        segment_bytes,
        base_index: 0,
        base_term: 0,
        seed_hs: HardState::default(),
        batches,
    }
}

/// A WAL on a disk with its core and driver, driven inline.
struct Rig<D: DurableDisk> {
    disk: D,
    core: WalCore,
    driver: WalDriver<D, NoCrash>,
}

impl<D: DurableDisk> Rig<D> {
    fn new(mut disk: D, params: CreateParams, segment_bytes: u64, incarnation: u64) -> Rig<D> {
        let proven = create(&mut disk, &paths(), &params).expect("create");
        Rig::attach(disk, &proven, segment_bytes, incarnation)
    }

    fn attach(
        disk: D,
        proven: &sp_storage::wal::Proven,
        segment_bytes: u64,
        incarnation: u64,
    ) -> Rig<D> {
        Rig {
            disk,
            core: WalCore::new(
                CoreConfig {
                    incarnation,
                    segment_bytes,
                },
                proven,
            ),
            driver: WalDriver::new(paths(), NoCrash),
        }
    }

    /// Appends the batch and drives it to its certification.
    fn certify(&mut self, inputs: Vec<Input>) -> Vec<CertifiedFrame> {
        let (_, actions) = self.core.append(inputs).expect("append");
        let mut frames = Vec::new();
        for event in self.driver.drain(&mut self.disk, &mut self.core, actions) {
            match event {
                WalEvent::Certified { frames: f, .. } => frames.extend(f),
                WalEvent::Latched(l) => panic!("the WAL latched: {l:?}"),
                WalEvent::Refused => panic!("a batch was refused"),
            }
        }
        frames
    }

    /// Appends the batch and executes its actions until `stop` accepts the next one, which is returned unexecuted.
    fn stage(&mut self, inputs: Vec<Input>, stop: &dyn Fn(&Action) -> bool) -> Option<Action> {
        let (_, actions) = self.core.append(inputs).expect("append");
        let (events, stopped) = drive_until(
            &mut self.driver,
            &mut self.disk,
            &mut self.core,
            actions,
            stop,
        );
        assert!(
            events
                .iter()
                .all(|ev| !matches!(ev, WalEvent::Certified { .. })),
            "nothing may be certified while a batch is staged"
        );
        stopped
    }

    fn into_disk(mut self) -> D {
        self.driver.close(&mut self.disk);
        self.disk
    }
}

fn is_write_frontier(action: &Action) -> bool {
    matches!(action, Action::WriteFrontier { .. })
}

fn is_sync_frontier(action: &Action) -> bool {
    matches!(action, Action::SyncFrontier { .. })
}

// ---------------------------------------------------------------------------------------------------------------
// The frame codec

// obligation: D7.1-1
#[test]
fn crc32c_matches_the_rfc_3720_vectors() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    assert_eq!(crc32c(&[0xFFu8; 32]), 0x62A8_AB43);
    let up: Vec<u8> = (0u8..32).collect();
    assert_eq!(crc32c(&up), 0x46DD_794E);
    let down: Vec<u8> = (0u8..32).rev().collect();
    assert_eq!(crc32c(&down), 0x113F_DB5C);
    let read_pdu: [u8; 48] = [
        0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
        0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    assert_eq!(crc32c(&read_pdu), 0xD996_3A56);
}

// obligation: D7.1-1
#[test]
fn a_frame_is_sector_aligned_and_a_change_of_any_byte_of_it_is_rejected() {
    for unit in [512u32, 4096] {
        for len in [0usize, 1, 100, unit as usize - 72, unit as usize - 71, 5000] {
            let at = Position {
                group: 7,
                generation: 3,
                segment: 2,
                offset: u64::from(unit) * 5,
            };
            let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let frame = encode(at, Kind::Entry, 9, 4, 11, &payload, unit).expect("encode");
            assert_eq!(frame.len() as u64, frame_len(len as u32, unit));
            assert_eq!(frame.len() % unit as usize, 0, "sector aligned");
            assert!(frame.len() >= 72 + len && frame.len() < 72 + len + unit as usize);
            let decoded = decode(&frame, at, unit).expect("decode");
            assert_eq!(
                (decoded.kind, decoded.index, decoded.term),
                (Kind::Entry, 9, 4)
            );
            assert_eq!(decoded.payload, payload);
            for i in 0..frame.len() {
                let mut bad = frame.clone();
                bad[i] ^= 0x10;
                assert!(
                    decode(&bad, at, unit).is_err(),
                    "unit {unit}, {len} payload bytes: a change of byte {i} was accepted"
                );
            }
        }
    }
    // A hard state has exactly three words.
    let at = Position::default();
    assert_eq!(
        encode(at, Kind::HardState, 0, 0, 0, &[1, 2, 3], 4096),
        Err(FrameError::Shape)
    );
    let ok = encode(at, Kind::HardState, 0, 0, 0, &[0u8; 24], 4096).expect("encode");
    assert_eq!(decode(&ok, at, 4096).expect("decode").kind, Kind::HardState);
}

// obligation: D7.1-1, D7.1-5
#[test]
fn a_valid_frame_at_another_offset_or_segment_is_rejected() {
    let at = Position {
        group: 7,
        generation: 3,
        segment: 0,
        offset: 0,
    };
    let frame = encode(at, Kind::Entry, 1, 1, 0, b"payload", 4096).expect("encode");
    for other in [
        Position { offset: 4096, ..at },
        Position { segment: 1, ..at },
        Position { group: 8, ..at },
        Position {
            generation: 4,
            ..at
        },
    ] {
        match decode(&frame, other, 4096) {
            Err(FrameError::Position { found }) => assert_eq!(found, at),
            got => panic!("a valid frame of {at:?} read at {other:?}: {got:?}"),
        }
    }

    // The same through the files: certified frames of two segments, then a valid frame copied over another one.
    let unit = 4096usize;
    for (from, to) in [(1usize, 2usize), (0, 3), (3, 0), (2, 1)] {
        // Every entry fills one frame, every frame is a segment of two (segment_bytes = 2 units).
        let batches: Vec<Vec<Input>> = (1u64..=4).map(|i| vec![e(i, 1, i as u8, 100)]).collect();
        let mut rig = Rig::new(
            sim_disk(unit, 1),
            params(0, 0, HardState::default()),
            2 * unit as u64,
            1,
        );
        let mut frames = Vec::new();
        for batch in &batches {
            frames.extend(rig.certify(batch.clone()));
        }
        let mut disk = rig.into_disk();
        let src = frames[from].locator;
        let dst = frames[to].locator;
        let copy = peek(&mut disk, &paths().segment(src.segment), src.offset, unit);
        poke(&mut disk, &paths().segment(dst.segment), dst.offset, &copy);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(Corruption::FramePosition { segment, offset })) => {
                assert_eq!((segment, offset), (dst.segment, dst.offset));
            }
            got => panic!("frame {from} copied over frame {to}: {got:?}"),
        }
        // A read by the locator of the damaged frame is refused, too.
        match read_frame(&mut disk, &paths(), unit as u32, &dst) {
            Err(ReadError::Corrupt(Corruption::FramePosition { .. })) => {}
            got => panic!("read of the overwritten frame: {got:?}"),
        }
    }
}

// obligation: O109-8
#[test]
fn a_frame_length_is_bounded_before_any_allocation() {
    // The header alone refuses a length over the bound, before anything is read or allocated for the payload.
    let at = Position::default();
    let mut header = encode(at, Kind::Entry, 1, 1, 0, b"x", 4096).expect("encode")[..72].to_vec();
    for length in [MAX_PAYLOAD + 1, u32::MAX] {
        header[12..16].copy_from_slice(&length.to_le_bytes());
        assert_eq!(
            decode_header(&header),
            Err(FrameError::TooLarge { length }),
            "length {length}"
        );
    }
    assert!(matches!(
        encode(
            at,
            Kind::Entry,
            1,
            1,
            0,
            &vec![0u8; MAX_PAYLOAD as usize + 1],
            4096
        ),
        Err(FrameError::TooLarge { .. })
    ));
    // An append over the bound is refused without touching the core.
    let mut rig = Rig::new(
        sim_disk(4096, 1),
        params(0, 0, HardState::default()),
        1 << 20,
        1,
    );
    let big = Input::Entry {
        index: 1,
        term: 1,
        payload: vec![0u8; MAX_PAYLOAD as usize + 1],
    };
    assert!(matches!(
        rig.core.append(vec![big]),
        Err(AppendError::TooLarge { .. })
    ));
    assert!(matches!(rig.core.status(), Status::Ready));
    rig.certify(vec![e(1, 1, 1, 10)]);

    // A recovery that finds such a length inside the proven prefix refuses with a typed corruption, and never asks
    // the disk for a buffer anywhere near the length: the largest read is a sector.
    for length in [MAX_PAYLOAD + 1, u32::MAX, 3_000_000] {
        let ctl = Ctl::new();
        let mut rig = Rig::new(
            Gate::new(sim_disk(4096, 2), &ctl),
            params(0, 0, HardState::default()),
            1 << 20,
            1,
        );
        let frames = rig.certify(vec![e(1, 1, 1, 10)]);
        let mut disk = rig.into_disk();
        let l = frames[0].locator;
        poke(
            &mut disk,
            &paths().segment(l.segment),
            l.offset + 12,
            &length.to_le_bytes(),
        );
        let _ = ctl.take_max_read();
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(
                Corruption::FrameTooLarge { .. } | Corruption::SegmentShort { .. },
            )) => {}
            got => panic!("length {length}: {got:?}"),
        }
        assert!(
            ctl.take_max_read() <= 4096,
            "length {length}: recovery asked for a buffer of {} bytes",
            ctl.take_max_read()
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Creation and the atomic write unit

// obligation: O109-7
#[test]
fn creation_probes_and_records_the_unit_and_refuses_a_unit_above_4_kib() {
    for sector in [512usize, 4096] {
        let mut disk = sim_disk(sector, 1);
        let proven =
            create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
        assert_eq!(proven.unit as usize, sector, "the probed unit is recorded");
        assert_eq!(
            open_wal(&mut disk).expect("open").proven.unit as usize,
            sector
        );
        // The header of the frontier file records it; header and slots are 4 KiB regions (R-17).
        let header =
            decode_frontier_header(&peek(&mut disk, &paths().frontier(), 0, 512)).expect("header");
        assert_eq!(header.unit as usize, sector);
        assert_eq!(
            file_len(&mut disk, &paths().frontier()),
            Some(slot_offset(1) + REGION)
        );
        assert_eq!(slot_offset(1) - slot_offset(0), REGION);
    }
    // A device that reports a unit above 4 KiB is refused, and nothing is created.
    for unit in [8192u32, 65536] {
        let ctl = Ctl::new();
        ctl.report_unit(Some(unit));
        let mut disk = Gate::new(sim_disk(4096, 2), &ctl);
        assert_eq!(
            create(&mut disk, &paths(), &params(0, 0, HardState::default())),
            Err(CreateError::UnitTooLarge(unit))
        );
        assert!(disk.list(paths().dir()).expect("list").is_empty());
    }
    for unit in [0u32, 100, 256, 1000, 3000] {
        let ctl = Ctl::new();
        ctl.report_unit(Some(unit));
        let mut disk = Gate::new(sim_disk(4096, 2), &ctl);
        assert_eq!(
            create(&mut disk, &paths(), &params(0, 0, HardState::default())),
            Err(CreateError::UnitInvalid(unit))
        );
        assert!(disk.list(paths().dir()).expect("list").is_empty());
    }
    // The probe is a fact about the device and nothing depends on it (R-17): a device that now reports a larger
    // size up to 4096, or a smaller one, opens, and one above 4096 is refused before anything is changed.
    let ctl = Ctl::new();
    let mut disk = Gate::new(sim_disk(512, 3), &ctl);
    create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    let before = snapshot(&mut disk);
    ctl.report_unit(Some(8192));
    assert_eq!(open_wal(&mut disk), Err(OpenError::UnitTooLarge(8192)));
    assert_eq!(snapshot(&mut disk), before);
    ctl.report_unit(Some(4096));
    open_wal(&mut disk).expect("a larger size up to 4096 is fine");
    ctl.report_unit(Some(512));
    open_wal(&mut disk).expect("the recorded size is still the device's");
    let ctl = Ctl::new();
    let mut disk = Gate::new(sim_disk(4096, 3), &ctl);
    create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    ctl.report_unit(Some(512));
    assert_eq!(open_wal(&mut disk).expect("open").proven.unit, 4096);

    // A device that cannot say is not refused: creation proceeds under the 512-byte rule and records "unknown".
    let ctl = Ctl::new();
    ctl.report_unknown();
    let mut disk = Gate::new(sim_disk(4096, 4), &ctl);
    let proven = create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    let header =
        decode_frontier_header(&peek(&mut disk, &paths().frontier(), 0, 4096)).expect("header");
    assert_eq!(header.unit, 0, "unknown is recorded as 0");
    assert_eq!(
        proven.unit, 512,
        "frames are aligned to 512 when the size is unknown"
    );
    let mut rig = Rig::attach(disk, &proven, 1 << 20, 1);
    rig.certify(vec![e(1, 1, 1, 700)]);
    let mut disk = rig.into_disk();
    assert_eq!(open_wal(&mut disk).expect("open").proven.frames, 1);
}

// obligation: O109-7
#[test]
fn the_unit_of_a_real_file_system_is_probed_and_recorded() {
    #[cfg(target_os = "linux")]
    kill::probe_a_real_file_system();
}

// obligation: O109-7
#[test]
fn a_created_wal_survives_a_crash_with_both_slots_synced_and_an_empty_log() {
    let seed_hs = HardState {
        term: 4,
        vote: 2,
        commit: 10,
    };
    // A new generation's frontier is seeded with the snapshot base and an empty WAL.
    let mut disk = sim_disk(4096, 1);
    let created = create(&mut disk, &paths(), &params(10, 3, seed_hs)).expect("create");
    assert_eq!(
        create(&mut disk, &paths(), &params(10, 3, seed_hs)),
        Err(CreateError::Io(DiskError::AlreadyExists))
    );
    for policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
        let mut copy = sim_disk(4096, 1);
        create(&mut copy, &paths(), &params(10, 3, seed_hs)).expect("create");
        copy.crash(policy);
        let rec = open_wal(&mut copy).expect("a created WAL is durable");
        assert_eq!(rec.proven, created, "{policy:?}");
        assert!(rec.truncated.is_empty());
        assert_eq!(rec.proven.frames, 0);
        assert!(rec.proven.last.is_none());
        assert_eq!(
            (rec.proven.base_index, rec.proven.base_term),
            (10, 3),
            "seeded with the snapshot base"
        );
        assert_eq!((rec.proven.last_index, rec.proven.last_term), (10, 3));
        assert_eq!(rec.proven.hard_state, seed_hs);
        assert_eq!(rec.proven.seq, 1, "slots 0 and 1 hold sequences 0 and 1");
    }
    // The first entry is the one after the base.
    let mut rig = Rig::attach(disk, &created, 1 << 20, 1);
    assert_eq!(
        rig.core.append(vec![e(10, 3, 1, 1)]).map(|_| ()),
        Err(AppendError::OutOfOrder {
            expected: 11,
            got: 10
        })
    );
    rig.certify(vec![e(11, 3, 1, 1)]);

    // Creation interrupted at any operation leaves a WAL that is absent or refused, or complete.
    let ctl = Ctl::new();
    let mut dry = Gate::new(sim_disk(4096, 5), &ctl);
    ctl.begin(usize::MAX);
    create(&mut dry, &paths(), &params(0, 0, HardState::default())).expect("create");
    let total = ctl.count();
    for k in 0..=total {
        for policy in [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset] {
            let ctl = Ctl::new();
            let mut disk = Gate::new(sim_disk(4096, 6 + k as u64), &ctl);
            ctl.begin(k);
            let made = create(&mut disk, &paths(), &params(0, 0, HardState::default()));
            let mut inner = disk.into_inner();
            inner.crash(policy);
            let opened = open_wal(&mut inner);
            if made.is_ok() {
                let rec = opened.unwrap_or_else(|e| panic!("op {k} {policy:?}: {e}"));
                assert_eq!(rec.proven.frames, 0);
            } else if let Ok(rec) = opened {
                assert_eq!(rec.proven.frames, 0, "a half-made WAL served frames");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery: the proven prefix, the truncated tail

/// A log of three certified frames (entry, hard state, entry) and a second batch (entry, entry, hard state) whose
/// frames are written and synced but whose frontier is not: returns the disk after a crash that keeps everything.
fn with_uncertified_tail(
    segment_bytes: u64,
    flip_last_frame: bool,
) -> (SimDisk, Vec<CertifiedFrame>, Scenario) {
    let unit = 4096usize;
    let a = vec![e(1, 1, 0xA1, 100), h(1, 2, 1), e(2, 1, 0xA2, 5000)];
    let b = vec![e(3, 2, 0xB1, 300), e(4, 2, 0xB2, 10), h(2, 3, 4)];
    let mut rig = Rig::new(
        sim_disk(unit, 11),
        params(0, 0, HardState::default()),
        segment_bytes,
        1,
    );
    let certified = rig.certify(a.clone());
    let stopped = rig.stage(b.clone(), &is_write_frontier);
    assert!(
        matches!(stopped, Some(Action::WriteFrontier { .. })),
        "the frames are written and synced; the frontier is next"
    );
    let mut disk = rig.into_disk();
    if flip_last_frame {
        // A full-length final frame with a bad checksum: the hard state frame, the last frame of the last segment.
        let last = disk
            .list(paths().dir())
            .expect("list")
            .into_iter()
            .filter_map(|n| sp_storage::wal::parse_segment_name(&n))
            .max()
            .expect("a segment");
        let len = file_len(&mut disk, &paths().segment(last)).expect("segment");
        disk.flip_bit(&paths().segment(last), len - unit as u64 + 70, 4)
            .expect("flip");
    }
    disk.crash(CrashPolicy::Keep);
    (disk, certified, plan(unit, segment_bytes, vec![a, b]))
}

// obligation: D7.1-4, O16-1
#[test]
fn an_uncertified_tail_is_truncated_and_nothing_before_it_is_lost() {
    let unit = 4096u32;
    for rotate in [false, true] {
        for flip in [false, true] {
            let segment_bytes = if rotate {
                u64::from(unit)
            } else {
                16 * u64::from(unit)
            };
            let at = format!("rotate {rotate}, damaged tail {flip}");
            let (mut disk, certified, sc) = with_uncertified_tail(segment_bytes, flip);

            // `recover` reads and changes nothing; `open` recovers and then truncates.
            let before = snapshot(&mut disk);
            let rec = sp_storage::wal::recover(&mut disk, &paths(), GROUP, GENERATION)
                .unwrap_or_else(|e| panic!("{at}: {e}"));
            assert_eq!(snapshot(&mut disk), before, "{at}: recover must not write");
            assert_eq!(rec.proven.frames, 3, "{at}: the proven prefix is batch A");
            assert_eq!((rec.proven.last_index, rec.proven.last_term), (2, 1));
            assert_eq!(
                rec.proven.hard_state,
                HardState {
                    term: 1,
                    vote: 2,
                    commit: 1
                },
                "{at}: the last certified hard state, never the later uncertified one"
            );
            let dropped: u64 = rec.truncated.iter().map(|t| t.to - t.from).sum();
            if rotate {
                assert_eq!(rec.truncated.len(), 3, "{at}: three segments of batch B");
                assert!(
                    rec.truncated.iter().all(|t| t.removed && t.from == 0),
                    "{at}"
                );
                assert_eq!(dropped, 3 * u64::from(unit));
            } else {
                assert_eq!(rec.truncated.len(), 1, "{at}");
                let t = rec.truncated[0];
                assert!(!t.removed);
                assert_eq!(
                    (t.segment, t.from),
                    (rec.proven.tail_segment, rec.proven.tail_offset)
                );
                assert_eq!(
                    dropped,
                    3 * u64::from(unit),
                    "{at}: batch B is three sectors"
                );
            }

            let opened = open_wal(&mut disk).unwrap_or_else(|e| panic!("{at}: {e}"));
            assert_eq!(opened, rec, "{at}");
            check_recovered(&mut disk, &sc, &opened, 1, 1, &certified)
                .unwrap_or_else(|e| panic!("{at}: {e}"));

            // The next appends go right behind the proven prefix, and the old tail does not come back.
            let mut rig = Rig::attach(disk, &opened.proven, segment_bytes, 2);
            let c = rig.certify(vec![e(3, 2, 0xC1, 50)]);
            assert_eq!(c.len(), 1);
            if !rotate {
                assert_eq!(c[0].locator.segment, opened.proven.tail_segment);
                assert_eq!(c[0].locator.offset, opened.proven.tail_offset);
            }
            let mut disk = rig.into_disk();
            let again = open_wal(&mut disk).unwrap_or_else(|e| panic!("{at}: {e}"));
            assert_eq!(again.proven.frames, 4, "{at}");
            assert_eq!(again.proven.last_index, 3);
            assert!(again.truncated.is_empty(), "{at}");
            let got = read_frame(&mut disk, &paths(), unit, &c[0].locator).expect("read");
            assert_eq!(
                got.payload,
                vec![0xC1; 50],
                "{at}: index 3 is the new entry, not B's"
            );
        }
    }
}

// obligation: D7.1-4, O16-1
#[test]
fn a_frontier_write_lost_at_a_crash_leaves_the_previous_slot_in_force() {
    let unit = 4096usize;
    let a = vec![e(1, 1, 0xA1, 100), h(1, 2, 1)];
    let b = vec![e(2, 2, 0xB1, 100), h(2, 3, 2)];
    let sc = plan(unit, 16 * unit as u64, vec![a.clone(), b.clone()]);
    let run = |policy: CrashPolicy| {
        let mut rig = Rig::new(
            sim_disk(unit, 21),
            params(0, 0, HardState::default()),
            16 * unit as u64,
            1,
        );
        let certified = rig.certify(a.clone());
        // B: frames synced, the new frontier slot written but not synced: not certified.
        let stopped = rig.stage(b.clone(), &is_sync_frontier);
        assert!(matches!(stopped, Some(Action::SyncFrontier { .. })));
        let mut disk = rig.into_disk();
        disk.crash(policy);
        (disk, certified)
    };

    // The write is lost: the slot written for A (sequence 2) is the proven prefix; B's synced frames are beyond it.
    let (mut disk, certified) = run(CrashPolicy::Lose);
    let rec = open_wal(&mut disk).expect("open");
    assert_eq!(rec.proven.seq, 2, "the previous slot is in force");
    assert_eq!(
        check_recovered(&mut disk, &sc, &rec, 1, 1, &certified),
        Ok(1)
    );
    assert_eq!(rec.truncated.len(), 1);
    // Appending after the restart overwrites the lost slot's place (sequence 3), and A is intact throughout.
    let mut rig = Rig::attach(disk, &rec.proven, 16 * unit as u64, 2);
    rig.certify(vec![e(2, 2, 0xC1, 10)]);
    let mut disk = rig.into_disk();
    assert_eq!(open_wal(&mut disk).expect("open").proven.seq, 3);

    // The write landed: the slot of sequence 3 is the proven prefix, longer than anything a live sync reported.
    let (mut disk, certified) = run(CrashPolicy::Keep);
    let rec = open_wal(&mut disk).expect("open");
    assert_eq!(rec.proven.seq, 3);
    assert_eq!(
        check_recovered(&mut disk, &sc, &rec, 1, 2, &certified),
        Ok(2)
    );
    assert!(rec.truncated.is_empty());
}

/// A WAL whose frontier slots hold sequences 2 (slot 0, the newer) and 1 (slot 1), with batch B written and synced
/// beyond the frontier.
fn damaged_frontier_fixture() -> SimDisk {
    let unit = 4096usize;
    let mut rig = Rig::new(
        sim_disk(unit, 31),
        params(0, 0, HardState::default()),
        16 * unit as u64,
        1,
    );
    rig.certify(vec![e(1, 1, 0xA1, 100)]);
    rig.stage(vec![e(2, 1, 0xB1, 100)], &is_write_frontier);
    let mut disk = rig.into_disk();
    disk.crash(CrashPolicy::Lose);
    disk
}

/// A damage a test does to the disk.
type Damage = Box<dyn Fn(&mut SimDisk)>;

// obligation: D7.1-5, O109-7
#[test]
fn a_corrupt_frontier_slot_refuses_service_and_never_rolls_back() {
    let unit = 4096u64;
    let frontier = paths().frontier();
    // (name, damage); every damage makes a slot or the header fail its checksum or position check.
    let cases: [(&str, Damage); 8] = [
        (
            "bit in the newer slot",
            Box::new(|d: &mut SimDisk| {
                d.flip_bit(&paths().frontier(), slot_offset(0) + 10, 2)
                    .expect("flip");
            }),
        ),
        (
            "bit in the older slot (the newer is fine)",
            Box::new(|d: &mut SimDisk| {
                d.flip_bit(&paths().frontier(), slot_offset(1) + 40, 0)
                    .expect("flip");
            }),
        ),
        (
            "bit in the padding of a slot",
            Box::new(move |d: &mut SimDisk| {
                d.flip_bit(&paths().frontier(), slot_offset(1) + unit - 1, 7)
                    .expect("flip");
            }),
        ),
        (
            "bit in the checksum of a slot",
            Box::new(|d: &mut SimDisk| {
                d.flip_bit(&paths().frontier(), slot_offset(0) + 124, 1)
                    .expect("flip");
            }),
        ),
        (
            "bit in the header",
            Box::new(|d: &mut SimDisk| {
                d.flip_bit(&paths().frontier(), 20, 3).expect("flip");
            }),
        ),
        (
            "a torn slot: the prefix of the older record over the newer",
            Box::new(|d: &mut SimDisk| {
                let older = peek(d, &paths().frontier(), slot_offset(1), 60);
                poke(d, &paths().frontier(), slot_offset(0), &older);
            }),
        ),
        (
            "the slot of the other position (slot 1 copied over slot 0)",
            Box::new(move |d: &mut SimDisk| {
                let older = peek(d, &paths().frontier(), slot_offset(1), unit as usize);
                poke(d, &paths().frontier(), slot_offset(0), &older);
            }),
        ),
        (
            "the frontier file cut short of slot 1",
            Box::new(|d: &mut SimDisk| {
                let file = d.open(&paths().frontier()).expect("open");
                d.set_len(file, slot_offset(1)).expect("set_len");
            }),
        ),
    ];
    for (name, damage) in &cases {
        let mut disk = damaged_frontier_fixture();
        damage(&mut disk);
        let before = snapshot(&mut disk);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(
                Corruption::FrontierSlot { .. }
                | Corruption::FrontierHeader(_)
                | Corruption::FrontierPair(_),
            )) => {}
            got => panic!("{name}: expected a frontier corruption, got {got:?}"),
        }
        assert_eq!(
            snapshot(&mut disk),
            before,
            "{name}: a refused open must not truncate anything or fall back"
        );
        // And again: nothing in the first attempt made the second one different.
        assert!(
            matches!(open_wal(&mut disk), Err(OpenError::Corrupt(_))),
            "{name}"
        );
    }
    // A missing frontier file is not a WAL at all.
    let mut disk = damaged_frontier_fixture();
    disk.remove(&frontier).expect("remove");
    assert_eq!(open_wal(&mut disk).map(|_| ()), Err(OpenError::Absent));
    // Control: the undamaged fixture opens, with the newer slot in force.
    let mut disk = damaged_frontier_fixture();
    let rec = open_wal(&mut disk).expect("open");
    assert_eq!((rec.proven.seq, rec.proven.frames), (2, 1));
}

// obligation: D7.1-5, O16-1
#[test]
fn a_certified_frame_missing_at_a_segment_boundary_is_corrupt_not_a_shorter_log() {
    let unit = 4096usize;
    // Every frame fills a segment, so hard-state frames are the last and the first frame of segments.
    let batches: Vec<Vec<Input>> = vec![
        vec![h(1, 1, 0), h(1, 2, 0)],
        vec![e(1, 1, 7, 10), h(1, 3, 1)],
        vec![h(1, 4, 1), h(1, 5, 1)],
    ];
    let build = || {
        let mut rig = Rig::new(
            sim_disk(unit, 77),
            params(0, 0, HardState::default()),
            unit as u64,
            1,
        );
        for batch in &batches {
            rig.certify(batch.clone());
        }
        rig.into_disk()
    };
    let mut control = build();
    let rec = open_wal(&mut control).expect("the intact log opens");
    assert_eq!(rec.proven.frames, 6);
    for cut in 0..rec.proven.tail_segment {
        // Shorten a segment before the last to nothing (and, in the second round, to one frame less than whole).
        let mut disk = build();
        let file = disk.open(&paths().segment(cut)).expect("open");
        disk.set_len(file, 0).expect("set_len");
        let before = snapshot(&mut disk);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(_)) => {}
            other => panic!("segment {cut} emptied: {other:?}"),
        }
        assert_eq!(
            snapshot(&mut disk),
            before,
            "segment {cut}: nothing truncated"
        );
    }
}

// A segment that ends where a certified frame should be is corruption, never a shorter log: found by a hand-written
// ordering mutant (Task 1.9 Step 4, `tail_as_torn_without_proof_short`) that no test killed.
// obligation: I-mut-6
#[test]
fn a_last_segment_that_ends_before_a_certified_frame_is_corrupt_not_a_shorter_log() {
    let unit = 4096usize;
    let build = || {
        let mut rig = Rig::new(
            sim_disk(unit, 78),
            params(0, 0, HardState::default()),
            1 << 20,
            1,
        );
        let mut frames = rig.certify(vec![e(1, 1, 7, 10), e(2, 1, 8, 10)]);
        frames.extend(rig.certify(vec![e(3, 1, 9, 10)]));
        (rig.into_disk(), frames)
    };
    let (mut control, frames) = build();
    let rec = open_wal(&mut control).expect("the intact log opens");
    assert_eq!(rec.proven.frames, 3);
    let last = frames[2].locator;
    assert_eq!(last.segment, 0, "one segment holds the whole log");
    assert!(last.offset > 0);
    for (what, keep) in [
        ("at the start of the last certified frame", last.offset),
        ("inside the last certified frame", last.offset + 100),
        (
            "at the start of the frame before it",
            frames[1].locator.offset,
        ),
        ("emptied", 0),
    ] {
        let (mut disk, _) = build();
        let file = disk.open(&paths().segment(last.segment)).expect("open");
        disk.set_len(file, keep).expect("set_len");
        let before = snapshot(&mut disk);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(Corruption::SegmentShort { .. })) => {}
            other => panic!("the segment ends {what}: {other:?}"),
        }
        assert_eq!(snapshot(&mut disk), before, "{what}: nothing was truncated");
    }
}

// obligation: D7.1-5, O16-1
#[test]
fn a_damaged_frame_inside_the_proven_prefix_is_corrupt_wherever_it_is() {
    let unit = 4096usize;
    let batches: Vec<Vec<Input>> = vec![
        vec![e(1, 1, 1, 100), h(1, 1, 1)],
        vec![e(2, 1, 2, 5000), e(3, 1, 3, 0)],
        vec![h(1, 2, 3), e(4, 1, 4, 7000)],
    ];
    let sc = plan(unit, 3 * unit as u64, batches.clone());
    let total: usize = sc.flat().len();
    for target in 0..total {
        for offset_in_frame in [0usize, 5, 8, 11, 12, 40, 63, 64, 71, 72, 100, 4095] {
            let mut rig = Rig::new(
                sim_disk(unit, 41),
                params(0, 0, HardState::default()),
                sc.segment_bytes,
                1,
            );
            let mut frames = Vec::new();
            for b in &batches {
                frames.extend(rig.certify(b.clone()));
            }
            let mut disk = rig.into_disk();
            let l = frames[target].locator;
            let frame_bytes = frame_len(sc.flat()[target].payload.len() as u32, unit as u32);
            let at_byte = (offset_in_frame as u64).min(frame_bytes - 1);
            disk.flip_bit(&paths().segment(l.segment), l.offset + at_byte, 5)
                .expect("flip");
            let before = snapshot(&mut disk);
            match open_wal(&mut disk) {
                Err(OpenError::Corrupt(_)) => {}
                got => panic!("frame {target} byte {at_byte}: {got:?}"),
            }
            assert_eq!(
                snapshot(&mut disk),
                before,
                "frame {target}: nothing was truncated"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The sweep: simulated power loss at every operation boundary

const POLICIES: [CrashPolicy; 4] = [
    CrashPolicy::Lose,
    CrashPolicy::Keep,
    CrashPolicy::Subset,
    CrashPolicy::Subset,
];

/// The replay of a schedule of the TLC model must show the boundary the fixture is about.
fn expect_damage_is_corrupt(
    report: &common::ReplayReport,
    certified_live: usize,
    what: &str,
) -> Result<(), String> {
    if !report.skipped.is_empty() {
        return Err(format!("{what}: events skipped: {:?}", report.skipped));
    }
    for ev in [
        "propose",
        "wal_write",
        "wal_sync",
        "frontier_write",
        "crash",
        "damage",
        "reopen",
    ] {
        if report.applied.get(ev) != Some(&1) {
            return Err(format!(
                "{what}: {ev} was applied {:?} times",
                report.applied.get(ev)
            ));
        }
    }
    if report.certified != certified_live {
        return Err(format!(
            "{what}: the core certified {} times before the crash, expected {certified_live}",
            report.certified
        ));
    }
    match &report.reopened {
        Some(Err(OpenError::Corrupt(_))) => {}
        other => {
            return Err(format!(
                "{what}: after the reopen: {other:?}, expected Corrupt"
            ));
        }
    }
    if report.before != report.after {
        return Err(format!(
            "{what}: the frame was truncated away: {:?} became {:?}",
            report.before, report.after
        ));
    }
    if report.after.values().all(|len| *len == 0) {
        return Err(format!("{what}: no segment holds the frame"));
    }
    Ok(())
}

fn crash_sweep(world: &mut World<IoResult>) -> Result<(), String> {
    // The unsynced-survivor schedule of the model (`tail_as_torn`): the frontier write lands and a frame inside the
    // proven prefix is damaged; recovery must refuse, never truncate. Replayed for an entry and a hard-state frame.
    let tail = schedule("tail_as_torn");
    for (kind, dir) in [
        (FrameKind::Entry, "w/tail-entry"),
        (FrameKind::HardState, "w/tail-hs"),
    ] {
        let report = replay(world, &tail, kind, &sp_storage::wal::WalPaths::new(dir))?;
        expect_damage_is_corrupt(&report, 0, &format!("tail_as_torn, {kind:?}"))?;
        if report.applied.contains_key("frontier_sync") {
            return Err("tail_as_torn has no frontier sync".to_owned());
        }
    }

    let seed = world.seed();
    let mut rng = seed.fork("scenario").rng();
    let sector = if rng.below(2) == 0 { 512 } else { 4096 };
    let tear = rng.below(3) == 0;
    let sc = scenario(&mut rng, sector, tear);
    let total_frames = sc.cum()[sc.batches.len()];

    // A dry run: how many operations the batches take.
    let ctl = Ctl::new();
    let mut dry = Gate::new(SimDisk::standalone(sc.config(), seed.fork("dry")), &ctl);
    let proven = create_wal(&mut dry, &sc)?;
    ctl.begin(usize::MAX);
    let out = run_batches(&mut dry, &sc, &proven, 1, 0);
    if out.latched || out.certified_batches != sc.batches.len() {
        return Err(format!(
            "the dry run certified {} batches",
            out.certified_batches
        ));
    }
    let total = ctl.count();

    for k in 0..=total {
        for (i, policy) in POLICIES.into_iter().enumerate() {
            let at = format!(
                "boundary {k} of {total}, policy {policy:?} #{i}, sector {sector}, tear {tear}"
            );
            let ctl = Ctl::new();
            let mut disk = Gate::new(
                SimDisk::standalone(sc.config(), seed.fork(&format!("k{k}p{i}"))),
                &ctl,
            );
            let proven = create_wal(&mut disk, &sc)?;
            ctl.begin(k);
            let out = run_batches(&mut disk, &sc, &proven, 1, 0);
            if (k < total) != out.latched {
                return Err(format!(
                    "{at}: latched {} after {} batches",
                    out.latched, out.certified_batches
                ));
            }
            let mut sim = disk.into_inner();
            sim.crash(policy);
            let n = out.certified_batches;
            match open_wal(&mut sim) {
                Ok(rec) => {
                    let hi = (n + 1).min(sc.batches.len());
                    let j = check_recovered(&mut sim, &sc, &rec, n, hi, &out.certified)
                        .map_err(|e| format!("{at}: {e}"))?;
                    // The restart continues with the remaining batches, and every frame ever certified stays.
                    let rest = run_batches(&mut sim, &sc, &rec.proven, 2, j);
                    if rest.latched || rest.certified_batches != sc.batches.len() - j {
                        return Err(format!(
                            "{at}: the batches after the restart were not certified"
                        ));
                    }
                    let again =
                        open_wal(&mut sim).map_err(|e| format!("{at}: second open: {e}"))?;
                    if again.proven.frames != total_frames || !again.truncated.is_empty() {
                        return Err(format!(
                            "{at}: after the restart {} of {total_frames} frames, truncated {:?}",
                            again.proven.frames, again.truncated
                        ));
                    }
                    let flat = sc.flat();
                    verify_frames(&mut sim, rec.proven.unit, &flat, &out.certified)
                        .map_err(|e| format!("{at}: {e}"))?;
                    let skip = sc.cum()[j] as usize;
                    verify_frames(&mut sim, rec.proven.unit, &flat[skip..], &rest.certified)
                        .map_err(|e| format!("{at}: {e}"))?;
                }
                // A device that tears a sector although it reports it atomic is the one case where a refusal is
                // right: it must be `Corrupt`, and it is only possible in a scenario that enables the tear.
                Err(OpenError::Corrupt(_)) if tear => {}
                Err(e) => return Err(format!("{at}: recovery refused: {e}")),
            }
        }
    }
    Ok(())
}

// obligation: D7.1-2, D7.1-14 kind=sim suite=wal-crash-sim
#[test]
fn every_certified_frame_survives_a_crash_at_any_operation() {
    let suite = Suite::new("wal-crash-sim", crash_sweep);
    sim::evidence(&suite, 0..16);
}

fn damage_sweep(world: &mut World<IoResult>) -> Result<(), String> {
    // The live-certified schedule of the model: frames synced, the frontier written and synced (the batch is
    // certified), a crash, damage to the last frame, a reopen: `Corrupt`, no truncation, for both frame kinds.
    let live = schedule("reach_live_certify_then_damage");
    for (kind, dir) in [
        (FrameKind::Entry, "w/live-entry"),
        (FrameKind::HardState, "w/live-hs"),
    ] {
        let report = replay(world, &live, kind, &sp_storage::wal::WalPaths::new(dir))?;
        expect_damage_is_corrupt(
            &report,
            1,
            &format!("reach_live_certify_then_damage, {kind:?}"),
        )?;
        if report.applied.get("frontier_sync") != Some(&1) {
            return Err("the live-certified schedule syncs the frontier".to_owned());
        }
    }

    // Seeded: certify a scenario, end it with a frame of each kind in turn, damage a byte of the last frame (or of
    // any frame) and reopen with no operation in between.
    let seed = world.seed();
    let mut rng = seed.fork("scenario").rng();
    for last_kind in [Kind::Entry, Kind::HardState] {
        let sector = if rng.below(2) == 0 { 512 } else { 4096 };
        let mut sc = scenario(&mut rng, sector, false);
        let (index, term) = sc.last_after(sc.batches.len());
        sc.batches.push(vec![match last_kind {
            Kind::Entry => Input::Entry {
                index: index + 1,
                term,
                payload: bytes(&mut rng, 50),
            },
            Kind::HardState => h(term, 9, index),
            Kind::Truncate => unreachable!("loop only tests Entry and HardState"),
        }]);
        for policy in [CrashPolicy::Lose, CrashPolicy::Keep] {
            for whole_log in [false, true] {
                let mut disk = SimDisk::standalone(sc.config(), seed.fork("disk"));
                let proven = create_wal(&mut disk, &sc)?;
                let out = run_batches(&mut disk, &sc, &proven, 1, 0);
                if out.latched || out.certified_batches != sc.batches.len() {
                    return Err("the batches were not certified".to_owned());
                }
                disk.crash(policy);
                let flat = sc.flat();
                let n = if whole_log {
                    rng.below(out.certified.len() as u64) as usize
                } else {
                    out.certified.len() - 1
                };
                let l = out.certified[n].locator;
                let len = frame_len(flat[n].payload.len() as u32, proven.unit);
                let byte = rng.below(len);
                disk.flip_bit(
                    &paths().segment(l.segment),
                    l.offset + byte,
                    rng.below(8) as u8,
                )
                .map_err(|e| e.to_string())?;
                let before = snapshot(&mut disk);
                let at = format!("{last_kind:?}, {policy:?}, frame {n} byte {byte}");
                match open_wal(&mut disk) {
                    Err(OpenError::Corrupt(_)) => {}
                    other => return Err(format!("{at}: reopen gave {other:?}, expected Corrupt")),
                }
                if snapshot(&mut disk) != before {
                    return Err(format!("{at}: the damaged frame was truncated away"));
                }
            }
        }
    }
    Ok(())
}

// obligation: D7.1-5, O16-1
#[test]
fn sync_certify_then_damage_the_last_frame_then_reopen_is_corrupt_not_truncated() {
    let suite = Suite::new("wal-damage", damage_sweep);
    sim::assert_campaign(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// The core: latch, stale completions, rotation, queueing

fn latch_scenario() -> Scenario {
    let unit = 4096usize;
    let batches = vec![
        vec![e(1, 1, 1, 100), h(1, 1, 1)],
        vec![e(2, 1, 2, 5000), e(3, 1, 3, 10)],
        vec![h(2, 2, 3), e(4, 2, 4, 9000)],
        vec![e(5, 2, 5, 10)],
    ];
    plan(unit, 2 * unit as u64, batches)
}

/// The action each logged disk operation belongs to: a `create` starts a rotation, which also syncs the new file and
/// the directory.
fn kinds_of(log: &[String]) -> Vec<&'static str> {
    let mut after_create = false;
    log.iter()
        .map(|line| {
            if line.starts_with("create") {
                after_create = true;
                "rotate"
            } else if line.starts_with("sync_dir") {
                "rotate"
            } else if line.starts_with("sync_data") {
                if line.contains("frontier") {
                    "sync_frontier"
                } else if after_create {
                    after_create = false;
                    "rotate"
                } else {
                    "sync"
                }
            } else if line.contains("frontier") {
                "write_frontier"
            } else {
                "write"
            }
        })
        .collect()
}

// obligation: D7.1-3, D7.1-13
#[test]
fn a_failed_sync_of_frames_or_frontier_latches_the_wal_and_nothing_is_certified() {
    let sc = latch_scenario();
    let unit = 4096u32;
    let make = |ctl: &Ctl, seed: u64| {
        let mut disk = Gate::new(sim_disk(unit as usize, seed), ctl);
        let proven = create_wal(&mut disk, &sc).expect("create");
        (disk, proven)
    };

    // The dry run: the operations, and how many had run when each batch was certified.
    let ctl = Ctl::new();
    let (dry, proven) = make(&ctl, 1);
    ctl.begin(usize::MAX);
    let mut rig = Rig::attach(dry, &proven, sc.segment_bytes, 1);
    let mut cert_at = Vec::new();
    for batch in &sc.batches {
        rig.certify(batch.clone());
        cert_at.push(ctl.count());
    }
    let log = ctl.log();
    let total = ctl.count();
    assert_eq!(log.len(), total);
    let kinds = kinds_of(&log);
    for needed in ["rotate", "write", "sync", "write_frontier", "sync_frontier"] {
        assert!(kinds.contains(&needed), "the scenario never runs {needed}");
    }

    for k in 0..total {
        let ctl = Ctl::new();
        let (disk, proven) = make(&ctl, 2 + k as u64);
        ctl.begin_failing(k);
        let mut core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes: sc.segment_bytes,
            },
            &proven,
        );
        let mut driver = WalDriver::new(paths(), NoCrash);
        let mut disk = disk;
        let (mut certified, mut latch, mut frames) = (0usize, None, Vec::new());
        for batch in &sc.batches {
            let (_, actions) = core.append(batch.clone()).expect("append");
            for ev in driver.drain(&mut disk, &mut core, actions) {
                match ev {
                    WalEvent::Certified { frames: f, .. } => {
                        certified += 1;
                        frames.extend(f);
                    }
                    WalEvent::Latched(l) => latch = Some(l),
                    WalEvent::Refused => {
                        panic!("a batch was refused: no failure of the sweep is a refusal")
                    }
                }
            }
            if latch.is_some() {
                break;
            }
        }
        let at = format!("failing operation {k} ({})", kinds[k]);
        let latch = latch.unwrap_or_else(|| panic!("{at}: the WAL did not latch"));
        assert_eq!(
            latch.op, kinds[k],
            "{at}: the latch names the operation that failed"
        );
        let expected_error = if log[k].starts_with("sync") {
            DiskError::SyncFailed
        } else if log[k].starts_with("write") {
            DiskError::ShortWrite { written: 0 }
        } else {
            DiskError::DiskLost
        };
        assert_eq!(latch.error, expected_error, "{at}");
        // The failed operation is the last one that ever ran: no frontier write or any other operation follows a
        // failed rotation (or any other failure).
        assert!(
            ctl.log().last().is_some_and(|l| l.starts_with("failed")),
            "{at}: an operation ran after the failure: {:?}",
            ctl.log()
        );
        // Exactly the batches whose last operation preceded the failure were certified.
        let expected = cert_at.iter().filter(|c| **c <= k).count();
        assert_eq!(certified, expected, "{at}");
        // The status is explicit, nothing more is accepted, issued or certified, and nothing is retried.
        assert_eq!(core.status(), Status::Latched(latch.clone()), "{at}");
        let ops = ctl.count();
        assert!(
            matches!(core.append(vec![h(9, 9, 9)]), Err(AppendError::Latched(_))),
            "{at}: an append after the latch"
        );
        let late = core.on_completion(Completion {
            id: CompletionId {
                incarnation: 1,
                group: GROUP,
                generation: GENERATION,
                seq: 1,
                op: 0,
            },
            result: Ok(()),
        });
        assert!(late.actions.is_empty() && late.events.is_empty(), "{at}");
        assert_eq!(
            ctl.count(),
            ops,
            "{at}: the core issued an operation after the latch"
        );
        assert_eq!(
            core.certified_upto().index,
            sc.last_after(certified).0,
            "{at}"
        );

        // The state on disk after a crash is a whole number of batches that includes every certified one.
        driver.close(&mut disk);
        let mut sim = disk.into_inner();
        sim.crash(CrashPolicy::Keep);
        let rec = open_wal(&mut sim).unwrap_or_else(|e| panic!("{at}: {e}"));
        check_recovered(
            &mut sim,
            &sc,
            &rec,
            certified,
            (certified + 1).min(sc.batches.len()),
            &frames,
        )
        .unwrap_or_else(|e| panic!("{at}: {e}"));
    }
}

// obligation: O109-6
#[test]
fn a_late_completion_from_before_a_crash_certifies_nothing() {
    let unit = 4096usize;
    let mut world: World<IoResult> = World::new(Seed(3), WorldConfig::default());
    let proven = create(
        &mut world.disk,
        &paths(),
        &params(0, 0, HardState::default()),
    )
    .expect("create");
    let segment_bytes = 16 * unit as u64;

    // Incarnation A runs a batch up to the synced frontier write, and delivers every completion except the last.
    let a_inc = world.incarnation();
    let mut a = WalCore::new(
        CoreConfig {
            incarnation: a_inc,
            segment_bytes,
        },
        &proven,
    );
    let mut a_driver: WalDriver<SimDisk, NoCrash> = WalDriver::new(paths(), NoCrash);
    let (_, first) = a.append(vec![e(1, 1, 9, 10)]).expect("append");
    let mut late: Vec<Completion<IoResult>> = Vec::new();
    let mut next = first.actions;
    let mut last_action = None;
    while let Some(action) = next.pop() {
        if matches!(action, Action::SyncFrontier { .. }) {
            // The sync is on the wrong side of the crash: it never took effect, but its (late) completion exists.
            late.push(Completion {
                id: action.id(),
                result: Ok(()),
            });
            last_action = Some(action);
            break; // A is never told: its crash comes first.
        }
        let completion = a_driver.execute(&mut world.disk, &action);
        late.push(completion.clone());
        next = a.on_completion(completion).actions;
    }
    assert!(last_action.is_some(), "A reached the frontier sync");
    assert_eq!(late.len(), 4, "write, sync, frontier write, frontier sync");
    assert_eq!(
        a.certified_upto().index,
        0,
        "A was never told that the frontier synced"
    );

    // The crash loses the unsynced frontier slot (the sync that completed late is on the wrong side of the crash).
    let b_inc = world.crash(CrashPolicy::Lose);
    assert_ne!(a_inc, b_inc);
    let rec = open_wal(&mut world.disk).expect("open");
    assert_eq!(rec.proven.frames, 0);
    let mut b = WalCore::new(
        CoreConfig {
            incarnation: b_inc,
            segment_bytes,
        },
        &rec.proven,
    );
    let mut b_driver: WalDriver<SimDisk, NoCrash> = WalDriver::new(paths(), NoCrash);
    let (_, b_first) = b.append(vec![e(1, 1, 8, 10)]).expect("append");
    assert_eq!(b_first.actions.len(), 1);

    // A's completions arrive now, through the executor, and B drops every one of them, though B's own
    // operations carry the same group, generation, sequence and operation numbers.
    for c in &late {
        let id = c.id;
        assert_eq!((id.group, id.generation), (GROUP, GENERATION));
        world.submit(id, c.result.clone());
    }
    let mut delivered = 0;
    while let Some(event) = world.next_event() {
        if let sp_sim::Event::Completion(c) = event {
            let out = b.on_completion(c);
            assert!(
                out.actions.is_empty() && out.events.is_empty(),
                "a late completion did something"
            );
            delivered += 1;
        }
    }
    assert_eq!(delivered, 4);
    assert_eq!(b.dropped_completions(), 4);
    assert!(b.is_empty());
    assert_eq!(
        b.certified_upto().index,
        0,
        "nothing was certified by a completion of before the crash"
    );

    // B's own operations are not disturbed: its chain completes and certifies its own frame, and a duplicate of a
    // completion it already took is dropped.
    let mut next = b_first.actions;
    let mut duplicate = None;
    let mut certified = Vec::new();
    while let Some(action) = next.pop() {
        let completion = b_driver.execute(&mut world.disk, &action);
        if duplicate.is_none() {
            duplicate = Some(completion.clone());
        }
        let out = b.on_completion(completion);
        for ev in out.events {
            if let WalEvent::Certified { frames, .. } = ev {
                certified.extend(frames);
            }
        }
        next = out.actions;
    }
    assert_eq!(certified.len(), 1);
    let dup = b.on_completion(duplicate.expect("a first completion"));
    assert!(dup.actions.is_empty() && dup.events.is_empty());
    assert_eq!(b.dropped_completions(), 5);
    let got = read_frame(
        &mut world.disk,
        &paths(),
        proven.unit,
        &certified[0].locator,
    )
    .expect("read");
    assert_eq!(got.payload, vec![8u8; 10], "B's frame, not A's");
}

/// A segment's rotation is complete (created, synced, directory entry synced) before the frames in it are written, and
/// the frontier is written, and the batch certified, only after.
fn rotation_order(unit: usize) {
    // Every frame fills a segment: a batch of two frames rotates once.
    let batch = vec![e(1, 1, 1, 10), e(2, 1, 2, 10)];
    let ctl = Ctl::new();
    let mut rig = Rig::new(
        Gate::new(sim_disk(unit, 5), &ctl),
        params(0, 0, HardState::default()),
        unit as u64,
        1,
    );
    ctl.begin(usize::MAX);
    let (_, first) = rig.core.append(batch).expect("append");
    fn one(actions: Vec<Action>, want: &str) -> Action {
        assert_eq!(actions.len(), 1, "one action at a time, expected {want}");
        let action = actions.into_iter().next().expect("one");
        assert_eq!(action.name(), want);
        action
    }

    let write0 = one(first.actions, "write");
    let c = rig.driver.execute(&mut rig.disk, &write0);
    let sync0 = one(rig.core.on_completion(c).actions, "sync");
    let c = rig.driver.execute(&mut rig.disk, &sync0);
    let rotate = one(rig.core.on_completion(c).actions, "rotate");

    // The rotation runs (create, sync, directory sync), but its completion has not reached the core: a duplicate of
    // an old completion changes nothing, and the core issues no frontier write and certifies nothing.
    let held = rig.driver.execute(&mut rig.disk, &rotate);
    let stale = rig.core.on_completion(Completion {
        id: sync0.id(),
        result: Ok(()),
    });
    assert!(stale.actions.is_empty() && stale.events.is_empty());
    assert_eq!(rig.core.certified_upto().index, 0);
    let seg1 = paths().segment(1).display().to_string();
    let log = ctl.log();
    let created = log
        .iter()
        .position(|l| *l == format!("create {seg1}"))
        .expect("the segment was created");
    assert!(
        log[created..].iter().any(|l| l.starts_with("sync_dir")),
        "the rotation's directory sync follows its create: {log:?}"
    );

    let write1 = one(rig.core.on_completion(held).actions, "write");
    let c = rig.driver.execute(&mut rig.disk, &write1);
    let sync1 = one(rig.core.on_completion(c).actions, "sync");
    let c = rig.driver.execute(&mut rig.disk, &sync1);
    let frontier = one(rig.core.on_completion(c).actions, "write_frontier");
    // When the frontier is about to be written, the directory entry of the new segment has been synced and no
    // frontier operation has run yet.
    let log = ctl.log();
    assert!(
        log.iter().all(|l| !l.contains("frontier")),
        "a frontier operation ran too early: {log:?}"
    );
    assert_eq!(
        rig.core.certified_upto().index,
        0,
        "not certified before the frontier"
    );
    let c = rig.driver.execute(&mut rig.disk, &frontier);
    let sync_frontier = one(rig.core.on_completion(c).actions, "sync_frontier");
    assert_eq!(rig.core.certified_upto().index, 0, "written is not synced");
    let c = rig.driver.execute(&mut rig.disk, &sync_frontier);
    let done = rig.core.on_completion(c);
    assert!(
        matches!(done.events.as_slice(), [WalEvent::Certified { frames, .. }] if frames.len() == 2)
    );
    assert_eq!(rig.core.certified_upto().index, 2);
    assert_eq!(rig.core.certified_upto().segment, 1);
}

/// Appends queued behind a batch in flight are certified together by the next frontier.
fn queued_batches(unit: usize) {
    let ctl = Ctl::new();
    let mut rig = Rig::new(
        Gate::new(sim_disk(unit, 7), &ctl),
        params(0, 0, HardState::default()),
        16 * unit as u64,
        1,
    );
    ctl.begin(usize::MAX);
    let (b1, first) = rig.core.append(vec![e(1, 1, 1, 10)]).expect("append");
    assert_eq!(first.actions.len(), 1);
    // Two more batches while the first is in flight: queued, no action yet, ordering enforced across the queue.
    let (b2, q2) = rig.core.append(vec![e(2, 1, 2, 10)]).expect("append");
    let (b3, q3) = rig
        .core
        .append(vec![h(1, 1, 2), e(3, 1, 3, 10)])
        .expect("append");
    assert!(q2.actions.is_empty() && q3.actions.is_empty());
    assert_eq!((b1, b2, b3), (1, 2, 3));
    assert_eq!(
        rig.core.append(vec![e(3, 1, 3, 10)]).map(|_| ()),
        Err(AppendError::OutOfOrder {
            expected: 4,
            got: 3
        })
    );
    assert_eq!(
        rig.core.append(Vec::new()).map(|_| ()),
        Err(AppendError::EmptyBatch)
    );
    let events = rig.driver.drain(&mut rig.disk, &mut rig.core, first);
    let through: Vec<u64> = events
        .iter()
        .filter_map(|ev| match ev {
            WalEvent::Certified { through_batch, .. } => Some(*through_batch),
            WalEvent::Latched(_) | WalEvent::Refused => None,
        })
        .collect();
    assert_eq!(
        through,
        vec![1, 3],
        "batch 1, then batches 2 and 3 together"
    );
    assert_eq!(rig.core.certified_upto().index, 3);
    let frontier_writes = ctl.log().iter().filter(|l| l.contains("frontier")).count();
    assert_eq!(frontier_writes, 4, "two frontier writes and two syncs");
    let mut disk = rig.into_disk();
    assert_eq!(open_wal(&mut disk).expect("open").proven.frames, 4);
}

/// The crash points of the driver are hit in the order a batch with a rotation performs its operations.
fn crash_point_order(unit: usize) {
    let ctl = Ctl::new();
    let recorder = Recorder::new(&ctl);
    let mut disk = Gate::new(sim_disk(unit, 8), &ctl);
    let proven = create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    ctl.begin(usize::MAX);
    let mut core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: unit as u64,
        },
        &proven,
    );
    let mut driver = WalDriver::new(paths(), &recorder);
    let (_, actions) = core
        .append(vec![e(1, 1, 1, 10), e(2, 1, 2, 10)])
        .expect("append");
    driver.drain(&mut disk, &mut core, actions);
    let names: Vec<&str> = recorder.hits().iter().map(|(p, _)| *p).collect();
    assert_eq!(
        names,
        [
            "frame_written",
            "frames_synced",
            "rotated",
            "rotation_dir_synced",
            "frame_written",
            "frames_synced",
            "frontier_written",
            "frontier_synced"
        ]
    );
    for point in names {
        assert!(
            WAL_POINTS.contains(&point),
            "{point} is not listed in WAL_POINTS"
        );
    }
    // `rotated` is hit after the create and before the directory sync.
    let hits = recorder.hits();
    let rotated = hits
        .iter()
        .find(|(p, _)| *p == "rotated")
        .expect("rotated")
        .1;
    let dir_synced = hits
        .iter()
        .find(|(p, _)| *p == "rotation_dir_synced")
        .expect("hit")
        .1;
    assert!(dir_synced > rotated);
}

fn order_sweep(world: &mut World<IoResult>) -> Result<(), String> {
    let unit = if world.seed().fork("sector").rng().below(2) == 0 {
        512
    } else {
        4096
    };
    rotation_order(unit);
    queued_batches(unit);
    crash_point_order(unit);
    Ok(())
}

// obligation: D7.1-2 kind=sim suite=wal-order-sim
#[test]
fn a_batch_is_certified_only_after_its_frames_frontier_and_new_segments_are_durable() {
    let suite = Suite::new("wal-order-sim", order_sweep);
    sim::evidence(&suite, 0..8);
}

// ---------------------------------------------------------------------------------------------------------------
// Process kill

/// The crash child of the process-kill test, and the plan both sides know.
mod kill {
    use super::*;
    #[cfg(target_os = "linux")]
    use sp_durablefs::{HookCrash, LinuxDisk, child_scenario, report_result};
    #[cfg(target_os = "linux")]
    use std::fmt::Write as _;
    #[cfg(target_os = "linux")]
    use std::path::Path;

    /// Deterministic batches for a variant: 0 = every frame fills one segment (small payloads, each rotates),
    /// 1 = segments of four sectors, payloads up to two sectors.
    #[cfg(target_os = "linux")]
    pub fn kill_scenario(variant: u8, unit: usize) -> Scenario {
        let mut index = 0u64;
        let mut batches = Vec::new();
        for b in 0..8usize {
            let mut inputs = Vec::new();
            for i in 0..(1 + b % 3) {
                if (b + i) % 3 == 2 {
                    inputs.push(h(1, b as u64, index));
                } else {
                    index += 1;
                    let len = if variant == 0 {
                        (b * 37 + i * 11) % (unit - 72)
                    } else {
                        (b * 701 + i * 313) % (2 * unit)
                    };
                    let payload = (0..len).map(|k| (index as usize * 31 + k) as u8).collect();
                    inputs.push(Input::Entry {
                        index,
                        term: 1 + (b as u64) / 4,
                        payload,
                    });
                }
            }
            batches.push(inputs);
        }
        let factor = if variant == 0 { 1 } else { 4 };
        Scenario {
            sector: unit,
            tear: false,
            segment_bytes: (factor * unit) as u64,
            base_index: 0,
            base_term: 0,
            seed_hs: HardState::default(),
            batches,
        }
    }

    #[cfg(target_os = "linux")]
    fn progress_path(root: &str) -> std::path::PathBuf {
        Path::new(root).join("progress")
    }

    #[cfg(target_os = "linux")]
    fn blocked_run(root: &str, point: &str, occurrence: usize, variant: u8) -> Result<(), String> {
        let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let unit = disk
            .logical_block_size(Path::new("w"))
            .map_err(|e| e.to_string())?
            .map_or(512, |unit| unit as usize);
        let sc = kill_scenario(variant, unit);
        let proven = create(&mut disk, &paths(), &sc.params()).map_err(|e| e.to_string())?;
        let hook = HookCrash::at_occurrence(point, occurrence, std::io::stdout());
        let mut core = WalCore::new(
            CoreConfig {
                incarnation: 1,
                segment_bytes: sc.segment_bytes,
            },
            &proven,
        );
        let mut driver = WalDriver::new(paths(), hook);
        let mut progress = String::new();
        for (n, batch) in sc.batches.iter().enumerate() {
            let (_, actions) = core.append(batch.clone()).map_err(|e| e.to_string())?;
            for event in driver.drain(&mut disk, &mut core, actions) {
                match event {
                    WalEvent::Certified { frames, .. } => {
                        for f in frames {
                            let kind = if f.kind == Kind::Entry { "E" } else { "H" };
                            writeln!(
                                progress,
                                "{} {} {} {} {kind}",
                                f.locator.segment,
                                f.locator.offset,
                                f.locator.index,
                                f.locator.term
                            )
                            .map_err(|e| e.to_string())?;
                        }
                    }
                    WalEvent::Latched(l) => return Err(format!("latched: {l:?}")),
                    WalEvent::Refused => return Err("a batch was refused".to_owned()),
                }
            }
            // What the core reported certified before this point, atomically replaced (the page cache survives a
            // killed process).
            let tmp = Path::new(root).join("progress.tmp");
            std::fs::write(&tmp, format!("batches={}\n{progress}", n + 1))
                .map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, progress_path(root)).map_err(|e| e.to_string())?;
        }
        Err(format!(
            "the point {point:?} (occurrence {occurrence}) was never reached"
        ))
    }

    #[cfg(target_os = "linux")]
    fn check(root: &str, variant: u8) -> Result<String, String> {
        let text = std::fs::read_to_string(progress_path(root)).unwrap_or_default();
        let mut lines = text.lines();
        let certified_batches: usize = match lines.next() {
            Some(first) => first
                .strip_prefix("batches=")
                .and_then(|n| n.parse().ok())
                .ok_or("bad progress file")?,
            None => 0,
        };
        let mut frames = Vec::new();
        for line in lines {
            let f: Vec<&str> = line.split(' ').collect();
            let [segment, offset, index, term, kind] = f.as_slice() else {
                return Err(format!("bad progress line {line:?}"));
            };
            frames.push(CertifiedFrame {
                locator: Locator {
                    group: GROUP,
                    generation: GENERATION,
                    segment: segment.parse().map_err(|_| "segment")?,
                    offset: offset.parse().map_err(|_| "offset")?,
                    index: index.parse().map_err(|_| "index")?,
                    term: term.parse().map_err(|_| "term")?,
                },
                kind: if *kind == "E" {
                    Kind::Entry
                } else {
                    Kind::HardState
                },
            });
        }
        let mut disk = LinuxDisk::new(root).map_err(|e| e.to_string())?;
        let rec = open_wal(&mut disk).map_err(|e| format!("reopen: {e}"))?;
        let sc = kill_scenario(variant, rec.proven.unit as usize);
        let hi = (certified_batches + 1).min(sc.batches.len());
        let j = check_recovered(&mut disk, &sc, &rec, certified_batches, hi, &frames)?;
        // The fresh process goes on with the remaining batches; everything stays readable after one more restart.
        let rest = run_batches(&mut disk, &sc, &rec.proven, 2, j);
        if rest.latched || rest.certified_batches != sc.batches.len() - j {
            return Err("the batches after the restart were not certified".to_owned());
        }
        let again = open_wal(&mut disk).map_err(|e| format!("second reopen: {e}"))?;
        if again.proven.frames != sc.cum()[sc.batches.len()] || !again.truncated.is_empty() {
            return Err(format!("second reopen: {} frames", again.proven.frames));
        }
        let flat = sc.flat();
        verify_frames(&mut disk, rec.proven.unit, &flat, &frames)?;
        verify_frames(
            &mut disk,
            rec.proven.unit,
            &flat[sc.cum()[j] as usize..],
            &rest.certified,
        )?;
        Ok(format!("ok proven={j} certified={certified_batches}"))
    }

    /// The fresh process after a kill: opens the WAL through the owner object on a gated disk and checks that
    /// recovery synced the tail segment, the frontier file and a directory before it certified anything (R-18).
    #[cfg(target_os = "linux")]
    fn barrier_check(root: &str) -> Result<String, String> {
        let ctl = super::common::Ctl::new();
        let disk = super::common::Gate::new(LinuxDisk::new(root).map_err(|e| e.to_string())?, &ctl);
        let domain = sp_durablefs::Domain::open(disk, "w").map_err(|e| e.to_string())?;
        let mut group = sp_storage::wal::GroupWal::open(
            domain.disk(),
            "wal-3",
            sp_storage::wal::GroupConfig {
                group: GROUP,
                generation: GENERATION,
                incarnation: 2,
                segment_bytes: 16 * 4096,
            },
        )
        .map_err(|e| e.to_string())?;
        ctl.begin(usize::MAX);
        let recovered = group.recover().map_err(|e| e.to_string())?;
        let log = ctl.log();
        let tail = paths().segment(recovered.proven.tail_segment);
        let frontier = paths().frontier();
        for file in [&tail, &frontier] {
            let want = format!("sync_data {}", file.display());
            if !log.contains(&want) {
                return Err(format!("recovery never issued {want:?}: {log:?}"));
            }
        }
        if !log.iter().any(|line| line.starts_with("sync_dir")) {
            return Err(format!("recovery never synced a directory: {log:?}"));
        }
        let certified = group.certified_upto().map_err(|e| e.to_string())?;
        Ok(format!(
            "ok syncs={} certified_index={}",
            log.len(),
            certified.index
        ))
    }

    #[cfg(target_os = "linux")]
    pub fn run_from_env() {
        let Some(scenario) = child_scenario() else {
            return;
        };
        let parts: Vec<&str> = scenario.split('|').collect();
        match parts.as_slice() {
            ["wal", root, point, occurrence, variant] => {
                let occurrence = occurrence.parse().expect("occurrence");
                let variant = variant.parse().expect("variant");
                panic!(
                    "{}",
                    blocked_run(root, point, occurrence, variant).expect_err("never returns Ok")
                );
            }
            ["wal-check", root, variant] => {
                let variant = variant.parse().expect("variant");
                report_result(&check(root, variant).unwrap_or_else(|e| format!("error: {e}")));
            }
            ["wal-barrier-check", root] => {
                report_result(&barrier_check(root).unwrap_or_else(|e| format!("error: {e}")));
            }
            _ => panic!("unknown crash-child scenario {scenario:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn probe_a_real_file_system() {
        let _serial = serial();
        let root = super::common::scratch("probe");
        let mut disk = LinuxDisk::new(&root).expect("disk");
        let probed = disk.logical_block_size(Path::new("w")).expect("probe");
        if let Some(unit) = probed {
            assert!(
                sp_storage::wal::valid_unit(unit),
                "the probe answered {unit}, not a power of two from 512 to 4096"
            );
        }
        let unit = probed.unwrap_or(512);
        let proven =
            create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
        assert_eq!(
            proven.unit, unit,
            "the unit the probe reported is the unit recorded"
        );
        let mut rig = Rig::attach(disk, &proven, 4 * u64::from(unit), 1);
        rig.certify(vec![e(1, 1, 1, 5000), h(1, 1, 1)]);
        let mut disk = rig.into_disk();
        let rec = open_wal(&mut disk).expect("open");
        assert_eq!((rec.proven.unit, rec.proven.frames), (unit, 2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_from_env() {
        assert!(
            sp_durablefs::child_scenario().is_none(),
            "the process-kill children run on Linux only"
        );
    }
}

// obligation: D7.1-2 kind=process-kill suite=wal-kill
#[test]
fn every_frame_certified_before_the_kill_reads_back() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = serial();
    let harness = KillHarness::reexec("wal_crash_child_entry").expect("the test binary path");
    for point in WAL_POINTS {
        let rotates = point.starts_with("rot");
        for rep in 0..100usize {
            let root = scratch_for(point, rep);
            let root_str = root.to_str().expect("a UTF-8 scratch path");
            // The first 8 hits of every point exist in both variants; a rotation point needs one frame per segment.
            let occurrence = 1 + rep % 8;
            let variant = if rotates { 0 } else { rep % 2 };
            let child = [
                "wal",
                root_str,
                point,
                &occurrence.to_string(),
                &variant.to_string(),
            ]
            .join("|");
            harness
                .kill_at(&child, point)
                .unwrap_or_else(|e| panic!("{point} #{occurrence} variant {variant}: {e}"));
            let state = harness
                .run(&["wal-check", root_str, &variant.to_string()].join("|"))
                .unwrap_or_else(|e| panic!("{point} #{occurrence}: the fresh process failed: {e}"));
            assert!(
                state.starts_with("ok "),
                "{point} #{occurrence} variant {variant}: {state}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}

// obligation: I-wal-7 kind=process-kill suite=wal-barrier-kill
#[test]
fn a_restart_after_a_kill_at_frontier_written_syncs_the_proven_prefix_before_certifying() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipped: process-kill tests run on Linux (ext4) only");
        return;
    }
    let _serial = serial();
    let harness = KillHarness::reexec("wal_crash_child_entry").expect("the test binary path");
    for rep in 0..24usize {
        let root = scratch_for("barrier", rep);
        let root_str = root.to_str().expect("a UTF-8 scratch path");
        let occurrence = 1 + rep % 8;
        let variant = rep % 2;
        let child = [
            "wal",
            root_str,
            "frontier_written",
            &occurrence.to_string(),
            &variant.to_string(),
        ]
        .join("|");
        harness
            .kill_at(&child, "frontier_written")
            .unwrap_or_else(|e| panic!("frontier_written #{occurrence} variant {variant}: {e}"));
        let state = harness
            .run(&["wal-barrier-check", root_str].join("|"))
            .unwrap_or_else(|e| panic!("#{occurrence}: the fresh process failed: {e}"));
        assert!(
            state.starts_with("ok "),
            "frontier_written #{occurrence} variant {variant}: {state}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

fn scratch_for(point: &str, rep: usize) -> std::path::PathBuf {
    common::scratch(&format!("{point}-{rep}"))
}

/// The crash child: the test binary re-executes itself and runs only this test, with the scenario in the
/// environment. In a normal run it does nothing and is ignored.
#[test]
#[ignore = "the crash child of the process-kill test, run by KillHarness"]
fn wal_crash_child_entry() {
    kill::run_from_env();
}

/// A frontier slot rewritten with `edit` (CRC-valid, one 512-byte record), as a damaged-but-checksummed record.
fn rewrite_slot(disk: &mut SimDisk, n: u8, edit: &dyn Fn(&mut sp_storage::wal::Slot)) {
    let region = peek(disk, &paths().frontier(), slot_offset(n), REGION as usize);
    let mut slot = sp_storage::wal::decode_slot(&region, n).expect("a valid slot");
    edit(&mut slot);
    poke(
        disk,
        &paths().frontier(),
        slot_offset(n),
        &sp_storage::wal::encode_slot(&slot),
    );
}

// obligation: D7.1-5
#[test]
fn a_checksummed_older_slot_that_disagrees_with_the_log_or_the_header_is_corrupt() {
    let unit = 4096usize;
    let a = vec![e(1, 1, 0xA1, 100), h(1, 2, 1)];
    let b = vec![e(2, 2, 0xB1, 100), h(2, 3, 2)];
    let two_batches = || {
        let mut rig = Rig::new(
            sim_disk(unit, 51),
            params(0, 0, HardState::default()),
            16 * unit as u64,
            1,
        );
        rig.certify(a.clone());
        rig.certify(b.clone());
        rig.into_disk()
    };
    // Slots hold sequences 2 (slot 0, older) and 3 (slot 1, the proven prefix).
    let control = open_wal(&mut two_batches()).expect("the intact log opens");
    assert_eq!((control.proven.seq, control.proven.frames), (3, 4));

    type SlotEdit = Box<dyn Fn(&mut sp_storage::wal::Slot)>;
    let cases: Vec<(&str, u8, SlotEdit)> = vec![
        (
            "the older slot's hard state is not the log's at its boundary",
            0,
            Box::new(|s| s.hard_state.vote += 1),
        ),
        (
            "the older slot is an empty record at a later sequence",
            0,
            Box::new(|s| {
                s.last = None;
                s.hard_state = HardState::default();
            }),
        ),
        (
            "the older slot is empty with another hard state than the header's",
            0,
            Box::new(|s| {
                s.last = None;
                s.seq = 0;
                s.hard_state.term = 9;
            }),
        ),
        (
            "the older slot names a frame at an impossible position",
            0,
            Box::new(|s| {
                if let Some(last) = s.last.as_mut() {
                    last.offset += 1;
                }
            }),
        ),
    ];
    for (name, slot, edit) in &cases {
        let mut disk = two_batches();
        rewrite_slot(&mut disk, *slot, edit.as_ref());
        let before = snapshot(&mut disk);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(
                Corruption::HardStateMismatch
                | Corruption::FrontierSlot { .. }
                | Corruption::FrontierPair(_)
                | Corruption::FrontierMismatch(_),
            )) => {}
            got => panic!("{name}: expected a corruption, got {got:?}"),
        }
        assert_eq!(snapshot(&mut disk), before, "{name}: nothing was changed");
    }

    // Fresh WAL: an empty slot with another hard state than the header's, and a slot that certifies a frame at an
    // initial sequence, are corrupt too.
    let fresh = |edit: &dyn Fn(&mut sp_storage::wal::Slot)| {
        let mut disk = sim_disk(unit, 52);
        create(
            &mut disk,
            &paths(),
            &params(
                0,
                0,
                HardState {
                    term: 1,
                    vote: 1,
                    commit: 0,
                },
            ),
        )
        .expect("create");
        rewrite_slot(&mut disk, 1, edit);
        open_wal(&mut disk)
    };
    assert!(matches!(
        fresh(&|s| s.hard_state.commit = 5),
        Err(OpenError::Corrupt(Corruption::FrontierSlot { slot: 1, .. }))
    ));
    assert!(matches!(
        fresh(&|s| s.last = Some(sp_storage::wal::SlotFrame {
            segment: 0,
            offset: 0,
            index: 1,
            term: 1,
            checksum: 0,
            length: 0,
            ordinal: 0,
        })),
        Err(OpenError::Corrupt(Corruption::FrontierSlot { slot: 1, .. }))
    ));
}

// ---------------------------------------------------------------------------------------------------------------
// Survivors of the reduced `cargo-mutants` pass over the durability-critical WAL code (Task 1.9 Step 4, ruling R-35)

// obligation: I-mut-10
#[test]
fn the_core_reports_the_last_certified_entry_and_the_snapshot_base_before_any() {
    let mut disk = sim_disk(4096, 21);
    let created =
        create(&mut disk, &paths(), &params(10, 3, HardState::default())).expect("create");
    let mut rig = Rig::attach(disk, &created, 1 << 20, 1);
    assert_eq!(rig.core.certified_last_index(), 10, "the snapshot base");
    rig.certify(vec![e(11, 3, 1, 5), e(12, 3, 2, 5), h(3, 1, 11)]);
    assert_eq!(rig.core.certified_last_index(), 12);
    // a hard state alone moves no entry
    rig.certify(vec![h(3, 1, 12)]);
    assert_eq!(rig.core.certified_last_index(), 12);
    rig.certify(vec![e(13, 3, 3, 5)]);
    assert_eq!(rig.core.certified_last_index(), 13);
    // a restart continues from what the proof found
    let Rig { mut disk, .. } = rig;
    let reopened = open_wal(&mut disk).expect("open");
    let again = Rig::attach(disk, &reopened.proven, 1 << 20, 2);
    assert_eq!(again.core.certified_last_index(), 13);
}

// obligation: I-mut-10
#[test]
fn a_frame_that_ends_exactly_at_the_segment_size_stays_and_the_next_one_starts_a_segment() {
    let mut disk = sim_disk(4096, 22);
    let created = create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    let size = frame_len(100, created.unit);
    // room for exactly two frames after what the segment holds already
    let mut rig = Rig::attach(disk, &created, created.tail_offset + 2 * size, 1);
    let frames = rig.certify(vec![e(1, 1, 1, 100), e(2, 1, 2, 100), e(3, 1, 3, 100)]);
    let places: Vec<(u64, u64)> = frames
        .iter()
        .map(|frame| (frame.locator.segment, frame.locator.offset))
        .collect();
    assert_eq!(
        places,
        vec![
            (created.tail_segment, created.tail_offset),
            (created.tail_segment, created.tail_offset + size),
            (created.tail_segment + 1, 0),
        ]
    );
}

// obligation: I-mut-10
#[test]
fn a_completion_of_an_earlier_group_commit_is_dropped_though_its_operation_number_is_the_same() {
    let mut disk = sim_disk(4096, 23);
    let created = create(&mut disk, &paths(), &params(0, 0, HardState::default())).expect("create");
    let mut rig = Rig::attach(disk, &created, 1 << 20, 1);
    // the first group commit runs to its certification; its completions are kept
    let (_, first) = rig.core.append(vec![e(1, 1, 1, 10)]).expect("append");
    let mut earlier = Vec::new();
    let mut next = first.actions;
    while let Some(action) = next.pop() {
        let completion = rig.driver.execute(&mut rig.disk, &action);
        earlier.push(completion.clone());
        next = rig.core.on_completion(completion).actions;
    }
    assert_eq!(
        earlier.len(),
        4,
        "write, sync, frontier write, frontier sync"
    );
    assert_eq!(rig.core.dropped_completions(), 0);
    // the second one waits for its first operation; the first operation of the earlier one is not its answer
    let (_, second) = rig.core.append(vec![e(2, 1, 2, 10)]).expect("append");
    assert_eq!(second.actions.len(), 1);
    assert_ne!(second.actions[0].id(), earlier[0].id);
    let stale = rig.core.on_completion(earlier[0].clone());
    assert!(stale.actions.is_empty() && stale.events.is_empty());
    assert_eq!(rig.core.dropped_completions(), 1);
    assert!(!rig.core.is_idle(), "the second commit is still waiting");
}

// obligation: I-mut-10
#[test]
fn a_frontier_header_is_valid_as_its_record_alone_and_shorter_than_that_is_short() {
    let header = FrontierHeader {
        unit: 4096,
        group: 7,
        generation: 3,
        base_index: 10,
        base_term: 2,
        hard_state: HardState {
            term: 1,
            vote: 2,
            commit: 3,
        },
    };
    let block = encode_frontier_header(&header);
    assert_eq!(decode_frontier_header(&block), Ok(header));
    // the record without the zeros after it is a header
    assert_eq!(decode_frontier_header(&block[..RECORD_LEN]), Ok(header));
    for len in [0, 1, RECORD_LEN - 1] {
        assert_eq!(
            decode_frontier_header(&block[..len]),
            Err(FrontierError::Short),
            "{len} bytes"
        );
    }
}

/// `block` with byte `at` set and the record's checksum made right again: a damaged record that only the structure
/// checks can refuse.
fn set_and_reseal(mut block: Vec<u8>, at: usize) -> Vec<u8> {
    block[at] = 1;
    let crc = crc32c(&block[..RECORD_LEN - 4]);
    block[RECORD_LEN - 4..RECORD_LEN].copy_from_slice(&crc.to_le_bytes());
    block
}

// obligation: I-mut-10
#[test]
fn a_frontier_record_with_a_padding_byte_set_is_padding_and_unused_frame_fields_are_shape() {
    let hard_state = HardState {
        term: 1,
        vote: 2,
        commit: 3,
    };
    let header = FrontierHeader {
        unit: 4096,
        group: 7,
        generation: 3,
        base_index: 10,
        base_term: 2,
        hard_state,
    };
    let block = encode_frontier_header(&header);
    // the reserved bytes 12 to 15 and the zeros 72 to 123: either region alone is a refusal
    for at in [12, 15, 72, 100, 123] {
        assert_eq!(
            decode_frontier_header(&set_and_reseal(block.clone(), at)),
            Err(FrontierError::Padding),
            "header byte {at}"
        );
    }
    let slot = Slot {
        slot: 0,
        seq: 0,
        group: 7,
        generation: 3,
        base_index: 10,
        base_term: 2,
        last: None,
        hard_state,
    };
    let region = encode_slot_region(&slot);
    assert_eq!(decode_slot(&region, 0), Ok(slot));
    // the reserved bytes 6 and 7 and the zeros 120 to 123
    for at in [6, 7, 120, 123] {
        assert_eq!(
            decode_slot(&set_and_reseal(region.clone(), at), 0),
            Err(FrontierError::Padding),
            "slot byte {at}"
        );
    }
    // no frame is certified, so the fields of a frame (48 to 87, and the ordinal 112 to 119) are zero
    for at in [48, 87, 112, 119] {
        assert_eq!(
            decode_slot(&set_and_reseal(region.clone(), at), 0),
            Err(FrontierError::Shape),
            "slot byte {at}"
        );
    }
}

// obligation: I-mut-10
#[test]
fn a_slot_that_names_a_frame_at_an_impossible_position_is_a_slot_corruption_of_its_own() {
    let unit = 4096usize;
    let two_batches = || {
        let mut rig = Rig::new(
            sim_disk(unit, 53),
            params(0, 0, HardState::default()),
            16 * unit as u64,
            1,
        );
        rig.certify(vec![e(1, 1, 0xA1, 100), h(1, 2, 1)]);
        rig.certify(vec![e(2, 2, 0xB1, 100), h(2, 3, 2)]);
        rig.into_disk()
    };
    type SlotEdit = Box<dyn Fn(&mut sp_storage::wal::Slot)>;
    let cases: Vec<(&str, SlotEdit)> = vec![
        (
            "an offset that is not a multiple of the alignment",
            Box::new(|s| {
                if let Some(last) = s.last.as_mut() {
                    last.offset += 1;
                }
            }),
        ),
        (
            "the frame of ordinal 0 anywhere but at the start of segment 0",
            Box::new(|s| {
                if let Some(last) = s.last.as_mut() {
                    last.ordinal = 0;
                    last.segment = 1;
                    last.offset = 0;
                }
            }),
        ),
    ];
    for (what, edit) in &cases {
        for slot in [0u8, 1] {
            let mut disk = two_batches();
            rewrite_slot(&mut disk, slot, edit.as_ref());
            match open_wal(&mut disk) {
                Err(OpenError::Corrupt(Corruption::FrontierSlot {
                    slot: found,
                    reason,
                })) => {
                    assert_eq!(found, slot, "{what}");
                    assert!(reason.contains("possible position"), "{what}: {reason}");
                }
                got => panic!("{what}, slot {slot}: {got:?}"),
            }
        }
    }
}

// obligation: I-mut-10
#[test]
fn an_older_slot_that_does_not_name_an_earlier_frame_is_a_pair_corruption() {
    let unit = 4096usize;
    let two_batches = || {
        let mut rig = Rig::new(
            sim_disk(unit, 54),
            params(0, 0, HardState::default()),
            16 * unit as u64,
            1,
        );
        rig.certify(vec![e(1, 1, 0xA1, 100), h(1, 2, 1)]);
        rig.certify(vec![e(2, 2, 0xB1, 100), h(2, 3, 2)]);
        rig.into_disk()
    };
    // slot 0 (sequence 2) names the frame of ordinal 1, slot 1 (sequence 3, the proven prefix) the frame of ordinal 3
    let control = open_wal(&mut two_batches()).expect("the intact log opens");
    assert_eq!((control.proven.seq, control.proven.frames), (3, 4));
    for ordinal in [3u64, 4, 9] {
        let mut disk = two_batches();
        rewrite_slot(&mut disk, 0, &|s| {
            if let Some(last) = s.last.as_mut() {
                last.ordinal = ordinal;
            }
        });
        let before = snapshot(&mut disk);
        match open_wal(&mut disk) {
            Err(OpenError::Corrupt(Corruption::FrontierPair(why))) => {
                assert!(why.contains("earlier frame"), "ordinal {ordinal}: {why}");
            }
            got => panic!("ordinal {ordinal}: {got:?}"),
        }
        assert_eq!(snapshot(&mut disk), before, "nothing was changed");
    }
}

// obligation: I-mut-10
#[test]
fn a_slot_that_differs_from_the_frame_it_names_in_any_one_field_is_a_frontier_mismatch() {
    let unit = 4096usize;
    let two_batches = || {
        let mut rig = Rig::new(
            sim_disk(unit, 55),
            params(0, 0, HardState::default()),
            16 * unit as u64,
            1,
        );
        rig.certify(vec![e(1, 1, 0xA1, 100), h(1, 2, 1)]);
        rig.certify(vec![e(2, 2, 0xB1, 100), h(2, 3, 2)]);
        rig.into_disk()
    };
    type FrameEdit = Box<dyn Fn(&mut sp_storage::wal::SlotFrame)>;
    let edits: Vec<(&str, FrameEdit)> = vec![
        ("index", Box::new(|f| f.index += 1)),
        ("term", Box::new(|f| f.term += 1)),
        ("checksum", Box::new(|f| f.checksum ^= 1)),
        ("length", Box::new(|f| f.length += 1)),
        ("ordinal", Box::new(|f| f.ordinal += 1)),
    ];
    // slot 0 is the older record (the frame of ordinal 1), slot 1 the proven prefix (ordinal 3)
    for (slot, text) in [
        (0u8, "older frontier slot does not describe"),
        (1, "is not the one the frontier describes"),
    ] {
        for (field, edit) in &edits {
            let mut disk = two_batches();
            rewrite_slot(&mut disk, slot, &|s| {
                if let Some(last) = s.last.as_mut() {
                    edit(last);
                }
            });
            let before = snapshot(&mut disk);
            match open_wal(&mut disk) {
                Err(OpenError::Corrupt(Corruption::FrontierMismatch(why))) => {
                    assert!(why.contains(text), "slot {slot} {field}: {why}");
                }
                got => panic!("slot {slot} {field}: {got:?}"),
            }
            assert_eq!(
                snapshot(&mut disk),
                before,
                "slot {slot} {field}: nothing was changed"
            );
        }
    }
}

// obligation: I-mut-10
#[test]
fn a_frontier_that_names_the_inside_of_a_frame_is_a_mismatch_not_a_short_segment() {
    let unit = 4096usize;
    // frames of 8192 bytes (a 5000-byte payload) and of 4096 (a hard state)
    let mut rig = Rig::new(
        sim_disk(unit, 56),
        params(0, 0, HardState::default()),
        16 * unit as u64,
        1,
    );
    rig.certify(vec![e(1, 1, 0xA1, 5000), h(1, 2, 1)]);
    rig.certify(vec![e(2, 2, 0xB1, 5000), h(2, 3, 2)]);
    let intact = rig.into_disk();
    // the proven slot names an offset that is a multiple of the alignment and inside the first frame
    let mut disk = intact;
    rewrite_slot(&mut disk, 1, &|s| {
        if let Some(last) = s.last.as_mut() {
            last.offset = unit as u64;
        }
    });
    let before = snapshot(&mut disk);
    match open_wal(&mut disk) {
        Err(OpenError::Corrupt(Corruption::FrontierMismatch(why))) => {
            assert!(why.contains("not the start of a frame"), "{why}");
        }
        got => panic!("{got:?}"),
    }
    assert_eq!(snapshot(&mut disk), before, "nothing was changed");
}

/// Ruling R-39 in the core: the create of a new segment refused for want of a resource wrote no byte, so the batches
/// that were not certified are given back and the WAL goes on. Every other failed step latches (R-14), and so does the
/// refusal of a later rotation of the same group commit: an earlier segment of it exists.
// obligation: O110-18 kind=production
#[test]
fn a_refused_create_of_a_segment_gives_the_batches_back_and_every_other_failure_latches() {
    let unit = 4096usize;
    // two frames per segment: five frames roll twice
    let batch = || -> Vec<Input> { (1..=5).map(|i| e(i, 1, i as u8, 3000)).collect() };
    let fresh = |seed| {
        Rig::new(
            sim_disk(unit, seed),
            params(0, 0, HardState::default()),
            2 * unit as u64,
            1,
        )
    };
    let fail = |rig: &mut Rig<SimDisk>, action: &Action, error: DiskError| {
        rig.core.on_completion(Completion {
            id: action.id(),
            result: Err(error),
        })
    };

    // the first rotation refused BEFORE any write in this group commit (seg-0 is already full): given back, not
    // latched, and the same batch is certified afterwards
    let mut rig = fresh(31);
    let fill_seg0: Vec<Input> = (1..=2).map(|i| e(i, 1, i as u8, 3000)).collect();
    let rest: Vec<Input> = (3..=5).map(|i| e(i, 1, i as u8, 3000)).collect();
    assert_eq!(rig.certify(fill_seg0).len(), 2);
    let action = rig
        .stage(rest.clone(), &|a| {
            matches!(a, Action::Rotate { segment: 1, .. })
        })
        .expect("the first rotation");
    let out = fail(&mut rig, &action, DiskError::Exhausted);
    assert_eq!(out.events, vec![WalEvent::Refused]);
    assert!(out.actions.is_empty());
    assert!(matches!(rig.core.status(), Status::Ready));
    assert!(rig.core.is_idle());
    assert_eq!(rig.core.certified_upto().index, 2);
    let frames = rig.certify(rest);
    assert_eq!(frames.len(), 3);
    assert_eq!(rig.core.certified_upto().index, 5);

    // the second rotation of the same group commit: the first new segment exists
    let mut rig = fresh(32);
    let action = rig
        .stage(batch(), &|a| matches!(a, Action::Rotate { segment: 2, .. }))
        .expect("the second rotation");
    let out = fail(&mut rig, &action, DiskError::Exhausted);
    assert!(
        matches!(out.events.as_slice(), [WalEvent::Latched(l)] if l.op == "rotate"),
        "{:?}",
        out.events
    );

    // a write refused for resources is a failed write: its outcome is unknown
    let mut rig = fresh(33);
    let action = rig
        .stage(batch(), &|a| matches!(a, Action::Write { .. }))
        .expect("a write");
    let out = fail(&mut rig, &action, DiskError::Exhausted);
    assert!(
        matches!(out.events.as_slice(), [WalEvent::Latched(l)] if l.op == "write"),
        "{:?}",
        out.events
    );

    // and so is any other failure of the rotation
    let mut rig = fresh(34);
    let action = rig
        .stage(batch(), &|a| matches!(a, Action::Rotate { segment: 1, .. }))
        .expect("the first rotation");
    let out = fail(&mut rig, &action, DiskError::DiskLost);
    assert!(
        matches!(out.events.as_slice(), [WalEvent::Latched(l)] if l.op == "rotate"),
        "{:?}",
        out.events
    );
}
