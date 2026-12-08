//! Control command, entry, ledger record, and chunked snapshot decoders (Task 2.23 Step 4,
//! `I-g2-4`): arbitrary bytes never panic, allocations stay bounded, and valid records round-trip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_control::command::{Command, CommandResult, ControlEntry, Precondition, RecordKey};
use sp_control::reserve::{ProjectSeriesRecord, ReservationRecord};
use sp_control::snapshot::{ControlSnapshotChunk, ControlSnapshotManifest};
use sp_control::table::{
    AdmissionRecord, BookRecord, EvaluationRecord, InstanceRecord, LoginRecord, PlanRecord,
    SettlementRecord,
};

fuzz_target!(|data: &[u8]| {
    // 1. Control Command (`SPCC`) and ControlEntry (`SPCE`) decoders with canonical round-trip.
    if let Ok(cmd) = Command::decode(data) {
        let again = cmd.encode().expect("decoded Command must re-encode");
        let reparsed = Command::decode(&again).expect("re-encoded Command must decode");
        assert_eq!(reparsed, cmd);
    }
    if let Ok(entry) = ControlEntry::decode(data) {
        let again = entry.encode().expect("decoded ControlEntry must re-encode");
        let reparsed = ControlEntry::decode(&again).expect("re-encoded ControlEntry must decode");
        assert_eq!(reparsed, entry);
    }

    // 2. Sub-decoders: RecordKey, Precondition, CommandResult.
    let mut pos = 0;
    if let Ok(key) = RecordKey::decode(data, &mut pos) {
        let mut buf = Vec::new();
        if key.encode(&mut buf).is_ok() {
            let mut p2 = 0;
            let reparsed = RecordKey::decode(&buf, &mut p2).expect("RecordKey round-trip");
            assert_eq!(reparsed, key);
            assert_eq!(p2, buf.len());
        }
    }
    let mut pos = 0;
    if let Ok(pre) = Precondition::decode(data, &mut pos) {
        let mut buf = Vec::new();
        if pre.encode(&mut buf).is_ok() {
            let mut p2 = 0;
            let reparsed = Precondition::decode(&buf, &mut p2).expect("Precondition round-trip");
            assert_eq!(reparsed, pre);
            assert_eq!(p2, buf.len());
        }
    }
    let mut pos = 0;
    if let Ok(res) = CommandResult::decode(data, &mut pos) {
        let mut buf = Vec::new();
        if res.encode(&mut buf).is_ok() {
            let mut p2 = 0;
            let reparsed = CommandResult::decode(&buf, &mut p2).expect("CommandResult round-trip");
            assert_eq!(reparsed, res);
            assert_eq!(p2, buf.len());
        }
    }

    // 3. Per-record ledger decoders (bounded allocations, zero panics).
    if let Ok(r) = AdmissionRecord::decode(data) {
        assert_eq!(AdmissionRecord::decode(&r.encode()).expect("round-trip"), r);
    }
    if let Ok(r) = SettlementRecord::decode(data) {
        assert_eq!(
            SettlementRecord::decode(&r.encode()).expect("round-trip"),
            r
        );
    }
    if let Ok(r) = InstanceRecord::decode(data) {
        assert_eq!(InstanceRecord::decode(&r.encode()).expect("round-trip"), r);
    }
    if let Ok(r) = LoginRecord::decode(data) {
        assert_eq!(LoginRecord::decode(&r.encode()).expect("round-trip"), r);
    }
    if let Ok(r) = ReservationRecord::decode(data) {
        let enc = r.encode().expect("ReservationRecord re-encode");
        assert_eq!(ReservationRecord::decode(&enc).expect("round-trip"), r);
    }
    if let Ok(r) = ProjectSeriesRecord::decode(data) {
        assert_eq!(
            ProjectSeriesRecord::decode(&r.encode()).expect("round-trip"),
            r
        );
    }
    let _ = BookRecord::decode_key(data);
    let _ = PlanRecord::decode_key(data);
    let _ = EvaluationRecord::decode_key(data);

    // 4. Control snapshot manifest (`SPCS`) and chunk (`SPCK`) decoders.
    if let Ok(m) = ControlSnapshotManifest::decode(data) {
        assert_eq!(m.encode(), data);
    }
    if let Ok(c) = ControlSnapshotChunk::decode(data) {
        assert_eq!(c.encode(), data);
    }
});
