//! Sealed segment decode over arbitrary bytes, and over valid segments with edits.
//!
//! Input: one flag byte, then bytes. Bit 0 repairs the checksums of the segment (every row's, the rows' and the
//! header's, so the field decoders run); bit 1 builds a valid segment of rows from the input bytes first and edits it
//! (the structured mode); otherwise the bytes are the file. Properties: no panic, `Segment::open` agrees with `decode`,
//! and a segment of rows that decodes is the canonical encoding of what it decoded to. A segment built and not edited
//! decodes to exactly its rows.
#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use sp_fuzz::edit;
use sp_model::{Id, Payload, Record, Signal, Value};
use sp_storage::segment::{HEADER_LEN, SegRow, Segment, SegmentKey, decode, decode_row, encode};
use sp_storage::wal::crc32c;

fn id(u: &mut Unstructured<'_>) -> Id {
    let mut bytes: [u8; 16] = u.arbitrary().unwrap_or([1; 16]);
    if bytes == [0; 16] {
        bytes[15] = 1;
    }
    Id::from_bytes(bytes).expect("nonzero")
}

fn record(u: &mut Unstructured<'_>) -> Record {
    let kind = Signal::ALL[u.choose_index(Signal::ALL.len()).unwrap_or(0)];
    let len = u.int_in_range(0..=24usize).unwrap_or(0);
    let owner_key = u.bytes(len).unwrap_or(&[]).to_vec();
    let payload = match u.int_in_range(0..=2u8).unwrap_or(0) {
        0 => Payload::Sample(Value::Float {
            bits: u.arbitrary().unwrap_or(0),
        }),
        1 => Payload::Sample(Value::Count(u.arbitrary().unwrap_or(0))),
        _ => {
            let len = u.int_in_range(0..=48usize).unwrap_or(0);
            Payload::Body(u.bytes(len).unwrap_or(&[]).to_vec())
        }
    };
    Record {
        kind,
        owner_key,
        time_ns: u.arbitrary().unwrap_or(0),
        admitted_ns: u.arbitrary().unwrap_or(0),
        retain_until_ns: u.arbitrary().unwrap_or(0),
        payload,
    }
}

fn built(u: &mut Unstructured<'_>) -> (SegmentKey, Vec<SegRow>, Vec<u8>) {
    let key = SegmentKey {
        org: id(u),
        project: id(u),
        kind: Signal::ALL[u.choose_index(Signal::ALL.len()).unwrap_or(0)],
        source_class: u.arbitrary().unwrap_or(1),
        policy_epoch: u.arbitrary().unwrap_or(1),
        day: 0,
    };
    let rows_count = u.int_in_range(0..=4usize).unwrap_or(0);
    let mut index: u64 = u.int_in_range(1..=1000).unwrap_or(1);
    let mut rows = Vec::new();
    for _ in 0..rows_count {
        let mut row_record = record(u);
        row_record.kind = key.kind;
        rows.push(SegRow {
            index,
            batch: id(u),
            source: id(u),
            record_no: u.arbitrary().unwrap_or(0),
            record: row_record,
        });
        index += u.int_in_range(0..=3).unwrap_or(0);
    }
    let bytes = encode(&key, &rows);
    (key, rows, bytes)
}

/// Repairs every checksum of a segment file: each row's, then the rows' and the header's.
fn repair(bytes: &mut [u8]) {
    if bytes.len() < HEADER_LEN {
        return;
    }
    let mut at = HEADER_LEN;
    while at + 8 <= bytes.len() {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes")) as usize;
        let Some(end) = (at + 8).checked_add(len).filter(|end| *end <= bytes.len()) else {
            break;
        };
        let crc = crc32c(&bytes[at + 8..end]);
        bytes[at + 4..at + 8].copy_from_slice(&crc.to_le_bytes());
        at = end;
    }
    let rows = crc32c(&bytes[HEADER_LEN..]);
    bytes[96..100].copy_from_slice(&rows.to_le_bytes());
    bytes[100..104].copy_from_slice(&[0; 4]);
    let header = crc32c(&bytes[..104]);
    bytes[104..108].copy_from_slice(&header.to_le_bytes());
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let mut u = Unstructured::new(rest);
    let mut untouched = None;
    let mut bytes = if flags & 2 != 0 {
        let (key, rows, bytes) = built(&mut u);
        untouched = Some((key, rows));
        bytes
    } else {
        rest.to_vec()
    };
    if flags & 2 != 0 {
        let before = bytes.clone();
        edit(&mut bytes, &mut u);
        if bytes != before {
            untouched = None;
        }
    }
    if flags & 1 != 0 {
        let before = bytes.clone();
        repair(&mut bytes);
        if bytes != before {
            untouched = None;
        }
    }
    let decoded = decode(&bytes);
    let opened = Segment::open("gen-00000000000000000001/seg", &bytes);
    assert_eq!(
        decoded.is_ok(),
        opened.is_ok(),
        "Segment::open agrees with decode"
    );
    if let Some((key, rows)) = untouched {
        let (header, back) = decoded.as_ref().expect("a segment that was built decodes");
        assert_eq!(back, &rows, "the rows come back as they were built");
        assert_eq!(header.org, key.org);
        assert_eq!(header.rows as usize, rows.len());
    }
    if let (Ok((header, rows)), Ok(segment)) = (&decoded, &opened) {
        assert_eq!(segment.index.len(), rows.len());
        assert_eq!(segment.header, *header);
        for entry in &segment.index {
            let row = decode_row(&bytes[entry.offset as usize..][..entry.len as usize])
                .expect("an indexed row decodes by its own offset and length");
            assert_eq!(row.index, entry.index);
        }
        // an empty segment does not pin its time bounds, every other one is its own canonical encoding
        if !rows.is_empty() {
            let key = SegmentKey {
                org: header.org,
                project: header.project,
                kind: header.kind,
                source_class: header.source_class,
                policy_epoch: header.policy_epoch,
                day: 0,
            };
            assert_eq!(
                encode(&key, rows),
                bytes,
                "a decoded segment is its canonical encoding"
            );
        }
    }
});
