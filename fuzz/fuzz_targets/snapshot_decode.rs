//! Generation snapshot decode over arbitrary bytes, and over valid snapshots with edits.
//!
//! Input: one flag byte, then bytes. Bit 0 repairs the trailing CRC-32C so the field decoders run; bit 1 builds a valid
//! snapshot (header fields and retained segments from the input bytes) and edits it. Properties: no panic, a snapshot
//! that decodes encodes to bytes that are a fixed point of decode and encode, and one that was built and not edited
//! decodes to exactly what it was built from.
#![no_main]

use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use sp_fuzz::edit;
use sp_model::Id;
use sp_storage::snapshot::{GenerationSnapshot, SnapshotSegment};
use sp_storage::wal::{HardState, crc32c};

fn built(u: &mut Unstructured<'_>) -> GenerationSnapshot {
    let mut group: [u8; 16] = u.arbitrary().unwrap_or([1; 16]);
    if group == [0; 16] {
        group[0] = 1;
    }
    let mut segments = Vec::new();
    for n in 0..u.int_in_range(0..=3u8).unwrap_or(0) {
        let len = u.int_in_range(0..=40usize).unwrap_or(0);
        let tail: String = u
            .bytes(len)
            .unwrap_or(&[])
            .iter()
            .map(|b| char::from(b'a' + b % 26))
            .collect();
        segments.push(SnapshotSegment {
            path: format!("gen-{n}/{tail}"),
            rows: u.arbitrary().unwrap_or(0),
            first_index: u.arbitrary().unwrap_or(0),
            last_index: u.arbitrary().unwrap_or(0),
        });
    }
    GenerationSnapshot {
        group: Id::from_bytes(group).expect("nonzero"),
        file_generation: u.arbitrary().unwrap_or(1),
        base_index: u.arbitrary().unwrap_or(0),
        base_term: u.arbitrary().unwrap_or(0),
        hard_state: HardState {
            term: u.arbitrary().unwrap_or(0),
            vote: u.arbitrary().unwrap_or(0),
            commit: u.arbitrary().unwrap_or(0),
        },
        receipts: Vec::new(),
        denies: Vec::new(),
        tombstones: Vec::new(),
        org_epochs: Vec::new(),
        segments,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let mut u = Unstructured::new(rest);
    let mut untouched = None;
    let mut bytes = if flags & 2 != 0 {
        let snapshot = built(&mut u);
        let bytes = snapshot.encode();
        let mut edited = bytes.clone();
        edit(&mut edited, &mut u);
        if edited == bytes {
            untouched = Some(snapshot);
        }
        edited
    } else {
        rest.to_vec()
    };
    if flags & 1 != 0 && bytes.len() >= 4 {
        let at = bytes.len() - 4;
        let checksum = crc32c(&bytes[..at]);
        let before = bytes.clone();
        bytes[at..].copy_from_slice(&checksum.to_le_bytes());
        if bytes != before {
            untouched = None;
        }
    }
    let decoded = GenerationSnapshot::decode(&bytes);
    if let Some(snapshot) = untouched {
        let back = decoded.as_ref().expect("a snapshot that was built decodes");
        let mut sorted = snapshot.clone();
        sorted.segments.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(back, &sorted, "what was built comes back");
    }
    if let Ok(snapshot) = decoded {
        // a file need not list its tables in key order (the checksum guards damage, not hand-made files), but what the
        // store writes is sorted, so the bytes of an encoded snapshot are a fixed point of decode and encode
        let again = snapshot.encode();
        let back = GenerationSnapshot::decode(&again).expect("an encoded snapshot decodes");
        assert_eq!(back.encode(), again, "encode of decode of encode is stable");
    }
});
