//! The snapshot file's decoder (`docs/storage/format-v1.md`, "The snapshot"): a file is exactly the canonical encoding of
//! the snapshot it decodes to. The format says the tables are "sorted" and the store writes them in key order, so a file
//! whose entries are out of order or repeated is not one the store wrote: it is `corrupt`, even with a valid checksum.

use sp_model::{Cause, Cursor, Fault, Id, Signal};
use sp_storage::meta::{
    DENY_KEY_LEN, DENY_LEN, Deny, DenyKey, ORG_EPOCH_KEY_LEN, ORG_EPOCH_LEN, OrgEpoch,
    RECEIPT_KEY_LEN, RECEIPT_LEN, Receipt, ReceiptKey, SIGNALS, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN,
    Tombstone, TombstoneKey,
};
use sp_storage::snapshot::{GenerationSnapshot, SnapshotSegment};
use sp_storage::wal::{HardState, crc32c};

const FIXED: usize = 96;
const SEGMENT_WIDTH: usize = 2 + "gen-1/a".len() + 24;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("a nonzero id")
}

/// Two entries of every table, in key order (the first byte of the first key field orders them).
fn snapshot() -> GenerationSnapshot {
    let receipt = |n: u8| {
        (
            ReceiptKey::new(id(n), id(3), id(4), id(5), 6, id(7)).expect("a slot below 64"),
            Receipt {
                hash: [n; 32],
                cursor: Cursor {
                    group: id(9),
                    index: u64::from(n),
                },
                retain_until_ns: 1000 + u64::from(n),
                signal_deadlines: [u64::from(n); SIGNALS],
                dedup_until_ns: 2000 + u64::from(n),
            },
        )
    };
    GenerationSnapshot {
        group: id(9),
        file_generation: 2,
        base_index: 40,
        base_term: 3,
        hard_state: HardState {
            term: 3,
            vote: 1,
            commit: 40,
        },
        receipts: vec![receipt(1), receipt(2)],
        denies: (1..=2)
            .map(|n| {
                (
                    DenyKey {
                        org: id(n),
                        project: id(3),
                    },
                    Deny {
                        generation: u64::from(n),
                        fence_index: 10,
                    },
                )
            })
            .collect(),
        tombstones: (1..=2)
            .map(|n| {
                (
                    TombstoneKey::new(id(n), id(3), Signal::Log, 5, id(8)),
                    Tombstone {
                        end_ns: 9,
                        epoch: u64::from(n),
                        fence_index: 11,
                    },
                )
            })
            .collect(),
        org_epochs: (1..=2)
            .map(|n| {
                (
                    id(n),
                    OrgEpoch {
                        epoch: u64::from(n),
                        fence_index: 12,
                    },
                )
            })
            .collect(),
        segments: ["gen-1/a", "gen-1/b"]
            .iter()
            .map(|path| SnapshotSegment {
                path: (*path).to_string(),
                rows: 5,
                first_index: 1,
                last_index: 5,
            })
            .collect(),
    }
}

/// `(name, offset of the first of the two entries, width of one entry)` of each table of `snapshot()`'s file.
fn tables() -> Vec<(&'static str, usize, usize)> {
    let widths = [
        ("receipts", RECEIPT_KEY_LEN + RECEIPT_LEN),
        ("denies", DENY_KEY_LEN + DENY_LEN),
        ("tombstones", TOMBSTONE_KEY_LEN + TOMBSTONE_LEN),
        ("org epochs", ORG_EPOCH_KEY_LEN + ORG_EPOCH_LEN),
        ("segments", SEGMENT_WIDTH),
    ];
    let mut at = FIXED;
    widths
        .into_iter()
        .map(|(name, width)| {
            let start = at;
            at += 2 * width;
            (name, start, width)
        })
        .collect()
}

/// The checksum of a file whose body was edited, so that only the decoder's own rules can refuse it.
fn sealed(mut bytes: Vec<u8>) -> Vec<u8> {
    let at = bytes.len() - 4;
    let checksum = crc32c(&bytes[..at]);
    bytes[at..].copy_from_slice(&checksum.to_le_bytes());
    bytes
}

fn corrupt() -> Result<GenerationSnapshot, Fault> {
    Err(Fault::from(Cause::Corrupt))
}

// obligation: I-fuzz-4
#[test]
fn a_snapshot_the_store_wrote_decodes_to_what_it_was_and_encodes_back_to_the_same_bytes() {
    let snapshot = snapshot();
    let bytes = snapshot.encode();
    let layout = tables();
    let (_, last, width) = layout[4];
    assert_eq!(
        bytes.len(),
        last + 2 * width + 4,
        "the layout the test assumes"
    );
    let back = GenerationSnapshot::decode(&bytes).expect("a file the store wrote");
    assert_eq!(back, snapshot);
    assert_eq!(back.encode(), bytes, "decode then encode is the identity");
}

// obligation: I-fuzz-4
#[test]
fn a_table_out_of_key_order_is_corrupt_even_with_a_valid_checksum() {
    let bytes = snapshot().encode();
    for (name, start, width) in tables() {
        let mut swapped = bytes.clone();
        let (first, second) = (start..start + width, start + width..start + 2 * width);
        swapped[first.clone()].copy_from_slice(&bytes[second.clone()]);
        swapped[second].copy_from_slice(&bytes[first]);
        assert_ne!(swapped, bytes, "{name}: the two entries differ");
        assert_eq!(
            GenerationSnapshot::decode(&sealed(swapped)),
            corrupt(),
            "{name}: descending entries"
        );
    }
}

// obligation: I-fuzz-4
#[test]
fn a_table_that_repeats_a_key_is_corrupt_even_with_a_valid_checksum() {
    let bytes = snapshot().encode();
    for (name, start, width) in tables() {
        let mut repeated = bytes.clone();
        repeated.copy_within(start..start + width, start + width);
        assert_eq!(
            GenerationSnapshot::decode(&sealed(repeated)),
            corrupt(),
            "{name}: a repeated entry"
        );
    }
}
