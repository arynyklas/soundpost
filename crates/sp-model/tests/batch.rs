//! Regression tests for `NormalizedBatch::check` bounds (Package 1 / M-9).

use sp_model::{
    Id, InvalidReason, MAX_BODY, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot,
    Signal, hash_canonical,
};

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn log_record_for(
    org: &Id,
    project: &Id,
    slot: RouteSlot,
    stream: usize,
    body_len: usize,
) -> Record {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = format!("stream-{i}").into_bytes();
        if RouteSlot::owner(org, project, Signal::Log, &key) == slot {
            if seen == stream {
                return Record {
                    kind: Signal::Log,
                    owner_key: key,
                    time_ns: 1_700_000_000_000_000_000 + stream as i64,
                    admitted_ns: 1_700_000_000_000_000_000,
                    retain_until_ns: 1_700_000_000_000_000_000 + 86_400_000_000_000,
                    payload: Payload::Body(vec![b'x'; body_len]),
                };
            }
            seen += 1;
        }
    }
    unreachable!()
}

#[test]
fn normalized_batch_check_rejects_oversized_aggregate_payload() {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let slot = RouteSlot::new(7).expect("slot");
    // 20 records * 256 KiB = 5 MiB, well above the 4 MiB decompressed batch limit.
    let records: Vec<Record> = (0..20)
        .map(|i| log_record_for(&org, &project, slot, i, MAX_BODY))
        .collect();
    let consumption = QuotaConsumption::for_records(id(6), &records);
    let batch = NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot,
        batch: id(5),
        hash: hash_canonical(b"{\"batch\":1}").expect("hash"),
        policy_epoch: 1,
        policy_hash: [0u8; 32],
        source_class: 1,
        consumption,
        admitted_ns: 1_700_000_000_000_000_000,
        dedup_until_ns: 1_700_000_000_000_000_000 + 86_400_000_000_000,
        records,
    };
    assert_eq!(batch.check(), Err(InvalidReason::Batch));
}
