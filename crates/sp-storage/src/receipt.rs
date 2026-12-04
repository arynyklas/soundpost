//! Receipts: what an applied batch is answered with, and how the dedup identity maps to the metadata store (ingestion
//! protocol v1, "Receipts" and "Fixed routing and atomic apply"; rulings R-7 and R-12).

use sp_model::{
    BatchHash, Cursor, Fault, Id, NormalizedBatch, RECEIPT_VERSION, Receipt, RouteSlot, SIGNALS,
};

use crate::meta;

/// What a source asks to look an original receipt up by (`POST /ingest/v1/receipts`; contract C03 `ReceiptRequest`):
/// the identity of the batch within the org of the caller's scope, and the hash of the original content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptRequest {
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub slot: RouteSlot,
    pub batch: Id,
    pub original_hash: BatchHash,
}

/// The dedup identity of a batch: org, project, source, producer, route slot and batch ID.
pub fn identity(batch: &NormalizedBatch) -> Result<meta::ReceiptKey, Fault> {
    meta::ReceiptKey::new(
        batch.org,
        batch.project,
        batch.source,
        batch.producer,
        u8::try_from(batch.slot.get()).unwrap_or(u8::MAX),
        batch.batch,
    )
}

/// The dedup identity a lookup names.
pub fn identity_of(org: Id, request: &ReceiptRequest) -> Result<meta::ReceiptKey, Fault> {
    meta::ReceiptKey::new(
        org,
        request.project,
        request.source,
        request.producer,
        u8::try_from(request.slot.get()).unwrap_or(u8::MAX),
        request.batch,
    )
}

/// The receipt of `batch` applied at `cursor`: the per-kind deadlines are the minimum of the records' `retain_until_ns`
/// of each kind (`0` for a kind the batch holds no record of), `retain_until_ns` is the minimum of those deadlines,
/// and `dedup_until_ns` is the batch's own.
pub fn build(batch: &NormalizedBatch, cursor: Cursor) -> Receipt {
    let mut deadlines = [0u64; SIGNALS];
    let mut seen = [false; SIGNALS];
    for record in &batch.records {
        let at = usize::from(record.kind.code());
        deadlines[at] = if seen[at] {
            deadlines[at].min(record.retain_until_ns)
        } else {
            record.retain_until_ns
        };
        seen[at] = true;
    }
    let retain_until_ns = deadlines
        .iter()
        .zip(seen)
        .filter(|(_, seen)| *seen)
        .map(|(deadline, _)| *deadline)
        .min()
        .unwrap_or(0);
    Receipt {
        version: RECEIPT_VERSION,
        batch_id: batch.batch,
        hash: batch.hash,
        cursor,
        retain_until_ns,
        signal_deadlines: deadlines,
        dedup_until_ns: batch.dedup_until_ns,
    }
}

/// The metadata row of a receipt (the batch ID is in the key).
pub fn to_stored(receipt: &Receipt) -> meta::Receipt {
    meta::Receipt {
        hash: *receipt.hash.as_bytes(),
        cursor: receipt.cursor,
        retain_until_ns: receipt.retain_until_ns,
        signal_deadlines: receipt.signal_deadlines,
        dedup_until_ns: receipt.dedup_until_ns,
    }
}

/// The public receipt of a stored one.
pub fn from_stored(batch_id: Id, stored: &meta::Receipt) -> Receipt {
    Receipt {
        version: RECEIPT_VERSION,
        batch_id,
        hash: BatchHash::from_stored(stored.hash),
        cursor: stored.cursor,
        retain_until_ns: stored.retain_until_ns,
        signal_deadlines: stored.signal_deadlines,
        dedup_until_ns: stored.dedup_until_ns,
    }
}

/// Whether a receipt is still the answer for its identity at `now_ns`: it lives exactly until its `dedup_until_ns`
/// (controller ruling R-7), whatever happened to its data.
pub fn is_live(dedup_until_ns: u64, now_ns: u64) -> bool {
    now_ns < dedup_until_ns
}

/// The fence of a receipt lookup, run after the receipt was read (a lookup is fenced like a release): the answer goes
/// out only when the domain still serves, the published deny epoch does not deny the project now, and the published
/// view covers the cursor of the receipt (`view_cut >= receipt_index`; otherwise the receipt is not yet visible and the
/// caller reads again: `stale`).
pub fn fence_lookup(
    gate: Result<(), Fault>,
    denied: bool,
    receipt_index: u64,
    view_cut: u64,
) -> Result<(), Fault> {
    gate?;
    if denied {
        return Err(Fault::from(sp_model::Cause::Forbidden));
    }
    if receipt_index > view_cut {
        return Err(Fault::from(sp_model::Cause::ReadBehind));
    }
    Ok(())
}
