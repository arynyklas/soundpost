//! The payload of a WAL entry: one normalized batch, in the order-stable binary form the group's WAL carries (decision
//! D110: a batch's bytes live in the WAL, once per storing voter).
//!
//! Format version 1, all integers little-endian:
//!
//! ```text
//!  0  4  magic "SPBE"
//!  4  2  version, 1
//!  6  2  route slot (below 64)
//!  8  16 org   24 16 project   40 16 source   56 16 producer   72 16 batch
//! 88  32 canonical hash of the received input
//!120   8 policy epoch          128 32 policy hash        160 1 source class
//!161  16 quota-reservation token (opaque)
//!177   8 admission time        185  8 dedup deadline     193 4 number of records
//! 197 .. records, each: kind (1), owner key length (4) and the key, time (8, signed), admission time (8),
//!        retention deadline (8), payload tag (1: float bits, 2: counter, 3: body) and the payload
//!        (8 bytes, 8 bytes, or a 4-byte length and the bytes)
//! ```
//!
//! A decode checks the structure only (lengths against the bytes left, known tags, nonzero IDs, a slot below 64, no
//! trailing byte); the semantic checks (routing, payload against kind) are [`sp_model::NormalizedBatch::validate`],
//! which the apply runs again.

use sp_model::{
    BatchHash, Cause, Fault, Id, MAX_RECORDS, NormalizedBatch, Payload, QuotaToken, Record,
    RouteSlot, Signal, Value,
};

const MAGIC: [u8; 4] = *b"SPBE";
const VERSION: u16 = 1;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// A growing buffer with the fixed-width writers the formats of this crate use.
#[derive(Default)]
pub(crate) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    pub fn id(&mut self, v: &Id) {
        self.0.extend_from_slice(v.as_bytes());
    }
}

/// A cursor over bytes with the matching bounded readers: a read past the end is `corrupt`.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn raw(&mut self, n: usize) -> Result<&'a [u8], Fault> {
        if n > self.left() {
            return Err(corrupt());
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Fault> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.raw(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, Fault> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Fault> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, Fault> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, Fault> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn i64(&mut self) -> Result<i64, Fault> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    pub fn id(&mut self) -> Result<Id, Fault> {
        Id::from_bytes(self.array()?).map_err(|_| corrupt())
    }
}

const TAG_FLOAT: u8 = 1;
const TAG_COUNT: u8 = 2;
const TAG_BODY: u8 = 3;

/// A record's fields, in the order both the entry and the segment rows carry them.
pub(crate) fn write_record(w: &mut Writer, record: &Record) {
    w.u8(record.kind.code());
    // A record is bounded (`MAX_OWNER_KEY`, `MAX_BODY`) before it is encoded; a longer one saturates and is refused on
    // decode.
    w.u32(u32::try_from(record.owner_key.len()).unwrap_or(u32::MAX));
    w.raw(&record.owner_key);
    w.i64(record.time_ns);
    w.u64(record.admitted_ns);
    w.u64(record.retain_until_ns);
    match &record.payload {
        Payload::Sample(Value::Float { bits }) => {
            w.u8(TAG_FLOAT);
            w.u64(*bits);
        }
        Payload::Sample(Value::Count(n)) => {
            w.u8(TAG_COUNT);
            w.u64(*n);
        }
        Payload::Body(body) => {
            w.u8(TAG_BODY);
            w.u32(u32::try_from(body.len()).unwrap_or(u32::MAX));
            w.raw(body);
        }
    }
}

pub(crate) fn read_record(r: &mut Reader<'_>) -> Result<Record, Fault> {
    let kind = Signal::from_code(r.u8()?).ok_or_else(corrupt)?;
    let key_len = r.u32()? as usize;
    let owner_key = r.raw(key_len)?.to_vec();
    let time_ns = r.i64()?;
    let admitted_ns = r.u64()?;
    let retain_until_ns = r.u64()?;
    let payload = match r.u8()? {
        TAG_FLOAT => Payload::Sample(Value::Float { bits: r.u64()? }),
        TAG_COUNT => Payload::Sample(Value::Count(r.u64()?)),
        TAG_BODY => {
            let len = r.u32()? as usize;
            Payload::Body(r.raw(len)?.to_vec())
        }
        _ => return Err(corrupt()),
    };
    Ok(Record {
        kind,
        owner_key,
        time_ns,
        admitted_ns,
        retain_until_ns,
        payload,
    })
}

/// The bytes of `batch` as a WAL entry payload (format version 1).
pub fn encode_batch(batch: &NormalizedBatch) -> Vec<u8> {
    let mut w = Writer::default();
    w.raw(&MAGIC);
    w.u16(VERSION);
    w.u16(batch.slot.get());
    w.id(&batch.org);
    w.id(&batch.project);
    w.id(&batch.source);
    w.id(&batch.producer);
    w.id(&batch.batch);
    w.raw(batch.hash.as_bytes());
    w.u64(batch.policy_epoch);
    w.raw(&batch.policy_hash);
    w.u8(batch.source_class);
    w.raw(&batch.quota_token.0);
    w.u64(batch.admitted_ns);
    w.u64(batch.dedup_until_ns);
    w.u32(u32::try_from(batch.records.len()).unwrap_or(u32::MAX));
    for record in &batch.records {
        write_record(&mut w, record);
    }
    w.0
}

/// The batch an entry payload holds. Refuses (as `corrupt`) bytes that are not exactly one batch of this format.
pub fn decode_batch(bytes: &[u8]) -> Result<NormalizedBatch, Fault> {
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != MAGIC || r.u16()? != VERSION {
        return Err(corrupt());
    }
    let slot = RouteSlot::new(r.u16()?).map_err(|_| corrupt())?;
    let org = r.id()?;
    let project = r.id()?;
    let source = r.id()?;
    let producer = r.id()?;
    let batch = r.id()?;
    let hash = BatchHash::from_stored(r.array()?);
    let policy_epoch = r.u64()?;
    let policy_hash = r.array()?;
    let source_class = r.u8()?;
    let quota_token = QuotaToken(r.array()?);
    let admitted_ns = r.u64()?;
    let dedup_until_ns = r.u64()?;
    let count = r.u32()? as usize;
    if count > MAX_RECORDS {
        return Err(corrupt());
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(read_record(&mut r)?);
    }
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot,
        batch,
        hash,
        policy_epoch,
        policy_hash,
        source_class,
        quota_token,
        admitted_ns,
        dedup_until_ns,
        records,
    })
}
