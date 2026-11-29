//! Helpers of the erasure tests of Task 1.8: canary records, a walk over every file of a data directory (the simulated
//! disk's or a real directory) and the scan that looks for a canary raw and through the format-aware decoders of every
//! payload-bearing encoding (WAL frames, segment pages and their index, snapshot). Not every test uses everything.
#![allow(dead_code)]

use std::path::Path;

use sp_durablefs::DurableDisk;
use sp_model::{Fault, Id, Payload, Record, RouteSlot, Signal};
use sp_sim::{Disk, SimDisk};
use sp_storage::entry::decode_batch;
use sp_storage::scan::ColumnValues;
use sp_storage::segment::{self, Segment};
use sp_storage::sim_suite::SharedDisk;
use sp_storage::snapshot::GenerationSnapshot;
use sp_storage::wal::{HEADER_LEN, Kind, decode_header};

use crate::group_support::{ADMITTED, Tenant, ctx};
use crate::read_support::request_of;

/// A canary of data that is erased, one of data that stays and one of a payload that is only ever rejected.
pub const DEAD: &[u8] = b"CANARY-DEAD-5d1c9a7e";
pub const KEEP: &[u8] = b"CANARY-KEEP-8b42f0c3";
pub const REJ: &[u8] = b"CANARY-REJ-c3f09a61";

/// The tenant of the same organization with another project.
pub fn project_tenant(t: &Tenant, project: Id) -> Tenant {
    Tenant { project, ..*t }
}

/// A log record whose body and whose owner key both hold `marker` (the key is searched so that the routing hash puts
/// it in `slot`: the `n`-th of the keys that do), at `time_ns`.
pub fn marked(t: &Tenant, slot: RouteSlot, marker: &[u8], n: usize, time_ns: i64) -> Record {
    let mut seen = 0usize;
    for i in 0u64.. {
        let key = [marker, format!("-stream-{i}").as_bytes()].concat();
        if RouteSlot::owner(&t.org, &t.project, Signal::Log, &key) == slot {
            if seen == n {
                return Record {
                    kind: Signal::Log,
                    owner_key: key,
                    time_ns,
                    admitted_ns: ADMITTED,
                    retain_until_ns: ADMITTED + 7 * 24 * 3600 * 1_000_000_000,
                    payload: Payload::Body(
                        [
                            b"line ".as_slice(),
                            marker,
                            format!(" {n} at {time_ns}").as_bytes(),
                        ]
                        .concat(),
                    ),
                };
            }
            seen += 1;
        }
    }
    unreachable!("the routing hash reaches every slot")
}

/// The bodies of the log rows of the tenant's project in `[from, to)` that a scan returns now, oldest first.
pub fn read_bodies<X>(
    engine: &sp_storage::engine::Engine<X>,
    t: &Tenant,
    from: i64,
    to: i64,
) -> Result<Vec<Vec<u8>>, Fault>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut scan = engine.scan(
        &ctx(),
        &t.scope(),
        request_of(vec![t.project], Signal::Log, from, to),
    )?;
    let mut out = Vec::new();
    while let Some(page) = scan.next_page(&ctx())? {
        let ColumnValues::Bodies(bodies) = page.values() else {
            panic!("a log page holds bodies");
        };
        for i in 0..bodies.len() {
            out.push(bodies.get(i).expect("a body").to_vec());
        }
    }
    out.sort();
    Ok(out)
}

/// Every file under `dir` of the simulated disk, with its bytes.
pub fn sim_files(disk: &SharedDisk<SimDisk>, dir: &str) -> Vec<(String, Vec<u8>)> {
    disk.with(|d| {
        let mut out = Vec::new();
        walk_sim(d, Path::new(dir), &mut out);
        out
    })
}

fn walk_sim(d: &mut SimDisk, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    for name in Disk::list(d, dir).unwrap_or_default() {
        let path = dir.join(&name);
        let Ok(file) = d.open(&path) else { continue };
        let len = d.len(file).expect("a length") as usize;
        let mut bytes = vec![0u8; len];
        if len > 0 {
            d.read_exact_at(file, 0, &mut bytes).expect("a read");
        }
        DurableDisk::close(d, file);
        out.push((path.to_string_lossy().replace('\\', "/"), bytes));
    }
    for name in DurableDisk::list_other(d, dir).unwrap_or_default() {
        walk_sim(d, &dir.join(name), out);
    }
}

/// Every file under `dir` of a real file system, with its bytes.
pub fn fs_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if let Ok(bytes) = std::fs::read(&path) {
                out.push((path.to_string_lossy().replace('\\', "/"), bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|window| window == needle)
}

fn holds(record: &Record, needle: &[u8]) -> bool {
    contains(&record.owner_key, needle)
        || matches!(&record.payload, Payload::Body(body) if contains(body, needle))
}

/// What a scan for one needle found, raw and through the format-aware decoders.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The files whose raw bytes hold the needle.
    pub raw: Vec<String>,
    /// The records of WAL entry frames, decoded, that hold it.
    pub wal_records: usize,
    /// The rows of segment pages, decoded, that hold it, and the keys of the segments' index structures that do.
    pub segment_rows: usize,
    pub index_keys: usize,
    /// The snapshot files that decoded (the snapshot carries no payload: only identifiers, hashes and integers).
    pub snapshots: usize,
    /// The files no decoder of this scan knows and whose raw bytes hold the needle: metadata and frontier files.
    pub other_raw: Vec<String>,
}

impl Found {
    /// Whether the needle is nowhere: raw in no file, in no decoded record, row or index key.
    pub fn nowhere(&self) -> bool {
        self.raw.is_empty()
            && self.wal_records == 0
            && self.segment_rows == 0
            && self.index_keys == 0
    }
}

/// The records of the entry frames of a WAL segment file that hold `needle`. Frames start at multiples of the atomic
/// write unit, which is a multiple of 512 bytes; the header repeats the frame's own offset, which a payload cannot fake.
fn wal_records(bytes: &[u8], needle: &[u8]) -> usize {
    let mut hits = 0;
    let mut at = 0usize;
    while at + HEADER_LEN <= bytes.len() {
        if let Ok(header) = decode_header(&bytes[at..])
            && header.position.offset == at as u64
            && header.kind == Kind::Entry
        {
            let end = at + HEADER_LEN + header.length as usize;
            if end <= bytes.len()
                && let Ok(batch) = decode_batch(&bytes[at + HEADER_LEN..end])
            {
                hits += batch.records.iter().filter(|r| holds(r, needle)).count();
            }
        }
        at += 512;
    }
    hits
}

/// Looks for `needle` in every file: raw, and through the decoder of each file's format.
pub fn scan(files: &[(String, Vec<u8>)], needle: &[u8]) -> Found {
    let mut found = Found::default();
    for (path, bytes) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        let raw = contains(bytes, needle);
        if raw {
            found.raw.push(path.clone());
        }
        if name.starts_with("seg-") {
            found.wal_records += wal_records(bytes, needle);
        } else if name.ends_with(".seg") {
            if let Ok((_, rows)) = segment::decode(bytes) {
                found.segment_rows += rows.iter().filter(|r| holds(&r.record, needle)).count();
            }
            if let Ok(segment) = Segment::open(path, bytes) {
                found.index_keys += segment
                    .index
                    .iter()
                    .filter(|entry| contains(&entry.key, needle))
                    .count();
            }
        } else if name == sp_storage::snapshot::SNAPSHOT_FILE {
            if GenerationSnapshot::decode(bytes).is_ok() {
                found.snapshots += 1;
            }
        } else if raw {
            found.other_raw.push(path.clone());
        }
    }
    found
}
