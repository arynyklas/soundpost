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

/// Every file under `dir` of the simulated disk, with its bytes. The gate fails closed: a directory it cannot list, a
/// file it cannot open or read, and a walk that finds no file at all are failures, never skipped.
pub fn sim_files(disk: &SharedDisk<SimDisk>, dir: &str) -> Vec<(String, Vec<u8>)> {
    let out = disk.with(|d| {
        let mut out = Vec::new();
        walk_sim(d, Path::new(dir), &mut out);
        out
    });
    assert!(!out.is_empty(), "canary gate: no file under {dir}");
    out
}

fn walk_sim(d: &mut SimDisk, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let names = Disk::list(d, dir)
        .unwrap_or_else(|e| panic!("canary gate: cannot list {}: {e:?}", dir.display()));
    for name in names {
        let path = dir.join(&name);
        let file = d
            .open(&path)
            .unwrap_or_else(|e| panic!("canary gate: cannot open {}: {e:?}", path.display()));
        let len = d
            .len(file)
            .unwrap_or_else(|e| panic!("canary gate: no length of {}: {e:?}", path.display()))
            as usize;
        let mut bytes = vec![0u8; len];
        if len > 0 {
            d.read_exact_at(file, 0, &mut bytes)
                .unwrap_or_else(|e| panic!("canary gate: cannot read {}: {e:?}", path.display()));
        }
        DurableDisk::close(d, file);
        out.push((path.to_string_lossy().replace('\\', "/"), bytes));
    }
    let others = DurableDisk::list_other(d, dir)
        .unwrap_or_else(|e| panic!("canary gate: cannot list {}: {e:?}", dir.display()));
    for name in others {
        walk_sim(d, &dir.join(name), out);
    }
}

/// Every file under `dir` of a real file system, with its bytes; fails closed like [`sim_files`].
pub fn fs_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("canary gate: cannot read {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry
                .unwrap_or_else(|e| panic!("canary gate: bad entry in {}: {e}", dir.display()));
            let path = entry.path();
            let kind = entry
                .file_type()
                .unwrap_or_else(|e| panic!("canary gate: no type of {}: {e}", path.display()));
            if kind.is_dir() {
                walk(&path, out);
            } else {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|e| panic!("canary gate: cannot read {}: {e}", path.display()));
                out.push((path.to_string_lossy().replace('\\', "/"), bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    assert!(
        !out.is_empty(),
        "canary gate: no file under {}",
        dir.display()
    );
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
/// The gate fails closed: a block outside every frame that is not zero padding, a header that does not decode, a frame
/// that runs past the file and an entry that does not decode are failures, never skipped.
fn wal_records(path: &str, bytes: &[u8], needle: &[u8]) -> usize {
    let mut hits = 0;
    let mut at = 0usize;
    let mut covered = 0usize;
    while at < bytes.len() {
        let block = &bytes[at..(at + 512).min(bytes.len())];
        if at < covered || block.iter().all(|b| *b == 0) {
            at += 512;
            continue;
        }
        let header = decode_header(&bytes[at..]).unwrap_or_else(|e| {
            panic!("canary gate: undecodable WAL block at {at} of {path}: {e:?}")
        });
        assert_eq!(
            header.position.offset, at as u64,
            "canary gate: a WAL header at {at} of {path} names another offset"
        );
        let end = at + HEADER_LEN + header.length as usize;
        assert!(
            end <= bytes.len(),
            "canary gate: the WAL frame at {at} of {path} runs past the file"
        );
        if header.kind == Kind::Entry {
            let payload = &bytes[at + HEADER_LEN..end];
            // a deny fence (`SPDN`) or cancel fence (`SPCF`) carries identifiers only, no record; every other entry is a batch
            if !payload.starts_with(b"SPDN") && !payload.starts_with(b"SPCF") {
                let batch = decode_batch(payload).unwrap_or_else(|e| {
                    panic!("canary gate: undecodable WAL entry at {at} of {path}: {e:?}")
                });
                hits += batch.records.iter().filter(|r| holds(r, needle)).count();
            }
        }
        covered = end;
        at += 512;
    }
    hits
}

/// Looks for `needle` in every file: raw, and through the decoder of each file's format. A file whose decoder refuses it
/// fails the scan (the gate never skips what it cannot read).
pub fn scan(files: &[(String, Vec<u8>)], needle: &[u8]) -> Found {
    let mut found = Found::default();
    for (path, bytes) in files {
        let name = path.rsplit('/').next().unwrap_or(path);
        let raw = contains(bytes, needle);
        if raw {
            found.raw.push(path.clone());
        }
        if name.starts_with("seg-") {
            found.wal_records += wal_records(path, bytes, needle);
        } else if name.ends_with(".seg") {
            let (_, rows) = segment::decode(bytes)
                .unwrap_or_else(|e| panic!("canary gate: undecodable segment {path}: {e:?}"));
            found.segment_rows += rows.iter().filter(|r| holds(&r.record, needle)).count();
            let segment = Segment::open(path, bytes)
                .unwrap_or_else(|e| panic!("canary gate: undecodable segment index {path}: {e:?}"));
            found.index_keys += segment
                .index
                .iter()
                .filter(|entry| contains(&entry.key, needle))
                .count();
        } else if name == sp_storage::snapshot::SNAPSHOT_FILE {
            GenerationSnapshot::decode(bytes)
                .unwrap_or_else(|e| panic!("canary gate: undecodable snapshot {path}: {e:?}"));
            found.snapshots += 1;
        } else if is_opaque(path, name) {
            // opaque, raw-scanned: formats that hold no record payload by construction (the frontier is indices and a hard
            // state, a manifest names files and digests, the metadata database holds identifiers, hashes and integers,
            // the roots, pointers and marks name generations and identities, staged and temporary files are what a stage
            // or a creation has not finished)
            if raw {
                found.other_raw.push(path.clone());
            }
        } else {
            panic!("canary gate: no known format for {path}");
        }
    }
    found
}

/// The files of the store's formats that are scanned raw only (see [`scan`]): every file of a payload-bearing format has
/// a decoder, and a file of no known format fails the gate.
fn is_opaque(path: &str, name: &str) -> bool {
    name == "frontier"
        || name == "MANIFEST"
        || name.starts_with("meta.redb")
        || name.starts_with("root-")
        || name.starts_with("BURNED-")
        || matches!(
            name,
            "CURRENT" | "VERIFIED" | "LOCK" | "UNCERTAIN" | "DOMAIN" | "CREATED"
        )
        || path.contains("/staging/")
}
