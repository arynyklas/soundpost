//! Sealed segments (design section 7.3): the immutable files a cut writes into a new generation, one per project, kind,
//! day, source class and policy revision, holding the records of the commands since the last cut.
//!
//! A segment file is a 128-byte header followed by rows, each `{length, crc32c, body}` (little-endian):
//!
//! ```text
//!   0  4  magic "SPSG"
//!   4  4  format version, 1
//!   8 16  org            24 16  project           (every key and name of a segment begins with these two)
//!  40  1  kind code      41  1  source class      42  1  encoding (1: rows v1)     43  5  zero
//!  48  8  policy revision (epoch)
//!  56  8  least time     64  8  greatest time     (signed nanoseconds)
//!  72  8  row count      80  8  first entry index 88  8  last entry index
//!  96  4  CRC-32C of every row byte after the header     100  4  zero
//! 104  4  CRC-32C of header bytes 0..104                 108 20  zero
//! ```
//!
//! A row's body is the entry index (8), the batch ID (16), the record's ordinal in its batch (2) and the record in the
//! form of [`crate::entry`]. Every byte of a file is covered: by a checksum, by a check that it is zero, or by a length
//! the rows must add up to, so a flipped byte, a truncation or an extension never decodes. Every key the store builds
//! for a segment begins with the org and the project ([`index_key`]).

use std::sync::Arc;

use sp_model::{Cause, Fault, Id, Payload, Record, Signal, Value};

use crate::codec::{
    DEFAULT_PAGE_ROWS, PageCompression, decode_page, decode_page_header, encode_page,
};
use crate::entry::{Reader, Writer, read_record, write_record};
use crate::wal::frame::crc32c;

/// The format version of a segment file.
pub const SEGMENT_VERSION: u32 = 1;

/// The encoding of the rows (version 1: one row per record, fields in a fixed order).
pub const ENCODING_ROWS_V1: u8 = 1;

/// Typed sealed pages (`SPPG` v1): dictionary-coded safe strings, delta/bit-packed timestamps &
/// counters, exact float bits, lossless native histograms, without zstd compression.
pub const ENCODING_PAGES_V1: u8 = 2;

/// Typed sealed pages (`SPPG` v1) with optional RFC 8878 zstd compression after type encoding.
pub const ENCODING_PAGES_ZSTD_V1: u8 = 3;

/// Encoding selection when building a sealed segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentEncoding {
    /// Legacy Phase 1 row-by-row framing (`ENCODING_ROWS_V1`).
    RowsV1,
    /// Typed sealed pages (`ENCODING_PAGES_V1`), without zstd compression.
    PagesV1 { page_rows: usize },
    /// Typed sealed pages (`ENCODING_PAGES_ZSTD_V1`), with optional RFC 8878 zstd compression.
    PagesZstdV1 { page_rows: usize },
}

impl SegmentEncoding {
    /// Default typed sealed page encoding with optional zstd (used by compaction).
    pub const fn default_pages_zstd() -> SegmentEncoding {
        SegmentEncoding::PagesZstdV1 {
            page_rows: DEFAULT_PAGE_ROWS,
        }
    }

    /// Default typed sealed page encoding without zstd.
    pub const fn default_pages() -> SegmentEncoding {
        SegmentEncoding::PagesV1 {
            page_rows: DEFAULT_PAGE_ROWS,
        }
    }

    /// Wire encoding code stored at header byte 42.
    pub const fn code(self) -> u8 {
        match self {
            SegmentEncoding::RowsV1 => ENCODING_ROWS_V1,
            SegmentEncoding::PagesV1 { .. } => ENCODING_PAGES_V1,
            SegmentEncoding::PagesZstdV1 { .. } => ENCODING_PAGES_ZSTD_V1,
        }
    }

    /// Reconstructs a default [`SegmentEncoding`] from a segment header's encoding code.
    pub const fn from_code(code: u8) -> Option<SegmentEncoding> {
        match code {
            ENCODING_ROWS_V1 => Some(SegmentEncoding::RowsV1),
            ENCODING_PAGES_V1 => Some(SegmentEncoding::default_pages()),
            ENCODING_PAGES_ZSTD_V1 => Some(SegmentEncoding::default_pages_zstd()),
            _ => None,
        }
    }
}

/// Whether a segment header encoding uses typed sealed pages (`SPPG` v1).
pub const fn is_paged_encoding(encoding: u8) -> bool {
    encoding == ENCODING_PAGES_V1 || encoding == ENCODING_PAGES_ZSTD_V1
}

/// The length of the header.
pub const HEADER_LEN: usize = 128;

const MAGIC: [u8; 4] = *b"SPSG";

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// What one segment holds: the grouping key of a cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SegmentKey {
    pub org: Id,
    pub project: Id,
    pub kind: Signal,
    pub source_class: u8,
    pub policy_epoch: u64,
    /// The day of the records' time (days since the Unix epoch, UTC).
    pub day: i64,
}

/// The parsed header of a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentHeader {
    pub version: u32,
    pub org: Id,
    pub project: Id,
    pub kind: Signal,
    pub source_class: u8,
    pub encoding: u8,
    pub policy_epoch: u64,
    pub min_time_ns: i64,
    pub max_time_ns: i64,
    pub rows: u64,
    pub first_index: u64,
    pub last_index: u64,
}

/// One row of a segment: a record with the entry it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegRow {
    pub index: u64,
    pub batch: Id,
    /// The source of the batch the row came from: part of the row, so that a read of a restricted-raw row knows whose it
    /// is (ruling R-28).
    pub source: Id,
    pub record_no: u16,
    pub record: Record,
}

/// The day of a time in nanoseconds since the epoch (flooring, so a time before the epoch has a negative day).
pub fn day_of(time_ns: i64) -> i64 {
    time_ns.div_euclid(86_400_000_000_000)
}

/// The name of the file of a segment in its generation directory; it begins with the org and the project.
pub fn file_name(key: &SegmentKey, ordinal: u32) -> String {
    format!(
        "{}{}-{}-d{}-c{}-p{}-{}.seg",
        key.org,
        key.project,
        key.kind.as_str(),
        key.day,
        key.source_class,
        key.policy_epoch,
        ordinal
    )
}

fn row_bytes(row: &SegRow) -> Vec<u8> {
    let mut body = Writer::default();
    body.u64(row.index);
    body.id(&row.batch);
    body.id(&row.source);
    body.u16(row.record_no);
    write_record(&mut body, &row.record);
    let mut out = Writer::default();
    out.u32(u32::try_from(body.0.len()).unwrap_or(u32::MAX));
    out.u32(crc32c(&body.0));
    out.raw(&body.0);
    out.0
}

/// The bytes of a segment holding `rows` (all of `key`), in the order given, in [`ENCODING_ROWS_V1`].
pub fn encode(key: &SegmentKey, rows: &[SegRow]) -> Vec<u8> {
    encode_with_encoding(key, rows, SegmentEncoding::RowsV1)
        .expect("rows v1 encoding of validated rows is infallible")
}

/// Target uncompressed byte budget per sealed page (4 MiB, safely below the 16 MiB decoded page
/// ceiling so segments with many large log/replay/profile/histogram records split cleanly into
/// multiple pages without ever hitting `Cause::TooLarge`).
pub const DEFAULT_PAGE_BYTES: usize = 4 * 1024 * 1024;

fn estimated_row_bytes(row: &SegRow) -> usize {
    let payload = match &row.record.payload {
        Payload::Sample(Value::Float { .. } | Value::Count(_)) => 8,
        Payload::Sample(Value::Histogram(h)) => h.encoded_len(),
        Payload::Body(b) => b.len(),
    };
    64usize
        .saturating_add(row.record.owner_key.len())
        .saturating_add(payload)
}

fn append_pages_bounded(
    body: &mut Vec<u8>,
    kind: Signal,
    rows: &[SegRow],
    max_rows: usize,
    compression: PageCompression,
) -> Result<(), Fault> {
    let mut start = 0usize;
    while start < rows.len() {
        let mut end = start;
        let mut est = 0usize;
        while end < rows.len() && end - start < max_rows {
            let row_est = estimated_row_bytes(&rows[end]);
            if end > start && est.saturating_add(row_est) > DEFAULT_PAGE_BYTES {
                break;
            }
            est = est.saturating_add(row_est);
            end += 1;
        }
        // Fallback deterministic halving if column/envelope overhead ever exceeds MAX_DECODED_PAGE_BYTES.
        let mut try_end = end;
        loop {
            match encode_page(kind, &rows[start..try_end], compression) {
                Ok(page) => {
                    body.extend_from_slice(&page);
                    start = try_end;
                    break;
                }
                Err(fault) if fault.code() == sp_model::Code::TooLarge && try_end - start > 1 => {
                    try_end = start + (try_end - start) / 2;
                }
                Err(fault) => return Err(fault),
            }
        }
    }
    Ok(())
}

/// The bytes of a segment holding `rows` (all of `key`), in the order given, using `encoding`
/// (`RowsV1`, `PagesV1`, or `PagesZstdV1`).
pub fn encode_with_encoding(
    key: &SegmentKey,
    rows: &[SegRow],
    encoding: SegmentEncoding,
) -> Result<Vec<u8>, Fault> {
    let mut body = Vec::new();
    match encoding {
        SegmentEncoding::RowsV1 => {
            for row in rows {
                body.extend_from_slice(&row_bytes(row));
            }
        }
        SegmentEncoding::PagesV1 { page_rows } | SegmentEncoding::PagesZstdV1 { page_rows } => {
            let chunk_size = page_rows.clamp(1, crate::codec::MAX_PAGE_ROWS);
            let compression = match encoding {
                SegmentEncoding::PagesV1 { .. } => PageCompression::None,
                SegmentEncoding::PagesZstdV1 { .. } => PageCompression::ZstdIfSmaller,
                SegmentEncoding::RowsV1 => unreachable!(),
            };
            append_pages_bounded(&mut body, key.kind, rows, chunk_size, compression)?;
        }
    }
    let (mut min_time, mut max_time) = (i64::MAX, i64::MIN);
    let (mut first, mut last) = if rows.is_empty() {
        (0u64, 0u64)
    } else {
        (u64::MAX, 0u64)
    };
    for row in rows {
        min_time = min_time.min(row.record.time_ns);
        max_time = max_time.max(row.record.time_ns);
        first = first.min(row.index);
        last = last.max(row.index);
    }
    let mut h = Writer::default();
    h.raw(&MAGIC);
    h.u32(SEGMENT_VERSION);
    h.id(&key.org);
    h.id(&key.project);
    h.u8(key.kind.code());
    h.u8(key.source_class);
    h.u8(encoding.code());
    h.raw(&[0u8; 5]);
    h.u64(key.policy_epoch);
    h.i64(min_time);
    h.i64(max_time);
    h.u64(rows.len() as u64);
    h.u64(first);
    h.u64(last);
    h.u32(crc32c(&body));
    h.u32(0);
    let header_crc = crc32c(&h.0);
    h.u32(header_crc);
    h.raw(&[0u8; 20]);
    debug_assert_eq!(h.0.len(), HEADER_LEN);
    let mut out = h.0;
    out.extend_from_slice(&body);
    Ok(out)
}

fn parse_header(bytes: &[u8]) -> Result<(SegmentHeader, u32), Fault> {
    if bytes.len() < HEADER_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(&bytes[..HEADER_LEN]);
    if r.array::<4>()? != MAGIC {
        return Err(corrupt());
    }
    let version = r.u32()?;
    if version != SEGMENT_VERSION {
        return Err(corrupt());
    }
    let org = r.id()?;
    let project = r.id()?;
    let kind = Signal::from_code(r.u8()?).ok_or_else(corrupt)?;
    let source_class = r.u8()?;
    let encoding = r.u8()?;
    if SegmentEncoding::from_code(encoding).is_none() || r.array::<5>()? != [0u8; 5] {
        return Err(corrupt());
    }
    let policy_epoch = r.u64()?;
    let min_time_ns = r.i64()?;
    let max_time_ns = r.i64()?;
    let rows = r.u64()?;
    let first_index = r.u64()?;
    let last_index = r.u64()?;
    let rows_crc = r.u32()?;
    if r.u32()? != 0 {
        return Err(corrupt());
    }
    let header_crc = r.u32()?;
    if header_crc != crc32c(&bytes[..104]) || r.array::<20>()? != [0u8; 20] {
        return Err(corrupt());
    }
    Ok((
        SegmentHeader {
            version,
            org,
            project,
            kind,
            source_class,
            encoding,
            policy_epoch,
            min_time_ns,
            max_time_ns,
            rows,
            first_index,
            last_index,
        },
        rows_crc,
    ))
}

/// One row from its bytes (`{length, crc32c, body}`), verified; the row must be exactly `bytes`.
pub fn decode_row(bytes: &[u8]) -> Result<SegRow, Fault> {
    let mut r = Reader::new(bytes);
    let len = r.u32()? as usize;
    let crc = r.u32()?;
    let body = r.raw(len)?;
    if r.left() != 0 || crc32c(body) != crc {
        return Err(corrupt());
    }
    let mut b = Reader::new(body);
    let index = b.u64()?;
    let batch = b.id()?;
    let source = b.id()?;
    let record_no = b.u16()?;
    let record = read_record(&mut b)?;
    if b.left() != 0 {
        return Err(corrupt());
    }
    Ok(SegRow {
        index,
        batch,
        source,
        record_no,
        record,
    })
}

/// Walks the rows after the header (supporting `RowsV1`, `PagesV1`, and `PagesZstdV1`), calling
/// `visit` with each row's `(header, block_offset, block_len, row_in_page, row)` and checking the
/// header against what the decoded rows say.
fn walk(
    bytes: &[u8],
    mut visit: impl FnMut(&SegmentHeader, u64, u32, u32, SegRow) -> Result<(), Fault>,
) -> Result<SegmentHeader, Fault> {
    let (header, rows_crc) = parse_header(bytes)?;
    let body = &bytes[HEADER_LEN..];
    if crc32c(body) != rows_crc {
        return Err(corrupt());
    }
    let mut at = 0usize;
    let mut count = 0u64;
    let (mut min_time, mut max_time) = (i64::MAX, i64::MIN);
    let (mut first, mut last) = (u64::MAX, 0u64);
    match header.encoding {
        ENCODING_ROWS_V1 => {
            while at < body.len() {
                let mut r = Reader::new(&body[at..]);
                let len = r.u32()? as usize;
                let total = len.checked_add(8).ok_or_else(corrupt)?;
                if total > body.len() - at {
                    return Err(corrupt());
                }
                let row = decode_row(&body[at..at + total])?;
                first = first.min(row.index);
                last = last.max(row.index);
                min_time = min_time.min(row.record.time_ns);
                max_time = max_time.max(row.record.time_ns);
                let off = (HEADER_LEN + at) as u64;
                visit(
                    &header,
                    off,
                    u32::try_from(total).map_err(|_| corrupt())?,
                    0,
                    row,
                )?;
                at += total;
                count += 1;
            }
        }
        ENCODING_PAGES_V1 | ENCODING_PAGES_ZSTD_V1 => {
            while at < body.len() {
                let ph = decode_page_header(&body[at..])?;
                if ph.kind != header.kind {
                    return Err(corrupt());
                }
                if header.encoding == ENCODING_PAGES_V1 && ph.compressed {
                    return Err(corrupt());
                }
                let total = ph.total_len().ok_or_else(corrupt)?;
                if total > body.len() - at {
                    return Err(corrupt());
                }
                let (_, page_rows) = decode_page(&body[at..at + total])?;
                let off = (HEADER_LEN + at) as u64;
                let page_len = u32::try_from(total).map_err(|_| corrupt())?;
                for (row_in_page, row) in page_rows.into_iter().enumerate() {
                    first = first.min(row.index);
                    last = last.max(row.index);
                    min_time = min_time.min(row.record.time_ns);
                    max_time = max_time.max(row.record.time_ns);
                    visit(&header, off, page_len, row_in_page as u32, row)?;
                    count += 1;
                }
                at += total;
            }
        }
        _ => return Err(corrupt()),
    }
    if count == 0 {
        first = 0;
        last = 0;
    }
    let consistent = header.rows == count
        && header.first_index == first
        && header.last_index == last
        && (count == 0 || (header.min_time_ns == min_time && header.max_time_ns == max_time));
    if !consistent {
        return Err(corrupt());
    }
    Ok(header)
}

/// The header and the rows of a segment file; every checksum is verified and the whole file must be used.
pub fn decode(bytes: &[u8]) -> Result<(SegmentHeader, Vec<SegRow>), Fault> {
    let mut out = Vec::new();
    let header = walk(bytes, |_, _, _, _, row| {
        out.push(row);
        Ok(())
    })?;
    Ok((header, out))
}

/// The key of a record in a segment's index: org, project, kind, owner key and time, in that order, so that it begins
/// with the authorized org and project.
pub fn index_key(org: &Id, project: &Id, kind: Signal, owner_key: &[u8], time_ns: i64) -> Vec<u8> {
    let mut key = Vec::with_capacity(33 + owner_key.len() + 8);
    key.extend_from_slice(org.as_bytes());
    key.extend_from_slice(project.as_bytes());
    key.push(kind.code());
    key.extend_from_slice(owner_key);
    key.extend_from_slice(&time_ns.to_be_bytes());
    key
}

/// Where a row lies in its segment file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub key: Vec<u8>,
    pub index: u64,
    pub batch: Id,
    /// The source of the batch the row came from (what a restricted-raw reader grant is judged against).
    pub source: Id,
    pub record_no: u16,
    /// For `ENCODING_ROWS_V1`: offset and length of the row `{length, crc32c, body}`.
    /// For `ENCODING_PAGES_V1` / `ENCODING_PAGES_ZSTD_V1`: offset and length of the enclosing `SPPG` page.
    pub offset: u64,
    pub len: u32,
    /// Ordinal of this row inside its `SPPG` page (`0` for `ENCODING_ROWS_V1`).
    pub row_in_page: u32,
}

/// A sealed segment as a reader holds it: its place and header, and the index of its rows. The rows themselves stay in
/// the file.
#[derive(Clone, Debug)]
pub struct Segment {
    pub path: String,
    pub header: SegmentHeader,
    pub index: Vec<IndexEntry>,
}

impl Segment {
    /// The segment of the file `path` whose bytes are `bytes` (the index is built from them).
    pub fn open(path: &str, bytes: &[u8]) -> Result<Segment, Fault> {
        Segment::open_with(path, bytes, |_, _| {})
    }

    /// Like [`Segment::open`], invoking `on_row` once per decoded row in the same single pass.
    pub fn open_with(
        path: &str,
        bytes: &[u8],
        mut on_row: impl FnMut(&SegmentHeader, &SegRow),
    ) -> Result<Segment, Fault> {
        let mut index = Vec::new();
        let header = walk(bytes, |header, offset, len, row_in_page, row| {
            on_row(header, &row);
            index.push(IndexEntry {
                key: index_key(
                    &header.org,
                    &header.project,
                    row.record.kind,
                    &row.record.owner_key,
                    row.record.time_ns,
                ),
                index: row.index,
                batch: row.batch,
                source: row.source,
                record_no: row.record_no,
                offset,
                len,
                row_in_page,
            });
            Ok(())
        })?;
        Ok(Segment {
            path: path.to_owned(),
            header,
            index,
        })
    }
}

/// The sealed segments of a generation, as one immutable set.
#[derive(Clone, Debug, Default)]
pub struct SegmentSet {
    pub segments: Vec<Arc<Segment>>,
}

impl SegmentSet {
    /// This set with `more` after its own segments; the old set is unchanged.
    #[must_use]
    pub fn with(&self, more: &[Arc<Segment>]) -> SegmentSet {
        let mut segments = self.segments.clone();
        segments.extend(more.iter().cloned());
        SegmentSet { segments }
    }

    /// This set with every segment whose path is in `removed` dropped and `added` appended;
    /// preserves any segments added concurrently by cuts while compaction ran.
    #[must_use]
    pub fn replace(
        &self,
        removed: &std::collections::BTreeSet<String>,
        added: &[Arc<Segment>],
    ) -> SegmentSet {
        let mut segments: Vec<Arc<Segment>> = self
            .segments
            .iter()
            .filter(|s| !removed.contains(&s.path))
            .cloned()
            .collect();
        segments.extend(added.iter().cloned());
        SegmentSet { segments }
    }
}
