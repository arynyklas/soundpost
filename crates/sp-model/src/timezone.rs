// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Deterministic pinned IANA timezone database (`O68-1`).
//!
//! Loads only the pinned Go 1.24.5 `zoneinfo.zip` embedded in the binary via
//! [`crate::timezone_data`]. Never consults `/usr/share/zoneinfo`, `/etc/localtime`,
//! `TZ`, `ZONEINFO`, or any host filesystem or environment variable.
//!
//! Shared by Phase 4 (PromQL/LogQL time formatting and parsing) and Phase 5
//! (`C07-5` job schedules with DST gaps/folds and `C08-3` recipient-zone 09:00 digests).

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::sync::OnceLock;

use flate2::Crc;
use flate2::read::DeflateDecoder;

use crate::sha256;
use crate::timezone_data::ZONEINFO_ZIP;

/// Expected lowercase hex SHA-256 of the pinned Go 1.24.5 `zoneinfo.zip`.
pub const DATASET_SHA256: &str = "58b3770b2c2216eaa856c18464dcac90bcb8547764e40ef660ef3b0f19cd43d0";

/// Upper bound on any single decompressed TZif file inside the archive (matches Go loader).
const MAX_ZONE_BYTES: usize = 64 * 1024;
/// Upper bound on an archive entry name length (matches Go loader).
const MAX_NAME_BYTES: usize = 256;
/// Seconds in one nominal solar day.
const SECS_PER_DAY: i64 = 86_400;

/// Errors returned by timezone loading, TZif parsing, or local-time resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimezoneError {
    /// The requested zone name is unknown, `"Local"`, or contains a disallowed path.
    UnknownZone(String),
    /// The embedded archive or a TZif payload is malformed or exceeds bounds.
    InvalidDataset(&'static str),
    /// The supplied calendar date or wall-clock time is out of range (e.g. Feb 30, hour 24).
    InvalidDateTime,
}

impl fmt::Display for TimezoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownZone(name) => write!(f, "unknown pinned timezone: {name}"),
            Self::InvalidDataset(msg) => write!(f, "invalid pinned timezone dataset: {msg}"),
            Self::InvalidDateTime => write!(f, "invalid calendar date or wall-clock time"),
        }
    }
}

impl std::error::Error for TimezoneError {}

/// Result of resolving a local wall-clock `(year, month, day, hour, min, sec)` in a [`Zone`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalResolution {
    /// The wall-clock instant maps to exactly one UTC timestamp.
    Unique(i64),
    /// The wall-clock instant occurs twice during a DST fall-back transition:
    /// `fold0` is the earlier UTC instant (before the clock moves back), and
    /// `fold1` is the later UTC instant (after the clock moves back).
    Ambiguous { fold0: i64, fold1: i64 },
    /// The wall-clock instant does not exist because of a DST spring-forward jump:
    /// `before_offset` is the UTC offset in seconds prior to the transition,
    /// `after_offset` is the UTC offset in seconds after the transition, and
    /// `next_valid_unix_secs` is the exact UTC instant at which the clock resumes.
    Gap {
        before_offset: i32,
        after_offset: i32,
        next_valid_unix_secs: i64,
    },
}

/// Computes the lowercase hex SHA-256 digest of the actually embedded `zoneinfo.zip` bytes.
pub fn dataset_digest() -> String {
    let bytes = sha256(ZONEINFO_ZIP);
    let mut out = String::with_capacity(64);
    for b in bytes {
        use fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Indexed, read-only view of the pinned `zoneinfo.zip` archive.
#[derive(Debug)]
pub struct ZoneDb {
    archive: &'static [u8],
    digest: String,
    entries: BTreeMap<String, ZipEntry>,
}

#[derive(Clone, Copy, Debug)]
struct ZipEntry {
    method: u16,
    crc32: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_header_offset: usize,
}

static GLOBAL_DB: OnceLock<Result<ZoneDb, TimezoneError>> = OnceLock::new();

impl ZoneDb {
    /// Returns the process-wide pinned [`ZoneDb`], parsed once from embedded bytes.
    pub fn global() -> &'static ZoneDb {
        GLOBAL_DB
            .get_or_init(|| ZoneDb::from_zip_bytes(ZONEINFO_ZIP))
            .as_ref()
            .expect("embedded pinned zoneinfo.zip must be valid")
    }

    /// Parses an immutable ZIP archive slice into a [`ZoneDb`].
    pub fn from_zip_bytes(archive: &'static [u8]) -> Result<ZoneDb, TimezoneError> {
        let digest = {
            let bytes = sha256(archive);
            let mut out = String::with_capacity(64);
            for b in bytes {
                use fmt::Write as _;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        };
        let entries = index_zip(archive)?;
        Ok(ZoneDb {
            archive,
            digest,
            entries,
        })
    }

    /// Lowercase hex SHA-256 of the embedded archive bytes.
    pub fn dataset_digest(&self) -> &str {
        &self.digest
    }

    /// Iterates over all canonical IANA zone names present in the pinned archive.
    pub fn zone_names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Number of IANA zone entries indexed in the archive.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the archive contains no zone entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Loads a named zone exclusively from the pinned archive.
    ///
    /// `""` and `"UTC"` return UTC. `"Local"`, relative paths, absolute paths, and unknown
    /// names always return `Err(TimezoneError::UnknownZone(..))`.
    pub fn load(&self, name: &str) -> Result<Zone, TimezoneError> {
        if name.is_empty() || name == "UTC" {
            return Ok(Zone::utc());
        }
        if name == "Local" || name.starts_with('/') || name.contains("..") {
            return Err(TimezoneError::UnknownZone(name.to_owned()));
        }
        let Some(&entry) = self.entries.get(name) else {
            return Err(TimezoneError::UnknownZone(name.to_owned()));
        };
        let raw = extract_zip_entry(self.archive, name, entry)?;
        Zone::from_tzif(name, &raw)
    }
}

/// A parsed IANA timezone (TZif v1/v2/v3 + optional POSIX TZ footer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    name: String,
    transitions: Vec<Transition>,
    types: Vec<LocalType>,
    initial_type: usize,
    posix_footer: Option<PosixTz>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Transition {
    when: i64,
    type_idx: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalType {
    offset: i32,
    is_dst: bool,
    abbrev: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixTz {
    std_abbrev: String,
    std_offset: i32,
    dst: Option<PosixDst>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PosixDst {
    abbrev: String,
    offset: i32,
    start: PosixRule,
    end: PosixRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PosixRule {
    date: PosixRuleDate,
    time_secs: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PosixRuleDate {
    /// `Mm.w.d`: month `1..=12`, week `1..=5` (`5` = last occurrence), weekday `0=Sun..=6=Sat`.
    MonthWeekDay { month: u8, week: u8, weekday: u8 },
    /// `Jn`: 1-based Julian day `1..=365`, excluding Feb 29.
    JulianNoLeap(u16),
    /// `n`: 0-based Julian day `0..=365`, including Feb 29 in leap years.
    JulianZeroBased(u16),
}

impl Zone {
    /// Constructs canonical UTC (`offset = 0`, `is_dst = false`, `abbrev = "UTC"`).
    pub fn utc() -> Zone {
        Zone {
            name: "UTC".to_owned(),
            transitions: Vec::new(),
            types: vec![LocalType {
                offset: 0,
                is_dst: false,
                abbrev: "UTC".to_owned(),
            }],
            initial_type: 0,
            posix_footer: None,
        }
    }

    /// Loads a timezone by IANA name from [`ZoneDb::global()`].
    pub fn load(name: &str) -> Result<Zone, TimezoneError> {
        ZoneDb::global().load(name)
    }

    /// Parses a raw TZif v1, v2, or v3 payload directly (no host I/O).
    pub fn from_tzif(name: &str, data: &[u8]) -> Result<Zone, TimezoneError> {
        parse_tzif(name, data)
    }

    /// Returns the canonical zone name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns `(utc_offset_secs, is_dst, abbrev)` at the given Unix timestamp (seconds since 1970-01-01T00:00:00Z).
    pub fn offset_at(&self, unix_secs: i64) -> (i32, bool, &str) {
        if self.transitions.is_empty() {
            if let Some(footer) = &self.posix_footer {
                return footer.offset_at(unix_secs);
            }
            let lt = &self.types[self.initial_type];
            return (lt.offset, lt.is_dst, lt.abbrev.as_str());
        }
        let idx = self.transitions.partition_point(|tr| tr.when <= unix_secs);
        if idx == 0 {
            let lt = &self.types[self.initial_type];
            return (lt.offset, lt.is_dst, lt.abbrev.as_str());
        }
        if idx == self.transitions.len()
            && let Some(footer) = &self.posix_footer
        {
            return footer.offset_at(unix_secs);
        }
        let lt = &self.types[self.transitions[idx - 1].type_idx];
        (lt.offset, lt.is_dst, lt.abbrev.as_str())
    }

    /// Resolves a local wall-clock `(year, month, day, hour, min, sec)` to a UTC timestamp,
    /// explicitly distinguishing unique instants, DST fall-back folds (`Ambiguous`), and
    /// DST spring-forward gaps (`Gap`).
    pub fn resolve_local(
        &self,
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        min: u8,
        sec: u8,
    ) -> Result<LocalResolution, TimezoneError> {
        let local_secs = validate_and_to_local_secs(year, month, day, hour, min, sec)?;

        // Bracket any realistic or valid TZif/POSIX offset (including 24h dateline skips).
        let max_abs_offset = self.max_abs_offset();
        let win_radius = (2 * SECS_PER_DAY).max(max_abs_offset.saturating_add(SECS_PER_DAY));
        let win_start = local_secs.saturating_sub(win_radius);
        let win_end = local_secs.saturating_add(win_radius);

        // Gather all exact transition points inside (win_start, win_end).
        let mut cuts = self.transitions_in_window(win_start, win_end, year);
        cuts.sort_unstable();
        cuts.dedup();

        // Build contiguous constant-offset intervals [a_i, a_{i+1}) partitioning [win_start, win_end).
        let mut bounds = Vec::with_capacity(cuts.len() + 2);
        bounds.push(win_start);
        for c in cuts {
            if c > win_start && c < win_end {
                bounds.push(c);
            }
        }
        bounds.push(win_end);

        let mut offsets = Vec::with_capacity(bounds.len() - 1);
        let mut matches = Vec::new();
        for pair in bounds.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            let (off, _, _) = self.offset_at(a);
            offsets.push(off);
            let candidate = i128::from(local_secs) - i128::from(off);
            if candidate >= i128::from(a)
                && candidate < i128::from(b)
                && let Ok(ts) = i64::try_from(candidate)
            {
                matches.push(ts);
            }
        }

        match matches.as_slice() {
            [u] => Ok(LocalResolution::Unique(*u)),
            [first, second, ..] => Ok(LocalResolution::Ambiguous {
                fold0: *first,
                fold1: *second,
            }),
            [] => {
                // Local wall clock fell inside a forward transition gap: find the transition boundary
                // `t = bounds[i + 1]` where `[t + off_before, t + off_after)` contains `local_secs`.
                let local_128 = i128::from(local_secs);
                for i in 0..offsets.len().saturating_sub(1) {
                    let t = bounds[i + 1];
                    let before_offset = offsets[i];
                    let after_offset = offsets[i + 1];
                    let gap_start_local = i128::from(t) + i128::from(before_offset);
                    let gap_end_local = i128::from(t) + i128::from(after_offset);
                    if local_128 >= gap_start_local && local_128 < gap_end_local {
                        return Ok(LocalResolution::Gap {
                            before_offset,
                            after_offset,
                            next_valid_unix_secs: t,
                        });
                    }
                }
                Err(TimezoneError::InvalidDataset(
                    "unable to bracket local gap transition",
                ))
            }
        }
    }

    fn max_abs_offset(&self) -> i64 {
        let mut max_off = 0i64;
        for lt in &self.types {
            max_off = max_off.max(i64::from(lt.offset).abs());
        }
        if let Some(footer) = &self.posix_footer {
            max_off = max_off.max(i64::from(footer.std_offset).abs());
            if let Some(dst) = &footer.dst {
                max_off = max_off.max(i64::from(dst.offset).abs());
            }
        }
        max_off
    }

    fn transitions_in_window(&self, win_start: i64, win_end: i64, approx_year: i32) -> Vec<i64> {
        let mut out = Vec::new();
        let lo = self.transitions.partition_point(|tr| tr.when <= win_start);
        for tr in &self.transitions[lo..] {
            if tr.when >= win_end {
                break;
            }
            out.push(tr.when);
        }
        if let Some(footer) = &self.posix_footer {
            let last_tzif = self.transitions.last().map(|tr| tr.when);
            // Only transitions strictly after the last TZif transition (or all if none) belong to the footer.
            for t in footer.transitions_around_year(i64::from(approx_year)) {
                if t > win_start && t < win_end && last_tzif.is_none_or(|last| t > last) {
                    out.push(t);
                }
            }
        }
        out
    }
}

// -------------------------------------------------------------------------------------------------
// ZIP reader (stored + raw deflate, pure zero-unsafe Rust)

const EOCD_SIG: u32 = 0x0605_4b50;
const CD_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, TimezoneError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or(TimezoneError::InvalidDataset("truncated zip u16"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, TimezoneError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(TimezoneError::InvalidDataset("truncated zip u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn index_zip(archive: &[u8]) -> Result<BTreeMap<String, ZipEntry>, TimezoneError> {
    if archive.len() < 22 {
        return Err(TimezoneError::InvalidDataset("zip too small"));
    }
    let min_eocd = archive.len().saturating_sub(22 + 65_535);
    let mut eocd_off = None;
    for pos in (min_eocd..=archive.len() - 22).rev() {
        if read_u32_le(archive, pos)? == EOCD_SIG {
            let comment_len = usize::from(read_u16_le(archive, pos + 20)?);
            if pos + 22 + comment_len == archive.len() {
                eocd_off = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_off.ok_or(TimezoneError::InvalidDataset("zip EOCD not found"))?;
    let disk_no = read_u16_le(archive, eocd + 4)?;
    let cd_disk = read_u16_le(archive, eocd + 6)?;
    let disk_entries = read_u16_le(archive, eocd + 8)?;
    let total_entries = read_u16_le(archive, eocd + 10)?;
    if disk_no != 0 || cd_disk != 0 || disk_entries != total_entries {
        return Err(TimezoneError::InvalidDataset("multi-disk zip unsupported"));
    }
    let cd_size_raw = read_u32_le(archive, eocd + 12)?;
    let cd_offset_raw = read_u32_le(archive, eocd + 16)?;
    if total_entries == u16::MAX || cd_size_raw == u32::MAX || cd_offset_raw == u32::MAX {
        return Err(TimezoneError::InvalidDataset("zip64 unsupported"));
    }
    let cd_size = usize::try_from(cd_size_raw)
        .map_err(|_| TimezoneError::InvalidDataset("cd size overflow"))?;
    let cd_offset = usize::try_from(cd_offset_raw)
        .map_err(|_| TimezoneError::InvalidDataset("cd offset overflow"))?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or(TimezoneError::InvalidDataset("cd out of bounds"))?;

    let mut entries = BTreeMap::new();
    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if pos.checked_add(46).is_none_or(|end| end > cd_end)
            || read_u32_le(archive, pos)? != CD_SIG
        {
            return Err(TimezoneError::InvalidDataset(
                "invalid zip central directory header",
            ));
        }
        let flags = read_u16_le(archive, pos + 8)?;
        if flags & 1 != 0 {
            return Err(TimezoneError::InvalidDataset(
                "encrypted zip entry unsupported",
            ));
        }
        let method = read_u16_le(archive, pos + 10)?;
        let crc32 = read_u32_le(archive, pos + 16)?;
        let comp_size_raw = read_u32_le(archive, pos + 20)?;
        let uncomp_size_raw = read_u32_le(archive, pos + 24)?;
        let name_len = usize::from(read_u16_le(archive, pos + 28)?);
        let extra_len = usize::from(read_u16_le(archive, pos + 30)?);
        let comment_len = usize::from(read_u16_le(archive, pos + 32)?);
        let local_header_offset_raw = read_u32_le(archive, pos + 42)?;
        if comp_size_raw == u32::MAX
            || uncomp_size_raw == u32::MAX
            || local_header_offset_raw == u32::MAX
        {
            return Err(TimezoneError::InvalidDataset("zip64 entry unsupported"));
        }
        let comp_size = usize::try_from(comp_size_raw)
            .map_err(|_| TimezoneError::InvalidDataset("comp size overflow"))?;
        let uncomp_size = usize::try_from(uncomp_size_raw)
            .map_err(|_| TimezoneError::InvalidDataset("uncomp size overflow"))?;
        let local_header_offset = usize::try_from(local_header_offset_raw)
            .map_err(|_| TimezoneError::InvalidDataset("local offset overflow"))?;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or(TimezoneError::InvalidDataset("cd entry exceeds bounds"))?;

        if name_len > MAX_NAME_BYTES || uncomp_size > MAX_ZONE_BYTES {
            return Err(TimezoneError::InvalidDataset(
                "zip entry exceeds size limit",
            ));
        }
        let name = std::str::from_utf8(&archive[name_start..name_end])
            .map_err(|_| TimezoneError::InvalidDataset("non-utf8 zip entry name"))?;
        if !name.ends_with('/') {
            if entries.contains_key(name) {
                return Err(TimezoneError::InvalidDataset("duplicate zip entry"));
            }
            entries.insert(
                name.to_owned(),
                ZipEntry {
                    method,
                    crc32,
                    comp_size,
                    uncomp_size,
                    local_header_offset,
                },
            );
        }
        pos = next_pos;
    }
    if pos != cd_end {
        return Err(TimezoneError::InvalidDataset(
            "trailing bytes in central directory",
        ));
    }
    Ok(entries)
}

fn extract_zip_entry(
    archive: &[u8],
    expected_name: &str,
    entry: ZipEntry,
) -> Result<Vec<u8>, TimezoneError> {
    let lfh = entry.local_header_offset;
    let lfh_hdr_end = lfh
        .checked_add(30)
        .filter(|&end| end <= archive.len())
        .ok_or(TimezoneError::InvalidDataset("invalid local file header"))?;
    if read_u32_le(archive, lfh)? != LFH_SIG {
        return Err(TimezoneError::InvalidDataset("invalid local file header"));
    }
    let lfh_flags = read_u16_le(archive, lfh + 6)?;
    if lfh_flags & 1 != 0 {
        return Err(TimezoneError::InvalidDataset(
            "encrypted zip entry unsupported",
        ));
    }
    let lfh_method = read_u16_le(archive, lfh + 8)?;
    if lfh_method != entry.method {
        return Err(TimezoneError::InvalidDataset(
            "zip local/central method mismatch",
        ));
    }
    let name_len = usize::from(read_u16_le(archive, lfh + 26)?);
    let extra_len = usize::from(read_u16_le(archive, lfh + 28)?);
    let name_end = lfh_hdr_end
        .checked_add(name_len)
        .filter(|&end| end <= archive.len())
        .ok_or(TimezoneError::InvalidDataset("local header overflow"))?;
    if &archive[lfh_hdr_end..name_end] != expected_name.as_bytes() {
        return Err(TimezoneError::InvalidDataset(
            "zip local/central filename mismatch",
        ));
    }
    let data_start = name_end
        .checked_add(extra_len)
        .ok_or(TimezoneError::InvalidDataset("local header overflow"))?;
    let data_end = data_start
        .checked_add(entry.comp_size)
        .filter(|&end| end <= archive.len())
        .ok_or(TimezoneError::InvalidDataset(
            "zip entry data out of bounds",
        ))?;
    let payload = &archive[data_start..data_end];

    let out = match entry.method {
        0 => {
            if payload.len() != entry.uncomp_size {
                return Err(TimezoneError::InvalidDataset("stored zip length mismatch"));
            }
            payload.to_vec()
        }
        8 => {
            let mut decoder = DeflateDecoder::new(payload).take((MAX_ZONE_BYTES + 1) as u64);
            let mut out = Vec::with_capacity(entry.uncomp_size);
            decoder
                .read_to_end(&mut out)
                .map_err(|_| TimezoneError::InvalidDataset("deflate decompression failed"))?;
            if out.len() > MAX_ZONE_BYTES || out.len() != entry.uncomp_size {
                return Err(TimezoneError::InvalidDataset(
                    "deflated zip length mismatch",
                ));
            }
            out
        }
        _ => {
            return Err(TimezoneError::InvalidDataset(
                "unsupported zip compression method",
            ));
        }
    };

    let mut crc = Crc::new();
    crc.update(&out);
    if crc.sum() != entry.crc32 {
        return Err(TimezoneError::InvalidDataset("zip crc32 mismatch"));
    }
    Ok(out)
}

// -------------------------------------------------------------------------------------------------
// TZif v1/v2/v3 parser (RFC 8536)

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, TimezoneError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(TimezoneError::InvalidDataset("truncated tzif u32"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_be(buf: &[u8], off: usize) -> Result<i32, TimezoneError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or(TimezoneError::InvalidDataset("truncated tzif i32"))?;
    Ok(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i64_be(buf: &[u8], off: usize) -> Result<i64, TimezoneError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or(TimezoneError::InvalidDataset("truncated tzif i64"))?;
    Ok(i64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[derive(Clone, Copy)]
struct TzifHeader {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn parse_tzif_header(data: &[u8], off: usize) -> Result<TzifHeader, TimezoneError> {
    if data.get(off..off + 4) != Some(b"TZif") {
        return Err(TimezoneError::InvalidDataset("missing TZif magic"));
    }
    let version = *data
        .get(off + 4)
        .ok_or(TimezoneError::InvalidDataset("truncated TZif header"))?;
    if !matches!(version, 0 | b'2' | b'3' | b'4') {
        return Err(TimezoneError::InvalidDataset("unsupported TZif version"));
    }
    let isutcnt = read_u32_be(data, off + 20)? as usize;
    let isstdcnt = read_u32_be(data, off + 24)? as usize;
    let leapcnt = read_u32_be(data, off + 28)? as usize;
    let timecnt = read_u32_be(data, off + 32)? as usize;
    let typecnt = read_u32_be(data, off + 36)? as usize;
    let charcnt = read_u32_be(data, off + 40)? as usize;
    if typecnt == 0 || charcnt == 0 {
        return Err(TimezoneError::InvalidDataset(
            "TZif typecnt or charcnt is zero",
        ));
    }
    if (isutcnt != 0 && isutcnt != typecnt) || (isstdcnt != 0 && isstdcnt != typecnt) {
        return Err(TimezoneError::InvalidDataset(
            "TZif isutcnt/isstdcnt must be 0 or equal to typecnt",
        ));
    }
    Ok(TzifHeader {
        version,
        isutcnt,
        isstdcnt,
        leapcnt,
        timecnt,
        typecnt,
        charcnt,
    })
}

fn tzif_block_len(h: TzifHeader, time_bytes: usize) -> Result<usize, TimezoneError> {
    let leap_entry = time_bytes + 4;
    let mut total = 0usize;
    for (count, width) in [
        (h.timecnt, time_bytes),
        (h.timecnt, 1),
        (h.typecnt, 6),
        (h.charcnt, 1),
        (h.leapcnt, leap_entry),
        (h.isstdcnt, 1),
        (h.isutcnt, 1),
    ] {
        let part = count
            .checked_mul(width)
            .ok_or(TimezoneError::InvalidDataset("TZif size overflow"))?;
        total = total
            .checked_add(part)
            .ok_or(TimezoneError::InvalidDataset("TZif size overflow"))?;
    }
    Ok(total)
}

fn parse_tzif(name: &str, data: &[u8]) -> Result<Zone, TimezoneError> {
    if data.len() > MAX_ZONE_BYTES {
        return Err(TimezoneError::InvalidDataset("TZif exceeds size limit"));
    }
    let h1 = parse_tzif_header(data, 0)?;
    let v1_len = tzif_block_len(h1, 4)?;
    let v1_end = 44usize
        .checked_add(v1_len)
        .filter(|&end| end <= data.len())
        .ok_or(TimezoneError::InvalidDataset("truncated TZif v1 block"))?;

    if h1.version == 0 {
        return parse_tzif_block(name, data, 44, h1, false, None);
    }

    // Version 2+: parse the 64-bit header, data block, and POSIX TZ footer.
    let h2 = parse_tzif_header(data, v1_end)?;
    if h2.version != h1.version {
        return Err(TimezoneError::InvalidDataset(
            "TZif v2/v3 header version mismatch",
        ));
    }
    let v2_start = v1_end + 44;
    let v2_len = tzif_block_len(h2, 8)?;
    let v2_end = v2_start
        .checked_add(v2_len)
        .filter(|&end| end <= data.len())
        .ok_or(TimezoneError::InvalidDataset("truncated TZif v2 block"))?;

    let footer_slice = &data[v2_end..];
    let posix_footer = if footer_slice.is_empty() {
        None
    } else {
        if footer_slice.len() < 2
            || footer_slice.first() != Some(&b'\n')
            || footer_slice.last() != Some(&b'\n')
        {
            return Err(TimezoneError::InvalidDataset(
                "TZif footer missing newline delimiters",
            ));
        }
        let inner = std::str::from_utf8(&footer_slice[1..footer_slice.len() - 1])
            .map_err(|_| TimezoneError::InvalidDataset("TZif footer is not UTF-8"))?;
        if inner.is_empty() {
            None
        } else {
            Some(parse_posix_tz(inner)?)
        }
    };

    parse_tzif_block(name, data, v2_start, h2, true, posix_footer)
}

fn parse_tzif_block(
    name: &str,
    data: &[u8],
    start: usize,
    h: TzifHeader,
    is_64bit: bool,
    posix_footer: Option<PosixTz>,
) -> Result<Zone, TimezoneError> {
    let time_bytes = if is_64bit { 8 } else { 4 };
    let times_off = start;
    let indices_off = times_off + h.timecnt * time_bytes;
    let types_off = indices_off + h.timecnt;
    let chars_off = types_off + h.typecnt * 6;
    let chars_end = chars_off + h.charcnt;
    let chars = &data[chars_off..chars_end];

    let mut types = Vec::with_capacity(h.typecnt);
    for i in 0..h.typecnt {
        let base = types_off + i * 6;
        let offset = read_i32_be(data, base)?;
        let is_dst = match data[base + 4] {
            0 => false,
            1 => true,
            _ => {
                return Err(TimezoneError::InvalidDataset(
                    "invalid TZif isdst flag (must be 0 or 1)",
                ));
            }
        };
        let desig_idx = usize::from(data[base + 5]);
        if desig_idx >= chars.len() {
            return Err(TimezoneError::InvalidDataset(
                "TZif designation index out of range",
            ));
        }
        let tail = &chars[desig_idx..];
        let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let abbrev = std::str::from_utf8(&tail[..nul])
            .map_err(|_| TimezoneError::InvalidDataset("non-UTF-8 TZif designation"))?
            .to_owned();
        types.push(LocalType {
            offset,
            is_dst,
            abbrev,
        });
    }

    let mut transitions = Vec::with_capacity(h.timecnt);
    let mut prev_when: Option<i64> = None;
    for i in 0..h.timecnt {
        let when = if is_64bit {
            read_i64_be(data, times_off + i * 8)?
        } else {
            i64::from(read_i32_be(data, times_off + i * 4)?)
        };
        if let Some(prev) = prev_when
            && when <= prev
        {
            return Err(TimezoneError::InvalidDataset(
                "TZif transitions are not strictly ascending",
            ));
        }
        prev_when = Some(when);
        let type_idx = usize::from(data[indices_off + i]);
        if type_idx >= types.len() {
            return Err(TimezoneError::InvalidDataset(
                "TZif transition type index out of range",
            ));
        }
        transitions.push(Transition { when, type_idx });
    }

    // RFC 8536 §3.2: time type 0 defines local time prior to the first transition (or when timecnt == 0).
    let initial_type = 0;

    Ok(Zone {
        name: name.to_owned(),
        transitions,
        types,
        initial_type,
        posix_footer,
    })
}

// -------------------------------------------------------------------------------------------------
// POSIX TZ footer parser & evaluator (RFC 8536 §3.3.1, including TZif v3 extended hours)

impl PosixTz {
    fn offset_at(&self, unix_secs: i64) -> (i32, bool, &str) {
        let Some(dst) = &self.dst else {
            return (self.std_offset, false, self.std_abbrev.as_str());
        };
        let sec = i128::from(unix_secs);
        let (year, _, _) = civil_from_days(unix_secs.div_euclid(SECS_PER_DAY));
        // Evaluate DST interval membership in i128 across [year - 1, year, year + 1].
        // This handles Northern Hemisphere, Southern Hemisphere, negative DST (Europe/Dublin),
        // extended transition hours (-167..=+167), permanent/overlapping DST (0/0,J365/25+),
        // and extreme i64::MIN / i64::MAX timestamps without overflow or sort tie-break ambiguity.
        let start_y = dst.start.utc_instant_i128(year, self.std_offset);
        let end_y = dst.end.utc_instant_i128(year, dst.offset);
        let in_dst = if start_y <= end_y {
            [year - 1, year, year + 1].into_iter().any(|y| {
                let s = dst.start.utc_instant_i128(y, self.std_offset);
                let e = dst.end.utc_instant_i128(y, dst.offset);
                sec >= s && sec < e
            })
        } else {
            let in_std = [year - 1, year, year + 1].into_iter().any(|y| {
                let s = dst.start.utc_instant_i128(y, self.std_offset);
                let e = dst.end.utc_instant_i128(y, dst.offset);
                sec >= e && sec < s
            });
            !in_std
        };
        if in_dst {
            (dst.offset, true, dst.abbrev.as_str())
        } else {
            (self.std_offset, false, self.std_abbrev.as_str())
        }
    }

    fn transitions_around_year(&self, year: i64) -> Vec<i64> {
        let Some(dst) = &self.dst else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(6);
        for y in [year - 1, year, year + 1] {
            if let Ok(t) = i64::try_from(dst.start.utc_instant_i128(y, self.std_offset)) {
                out.push(t);
            }
            if let Ok(t) = i64::try_from(dst.end.utc_instant_i128(y, dst.offset)) {
                out.push(t);
            }
        }
        out
    }
}

impl PosixRule {
    fn utc_instant_i128(self, year: i64, active_offset: i32) -> i128 {
        let day_num: i128 = match self.date {
            PosixRuleDate::MonthWeekDay {
                month,
                week,
                weekday,
            } => {
                let first_day = days_from_civil(year, month, 1);
                let first_wd = weekday_from_days(first_day);
                let delta = (i64::from(weekday) - i64::from(first_wd)).rem_euclid(7);
                let mut d = 1 + delta + (i64::from(week) - 1) * 7;
                let dim = i64::from(days_in_month(year, month));
                if d > dim {
                    d -= 7;
                }
                i128::from(days_from_civil(year, month, d as u8))
            }
            PosixRuleDate::JulianNoLeap(n) => {
                // 1..=365 where 59 is Feb 28 and 60 is Mar 1 (even in leap years).
                let jan1 = days_from_civil(year, 1, 1);
                let mut offset_days = i64::from(n) - 1;
                if is_leap_year(year) && n >= 60 {
                    offset_days += 1;
                }
                i128::from(jan1) + i128::from(offset_days)
            }
            PosixRuleDate::JulianZeroBased(n) => {
                let jan1 = days_from_civil(year, 1, 1);
                i128::from(jan1) + i128::from(n)
            }
        };
        day_num * i128::from(SECS_PER_DAY) + i128::from(self.time_secs) - i128::from(active_offset)
    }
}

struct PosixParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PosixParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn parse_abbrev(&mut self) -> Result<String, TimezoneError> {
        if self.peek() == Some(b'<') {
            self.pos += 1;
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'>' {
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| TimezoneError::InvalidDataset("invalid posix abbrev"))?;
                    self.pos += 1;
                    if s.is_empty() {
                        return Err(TimezoneError::InvalidDataset("empty posix abbrev"));
                    }
                    return Ok(s.to_owned());
                }
                self.pos += 1;
            }
            Err(TimezoneError::InvalidDataset("unterminated <abbrev>"))
        } else {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_alphabetic() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == start {
                return Err(TimezoneError::InvalidDataset("missing posix abbrev"));
            }
            let s = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| TimezoneError::InvalidDataset("invalid posix abbrev"))?;
            Ok(s.to_owned())
        }
    }

    fn parse_uint(&mut self) -> Result<i64, TimezoneError> {
        let start = self.pos;
        let mut val: i64 = 0;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(i64::from(b - b'0')))
                    .ok_or(TimezoneError::InvalidDataset("posix integer overflow"))?;
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(TimezoneError::InvalidDataset("expected posix integer"));
        }
        Ok(val)
    }

    /// Parses `[+|-]hh[:mm[:ss]]` returning raw signed seconds (without POSIX sign inversion),
    /// enforcing `hours <= max_hours`, `mm < 60`, and `ss < 60` with overflow-safe arithmetic.
    fn parse_signed_hms(&mut self, max_hours: i64) -> Result<i64, TimezoneError> {
        let sign = match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                1i64
            }
            Some(b'-') => {
                self.pos += 1;
                -1i64
            }
            _ => 1i64,
        };
        let hours = self.parse_uint()?;
        if hours > max_hours {
            return Err(TimezoneError::InvalidDataset("posix hours out of range"));
        }
        let mut mins = 0i64;
        let mut secs = 0i64;
        if self.peek() == Some(b':') {
            self.pos += 1;
            mins = self.parse_uint()?;
            if self.peek() == Some(b':') {
                self.pos += 1;
                secs = self.parse_uint()?;
            }
        }
        if mins >= 60 || secs >= 60 {
            return Err(TimezoneError::InvalidDataset("invalid posix mm/ss"));
        }
        let total = hours
            .checked_mul(3600)
            .and_then(|v| v.checked_add(mins * 60 + secs))
            .ok_or(TimezoneError::InvalidDataset("posix time overflow"))?;
        total
            .checked_mul(sign)
            .ok_or(TimezoneError::InvalidDataset("posix time overflow"))
    }

    /// Parses a POSIX UTC offset (RFC 8536 §3.3.1: `0..=24:59:59`, inverted sign: `EST5` -> `-18000`, `CET-1` -> `+3600`).
    fn parse_posix_offset(&mut self) -> Result<i32, TimezoneError> {
        let raw = self.parse_signed_hms(24)?;
        let utc_off = raw
            .checked_neg()
            .ok_or(TimezoneError::InvalidDataset("posix offset overflow"))?;
        i32::try_from(utc_off).map_err(|_| TimezoneError::InvalidDataset("posix offset overflow"))
    }

    fn parse_rule(&mut self) -> Result<PosixRule, TimezoneError> {
        let date = match self.peek() {
            Some(b'M') => {
                self.pos += 1;
                let month = u8::try_from(self.parse_uint()?)
                    .map_err(|_| TimezoneError::InvalidDataset("posix rule month"))?;
                if self.peek() != Some(b'.') {
                    return Err(TimezoneError::InvalidDataset("expected '.' in M rule"));
                }
                self.pos += 1;
                let week = u8::try_from(self.parse_uint()?)
                    .map_err(|_| TimezoneError::InvalidDataset("posix rule week"))?;
                if self.peek() != Some(b'.') {
                    return Err(TimezoneError::InvalidDataset("expected '.' in M rule"));
                }
                self.pos += 1;
                let weekday = u8::try_from(self.parse_uint()?)
                    .map_err(|_| TimezoneError::InvalidDataset("posix rule weekday"))?;
                if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
                    return Err(TimezoneError::InvalidDataset(
                        "posix M rule component out of range",
                    ));
                }
                PosixRuleDate::MonthWeekDay {
                    month,
                    week,
                    weekday,
                }
            }
            Some(b'J') => {
                self.pos += 1;
                let day = u16::try_from(self.parse_uint()?)
                    .map_err(|_| TimezoneError::InvalidDataset("posix J rule day"))?;
                if !(1..=365).contains(&day) {
                    return Err(TimezoneError::InvalidDataset("posix J day out of range"));
                }
                PosixRuleDate::JulianNoLeap(day)
            }
            Some(b) if b.is_ascii_digit() => {
                let day = u16::try_from(self.parse_uint()?)
                    .map_err(|_| TimezoneError::InvalidDataset("posix julian day"))?;
                if day > 365 {
                    return Err(TimezoneError::InvalidDataset(
                        "posix julian day out of range",
                    ));
                }
                PosixRuleDate::JulianZeroBased(day)
            }
            _ => return Err(TimezoneError::InvalidDataset("invalid posix rule date")),
        };
        let time_secs = if self.peek() == Some(b'/') {
            self.pos += 1;
            // RFC 8536 §3.3.1 (TZif v3): transition hours range from -167 to +167.
            self.parse_signed_hms(167)?
        } else {
            2 * 3600
        };
        Ok(PosixRule { date, time_secs })
    }
}

fn parse_posix_tz(s: &str) -> Result<PosixTz, TimezoneError> {
    let mut p = PosixParser::new(s);
    let std_abbrev = p.parse_abbrev()?;
    let std_offset = p.parse_posix_offset()?;
    if p.is_eof() {
        return Ok(PosixTz {
            std_abbrev,
            std_offset,
            dst: None,
        });
    }
    let dst_abbrev = p.parse_abbrev()?;
    let dst_offset = if matches!(p.peek(), Some(b',') | None) {
        std_offset
            .checked_add(3600)
            .ok_or(TimezoneError::InvalidDataset("posix dst offset overflow"))?
    } else {
        p.parse_posix_offset()?
    };
    if p.peek() != Some(b',') {
        return Err(TimezoneError::InvalidDataset(
            "expected ',' before DST start rule",
        ));
    }
    p.pos += 1;
    let start = p.parse_rule()?;
    if p.peek() != Some(b',') {
        return Err(TimezoneError::InvalidDataset(
            "expected ',' before DST end rule",
        ));
    }
    p.pos += 1;
    let end = p.parse_rule()?;
    if !p.is_eof() {
        return Err(TimezoneError::InvalidDataset("trailing bytes in posix TZ"));
    }
    Ok(PosixTz {
        std_abbrev,
        std_offset,
        dst: Some(PosixDst {
            abbrev: dst_abbrev,
            offset: dst_offset,
            start,
            end,
        }),
    })
}

// -------------------------------------------------------------------------------------------------
// Proleptic Gregorian calendar arithmetic (Howard Hinnant's algorithm)

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn validate_and_to_local_secs(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> Result<i64, TimezoneError> {
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return Err(TimezoneError::InvalidDateTime);
    }
    let y = i64::from(year);
    let dim = days_in_month(y, month);
    if day == 0 || day > dim {
        return Err(TimezoneError::InvalidDateTime);
    }
    let days = days_from_civil(y, month, day);
    Ok(days * SECS_PER_DAY + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
}

/// Days since 1970-01-01 (can be negative for dates before 1970).
fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Converts days since 1970-01-01 back to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u8, d as u8)
}

/// Weekday from days since 1970-01-01 (`0 = Sunday .. 6 = Saturday`; 1970-01-01 was Thursday = 4).
fn weekday_from_days(days: i64) -> u8 {
    (days + 4).rem_euclid(7) as u8
}
