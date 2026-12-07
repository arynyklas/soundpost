// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Zero-unsafe ELF64 GNU build-ID & `.symtab`/`.dynsym` reader, sideband `PERF_RECORD_MMAP2`
//! mapping reconciliation, and pure-Rust perf record decoders (`C10-2`, `D10.2-1`, `R08-1`).
//!
//! Independently authored Apache-2.0 code — zero Linux `tools/perf` GPL code.
//! Only ordinary little-endian ELF64 (`x86_64` / `aarch64`) code segments, `PT_NOTE` /
//! `.note.gnu.build-id`, and `.symtab`/`.dynsym` `STT_FUNC` tables are parsed. No DWARF
//! bytecode, decompression, external debug links, source filenames, subprocesses, or network fetches.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::kernel_table::{NumericLayout, SchedulerKind, classify_prev_state};
use crate::types::{
    CallchainContext, CallchainEntry, CpuSample, FIXED_CPU_HZ, FrameReason, LossEvent,
    MAX_CALLCHAIN_FRAMES, MappingUpdate, NativeClockDomain, NativeError, ProcessKey, Reason,
    SamplingMethod, SanitizedEvent, SanitizedPayload, SchedulerSwitch, SchedulerWakeup, TaskKey,
    ThrottleEvidence, USER_SPACE_END, safe_user_ip, valid_build_id,
};

/// Maximum ELF artifact size accepted by the symbol reader (32 MiB).
pub const MAX_ELF_BYTES: usize = 32 << 20;

/// Maximum symbols extracted from one ELF artifact.
pub const MAX_ELF_SYMBOLS: usize = 65_536;

/// Maximum mapping announcements retained per process before marking epoch overflow.
pub const MAX_EPOCH_UPDATES: usize = 4096;

/// Maximum mapping events accepted in one assembly.
pub const MAX_MAPPING_EVENTS: usize = 16_384;

/// Maximum `PERF_RECORD_MMAP2` byte size accepted from a perf ring.
pub const MMAP2_MAX_BYTES: usize = 8192;

const MMAP2_FIXED_BYTES: usize = 72;
const MMAP2_MIN_BYTES: usize = MMAP2_FIXED_BYTES + 8 + 24;
const MMAP2_BUILD_ID_MAX_BYTES: usize = 20;

/// Linux `perf_event_type` constants (independently written from `perf_event_open(2)` ABI docs).
pub const PERF_RECORD_LOST: u32 = 2;
pub const PERF_RECORD_COMM: u32 = 3;
pub const PERF_RECORD_EXIT: u32 = 4;
pub const PERF_RECORD_THROTTLE: u32 = 5;
pub const PERF_RECORD_UNTHROTTLE: u32 = 6;
pub const PERF_RECORD_FORK: u32 = 7;
pub const PERF_RECORD_SAMPLE: u32 = 9;
pub const PERF_RECORD_MMAP2: u32 = 10;
pub const PERF_RECORD_LOST_SAMPLES: u32 = 13;

pub const PERF_MISC_CPUMODE_MASK: u16 = 7;
pub const PERF_MISC_USER: u16 = 2;
pub const PERF_MISC_COMM_EXEC: u16 = 1 << 13;
pub const PERF_MISC_MMAP_BUILD_ID: u16 = 1 << 14;
const PROT_EXEC: u32 = 4;

// ------------------------------------------------------------------------------------------------
// ELF64 Build-ID & Symbol Reader (zero-unsafe)
// ------------------------------------------------------------------------------------------------

/// Executable `PT_LOAD` segment of an ELF64 object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSegment {
    pub offset: u64,
    pub vaddr: u64,
    pub size: u64,
}

/// One resolved function symbol mapped to its ELF file-relative code range `[start, end)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfSymbol {
    pub start: u64,
    pub end: u64,
    pub name: String,
}

/// Parsed ELF64 layout (GNU build ID + executable `PT_LOAD` segments + section table bounds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfLayout {
    pub build_id: String,
    pub loads: Vec<ElfSegment>,
    pub sh_offset: u64,
    pub sh_size: u16,
    pub sh_count: u16,
}

impl ElfLayout {
    pub fn contains_code_offset(&self, offset: u64) -> bool {
        self.loads
            .iter()
            .any(|seg| offset >= seg.offset && offset - seg.offset < seg.size)
    }
}

/// Parsed ELF64 build ID and sorted function symbol table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfSymbolInfo {
    pub build_id: String,
    pub symbols: Vec<ElfSymbol>,
}

impl ElfSymbolInfo {
    /// Looks up the function symbol covering ELF file-relative code `offset`.
    /// Refuses ambiguous/out-of-range offsets rather than borrowing a neighbor's extent.
    pub fn lookup(&self, offset: u64) -> Option<&str> {
        let idx = self.symbols.partition_point(|s| s.start <= offset);
        if idx == 0 {
            return None;
        }
        let sym = &self.symbols[idx - 1];
        if offset < sym.end {
            Some(sym.name.as_str())
        } else {
            None
        }
    }
}

/// Validates a native symbol name (`1..=256` bytes in `[A-Za-z0-9_.$@:]`).
pub fn safe_native_symbol(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 256 {
        return false;
    }
    b.iter().all(|c| {
        matches!(
            c,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'$' | b'@' | b':'
        )
    })
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = b.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_gnu_build_id_notes(
    mut notes: &[u8],
    existing: &mut Option<String>,
) -> Result<(), NativeError> {
    while !notes.is_empty() {
        if notes.len() < 12 {
            if notes.iter().any(|&v| v != 0) {
                return Err(NativeError::Invalid);
            }
            break;
        }
        let namesz = le_u32(notes, 0).ok_or(NativeError::Invalid)? as usize;
        let descsz = le_u32(notes, 4).ok_or(NativeError::Invalid)? as usize;
        let kind = le_u32(notes, 8).ok_or(NativeError::Invalid)?;
        notes = &notes[12..];
        let names_aligned = (namesz.checked_add(3).ok_or(NativeError::Invalid)?) & !3usize;
        let desc_aligned = (descsz.checked_add(3).ok_or(NativeError::Invalid)?) & !3usize;
        if names_aligned > notes.len() || desc_aligned > notes.len() - names_aligned {
            return Err(NativeError::Invalid);
        }
        // NT_GNU_BUILD_ID == 3, name == "GNU\0" (or trimmed NUL equals "GNU").
        if kind == 3 && namesz == 4 && &notes[..4] == b"GNU\0" {
            if descsz == 0 || descsz > 64 || existing.is_some() {
                return Err(NativeError::Invalid);
            }
            let desc = &notes[names_aligned..names_aligned + descsz];
            *existing = Some(hex_lower(desc));
        }
        notes = &notes[names_aligned + desc_aligned..];
    }
    Ok(())
}

/// Parses ELF64 little-endian (`x86_64` / `aarch64`) headers, `PT_LOAD` executable segments, and
/// GNU build-ID from `PT_NOTE` (falling back to `SHT_NOTE` `.note.gnu.build-id` when absent in
/// program headers).
pub fn read_elf_layout(image: &[u8], max_bytes: usize) -> Result<ElfLayout, NativeError> {
    if max_bytes == 0 || max_bytes > MAX_ELF_BYTES || image.len() > max_bytes {
        return Err(NativeError::ResourceBudget);
    }
    if image.len() < 64 {
        return Err(NativeError::Invalid);
    }
    let header = &image[..64];
    let e_type = le_u16(header, 16).ok_or(NativeError::Invalid)?;
    let e_machine = le_u16(header, 18).ok_or(NativeError::Invalid)?;
    let e_version = le_u32(header, 20).ok_or(NativeError::Invalid)?;
    let e_ehsize = le_u16(header, 52).ok_or(NativeError::Invalid)?;
    // ELF64, little-endian, version 1, ET_EXEC (2) or ET_DYN (3), EM_X86_64 (62) or EM_AARCH64 (183).
    if &header[..7] != b"\x7fELF\x02\x01\x01"
        || (e_type != 2 && e_type != 3)
        || (e_machine != 62 && e_machine != 183)
        || e_version != 1
        || e_ehsize != 64
    {
        return Err(NativeError::Invalid);
    }
    let ph_offset = le_u64(header, 32).ok_or(NativeError::Invalid)?;
    let sh_offset = le_u64(header, 40).ok_or(NativeError::Invalid)?;
    let ph_size = le_u16(header, 54).ok_or(NativeError::Invalid)?;
    let ph_count = le_u16(header, 56).ok_or(NativeError::Invalid)?;
    let sh_size = le_u16(header, 58).ok_or(NativeError::Invalid)?;
    let sh_count = le_u16(header, 60).ok_or(NativeError::Invalid)?;

    if ph_size != 56 || ph_count == 0 || ph_count > 128 {
        return Err(NativeError::Invalid);
    }
    let ph_len = usize::from(ph_size) * usize::from(ph_count);
    let ph_start = usize::try_from(ph_offset).map_err(|_| NativeError::Invalid)?;
    let ph_end = ph_start.checked_add(ph_len).ok_or(NativeError::Invalid)?;
    let ph = image.get(ph_start..ph_end).ok_or(NativeError::Invalid)?;

    let mut loads = Vec::with_capacity(usize::from(ph_count));
    let mut build_id: Option<String> = None;

    for i in 0..usize::from(ph_count) {
        let p = &ph[i * 56..(i + 1) * 56];
        let p_type = le_u32(p, 0).ok_or(NativeError::Invalid)?;
        let p_flags = le_u32(p, 4).ok_or(NativeError::Invalid)?;
        let p_offset = le_u64(p, 8).ok_or(NativeError::Invalid)?;
        let p_vaddr = le_u64(p, 16).ok_or(NativeError::Invalid)?;
        let p_filesz = le_u64(p, 32).ok_or(NativeError::Invalid)?;
        if p_offset > max_bytes as u64
            || p_filesz > (max_bytes as u64) - p_offset
            || p_vaddr > u64::MAX - p_filesz
        {
            return Err(NativeError::Invalid);
        }
        // PT_LOAD (1) with PF_X (1).
        if p_type == 1 && (p_flags & 1) != 0 {
            loads.push(ElfSegment {
                offset: p_offset,
                vaddr: p_vaddr,
                size: p_filesz,
            });
        }
        // PT_NOTE (4).
        if p_type == 4 {
            if p_filesz > 65_536 {
                return Err(NativeError::ResourceBudget);
            }
            let n_start = usize::try_from(p_offset).map_err(|_| NativeError::Invalid)?;
            let n_end = n_start
                .checked_add(usize::try_from(p_filesz).map_err(|_| NativeError::Invalid)?)
                .ok_or(NativeError::Invalid)?;
            let notes = image.get(n_start..n_end).ok_or(NativeError::Invalid)?;
            parse_gnu_build_id_notes(notes, &mut build_id)?;
        }
    }

    // Fallback: inspect SHT_NOTE (7) sections if PT_NOTE did not carry GNU build-id.
    if build_id.is_none() && sh_size == 64 && sh_count > 0 && sh_count <= 4096 {
        let sh_start = usize::try_from(sh_offset).map_err(|_| NativeError::Invalid)?;
        let sh_len = usize::from(sh_size) * usize::from(sh_count);
        if let Some(sections) = sh_start
            .checked_add(sh_len)
            .and_then(|end| image.get(sh_start..end))
        {
            for i in 0..usize::from(sh_count) {
                let sh = &sections[i * 64..(i + 1) * 64];
                if le_u32(sh, 4) == Some(7) {
                    let s_off = le_u64(sh, 24).unwrap_or(0);
                    let s_sz = le_u64(sh, 32).unwrap_or(0);
                    if s_sz <= 65_536
                        && let (Ok(st), Ok(sz)) = (usize::try_from(s_off), usize::try_from(s_sz))
                        && let Some(notes) = st.checked_add(sz).and_then(|e| image.get(st..e))
                    {
                        parse_gnu_build_id_notes(notes, &mut build_id)?;
                    }
                }
            }
        }
    }

    let build_id = build_id.ok_or(NativeError::Invalid)?;
    if loads.is_empty() {
        return Err(NativeError::Invalid);
    }
    Ok(ElfLayout {
        build_id,
        loads,
        sh_offset,
        sh_size,
        sh_count,
    })
}

/// Extracts only the GNU build ID from an ELF64 image.
pub fn read_elf_build_id(image: &[u8]) -> Result<String, NativeError> {
    let layout = read_elf_layout(image, image.len().min(MAX_ELF_BYTES))?;
    Ok(layout.build_id)
}

/// Parses ELF64 GNU build-ID and all valid `STT_FUNC` symbols from `.symtab` (`SHT_SYMTAB=2`)
/// and `.dynsym` (`SHT_DYNSYM=11`) mapped to ELF file-relative code offsets.
pub fn read_elf_symbols(
    image: &[u8],
    max_bytes: usize,
    max_symbols: usize,
) -> Result<ElfSymbolInfo, NativeError> {
    if max_bytes == 0
        || max_bytes > MAX_ELF_BYTES
        || max_symbols == 0
        || max_symbols > MAX_ELF_SYMBOLS
    {
        return Err(NativeError::ResourceBudget);
    }
    let layout = read_elf_layout(image, max_bytes)?;
    if layout.sh_size != 64 || layout.sh_count == 0 || layout.sh_count > 4096 {
        return Err(NativeError::Invalid);
    }
    let sh_start = usize::try_from(layout.sh_offset).map_err(|_| NativeError::Invalid)?;
    let sh_len = usize::from(layout.sh_size) * usize::from(layout.sh_count);
    let sh_end = sh_start.checked_add(sh_len).ok_or(NativeError::Invalid)?;
    let sections = image.get(sh_start..sh_end).ok_or(NativeError::Invalid)?;

    let mut symbols = Vec::new();
    for i in 0..usize::from(layout.sh_count) {
        let sh = &sections[i * 64..(i + 1) * 64];
        let sh_type = le_u32(sh, 4).ok_or(NativeError::Invalid)?;
        if sh_type != 2 && sh_type != 11 {
            continue;
        }
        let s_offset = le_u64(sh, 24).ok_or(NativeError::Invalid)?;
        let s_size = le_u64(sh, 32).ok_or(NativeError::Invalid)?;
        let s_link = le_u32(sh, 40).ok_or(NativeError::Invalid)?;
        let s_entsize = le_u64(sh, 56).ok_or(NativeError::Invalid)?;
        if s_entsize != 24 || s_size % 24 != 0 || s_link >= u32::from(layout.sh_count) {
            return Err(NativeError::Invalid);
        }
        let count = usize::try_from(s_size / 24).map_err(|_| NativeError::ResourceBudget)?;
        if count > max_symbols || symbols.len().saturating_add(count) > max_symbols {
            return Err(NativeError::ResourceBudget);
        }
        let str_sh = &sections[(s_link as usize) * 64..(s_link as usize + 1) * 64];
        if le_u32(str_sh, 4).ok_or(NativeError::Invalid)? != 3 {
            return Err(NativeError::Invalid);
        }
        let str_off = usize::try_from(le_u64(str_sh, 24).ok_or(NativeError::Invalid)?)
            .map_err(|_| NativeError::Invalid)?;
        let str_sz = usize::try_from(le_u64(str_sh, 32).ok_or(NativeError::Invalid)?)
            .map_err(|_| NativeError::Invalid)?;
        let str_end = str_off.checked_add(str_sz).ok_or(NativeError::Invalid)?;
        let strtab = image.get(str_off..str_end).ok_or(NativeError::Invalid)?;

        let sym_off = usize::try_from(s_offset).map_err(|_| NativeError::Invalid)?;
        let sym_sz = usize::try_from(s_size).map_err(|_| NativeError::Invalid)?;
        let sym_end = sym_off.checked_add(sym_sz).ok_or(NativeError::Invalid)?;
        let symtab = image.get(sym_off..sym_end).ok_or(NativeError::Invalid)?;

        for j in 0..count {
            let entry = &symtab[j * 24..(j + 1) * 24];
            let name_off = le_u32(entry, 0).ok_or(NativeError::Invalid)? as usize;
            let info = entry[4];
            let shndx = le_u16(entry, 6).ok_or(NativeError::Invalid)?;
            let value = le_u64(entry, 8).ok_or(NativeError::Invalid)?;
            let length = le_u64(entry, 16).ok_or(NativeError::Invalid)?;
            // STT_FUNC == 2.
            if (info & 0x0f) != 2
                || shndx == 0
                || shndx >= layout.sh_count
                || length == 0
                || value > u64::MAX - length
            {
                continue;
            }
            if name_off >= strtab.len() {
                return Err(NativeError::Invalid);
            }
            let tail = &strtab[name_off..strtab.len().min(name_off + 257)];
            let Some(nul) = tail.iter().position(|&b| b == 0) else {
                continue;
            };
            let Ok(name) = core::str::from_utf8(&tail[..nul]) else {
                continue;
            };
            if !safe_native_symbol(name) {
                continue;
            }
            for seg in &layout.loads {
                if value >= seg.vaddr
                    && value - seg.vaddr < seg.size
                    && length <= seg.size - (value - seg.vaddr)
                {
                    let start = seg.offset + (value - seg.vaddr);
                    symbols.push(ElfSymbol {
                        start,
                        end: start + length,
                        name: name.to_owned(),
                    });
                    break;
                }
            }
        }
    }

    symbols.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(ElfSymbolInfo {
        build_id: layout.build_id,
        symbols,
    })
}

// ------------------------------------------------------------------------------------------------
// Safe Module Identity & Mapping Epoch Reconciliation (`PERF_RECORD_MMAP2`)
// ------------------------------------------------------------------------------------------------

/// Path-free module identity derived solely from an approved GNU build ID.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafeModule {
    pub id: String,
    pub build_id: String,
}

/// Domain-separated SHA-256 module identity (`SHA-256("soundpost-native-module-v1\0" || build_id)`).
pub fn module_identity(build_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"soundpost-native-module-v1\0");
    h.update(build_id.as_bytes());
    hex_lower(&h.finalize())
}

/// Disjoint, sorted mapping entry for a single process epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingEntry {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub module: Option<SafeModule>,
    pub reason: Option<FrameReason>,
}

/// Resolved frame suitable for C04 export (no raw process IP, no host paths).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedFrame {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<SafeModule>,
    #[serde(default)]
    pub relative_code_offset: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FrameReason>,
}

#[derive(Clone, Debug)]
struct TimedMapping {
    at_ns: u64,
    update: MappingUpdate,
}

#[derive(Clone, Debug)]
struct ReconcileGroup {
    at_ns: u64,
    since_ns: u64,
    rows: Vec<MappingUpdate>,
}

#[derive(Default, Debug)]
struct ProcessEpochs {
    groups: Vec<ReconcileGroup>,
    conflict: bool,
    updates: Vec<TimedMapping>,
    overflow_at_ns: Option<u64>,
}

impl ProcessEpochs {
    fn add(&mut self, at_ns: u64, update: MappingUpdate) {
        if update.snapshot {
            if let Some(group) = self.groups.iter_mut().find(|g| g.at_ns == at_ns) {
                if group.since_ns != update.since_ns {
                    self.conflict = true;
                    return;
                }
                if !update.confirm {
                    group.rows.push(update);
                }
            } else {
                let mut rows = Vec::new();
                if !update.confirm {
                    rows.push(update.clone());
                }
                self.groups.push(ReconcileGroup {
                    at_ns,
                    since_ns: update.since_ns,
                    rows,
                });
            }
            return;
        }
        if self.updates.len() >= MAX_EPOCH_UPDATES {
            self.overflow_at_ns = Some(match self.overflow_at_ns {
                Some(prev) => prev.min(at_ns),
                None => at_ns,
            });
            return;
        }
        self.updates.push(TimedMapping { at_ns, update });
    }

    fn state_at(&self, idx: usize) -> Vec<MappingEntry> {
        let mut entries = Vec::new();
        for k in 0..=idx {
            if k > 0 {
                let prev_at = self.groups[k - 1].at_ns;
                let cur_at = self.groups[k].at_ns;
                for u in &self.updates {
                    if u.at_ns > prev_at && u.at_ns <= cur_at {
                        entries = paint(entries, entry_of(&u.update));
                    }
                }
            }
            for row in &self.groups[k].rows {
                entries = paint(entries, entry_of(row));
            }
        }
        entries
    }
}

/// Sideband `PERF_RECORD_MMAP2` + reconciliation snapshot epoch table (`C10-2`).
#[derive(Default, Debug)]
pub struct MappingEpochs {
    processes: BTreeMap<ProcessKey, ProcessEpochs>,
    loss_from_ns: Option<u64>,
    event_count: usize,
}

impl MappingEpochs {
    /// Builds mapping epochs solely from sanitized events (zero `/proc` or file access).
    pub fn from_events(events: &[SanitizedEvent]) -> Result<Self, NativeError> {
        let mut epochs = Self::default();
        for ev in events {
            match &ev.payload {
                SanitizedPayload::Loss(loss) if loss.reason == Reason::RecordsLost => {
                    epochs.loss_from_ns = Some(match epochs.loss_from_ns {
                        Some(prev) => prev.min(ev.time_ns),
                        None => ev.time_ns,
                    });
                }
                SanitizedPayload::MappingUpdate(u) => {
                    epochs.event_count += 1;
                    if epochs.event_count > MAX_MAPPING_EVENTS {
                        return Err(NativeError::ResourceBudget);
                    }
                    epochs
                        .processes
                        .entry(u.process.clone())
                        .or_default()
                        .add(ev.time_ns, u.clone());
                }
                _ => {}
            }
        }
        for proc_ep in epochs.processes.values_mut() {
            proc_ep.updates.sort_by_key(|u| u.at_ns);
            proc_ep.groups.sort_by_key(|g| g.at_ns);
        }
        Ok(epochs)
    }

    /// Returns the proven mapping table for `process` at monotonic timestamp `at_ns`.
    /// Returns `None` if no reconciliation group exists for `process`.
    /// Unconfirmed or post-overflow intervals return an explicit `FrameReason::GenerationChanged`
    /// range covering user space rather than guessing.
    pub fn entries_at(&self, process: &ProcessKey, at_ns: u64) -> Option<Vec<MappingEntry>> {
        let p = self.processes.get(process)?;
        if p.groups.is_empty() {
            return None;
        }
        if p.conflict
            || at_ns < p.groups[0].since_ns
            || self.loss_from_ns.is_some_and(|l| at_ns >= l)
            || p.overflow_at_ns.is_some_and(|o| at_ns >= o)
        {
            return Some(unknown_entries());
        }
        let idx = p.groups.partition_point(|g| g.at_ns <= at_ns);
        if idx == p.groups.len() {
            return Some(unknown_entries());
        }
        let n = p.updates.partition_point(|u| u.at_ns <= at_ns);
        if idx == 0 {
            let g = &p.groups[0];
            let mut entries = p.state_at(0);
            for u in &p.updates[n..] {
                if u.at_ns > g.at_ns {
                    break;
                }
                entries = paint(entries, unknown_range(&u.update));
            }
            let first = p.updates.partition_point(|u| u.at_ns <= g.since_ns);
            for u in &p.updates[first..n] {
                entries = paint(entries, entry_of(&u.update));
            }
            return Some(entries);
        }
        let mut entries = p.state_at(idx - 1);
        let lo = p
            .updates
            .partition_point(|u| u.at_ns <= p.groups[idx - 1].at_ns);
        for u in &p.updates[lo..n] {
            entries = paint(entries, entry_of(&u.update));
        }
        for row in &p.groups[idx].rows {
            entries = paint(entries, unknown_range(row));
        }
        Some(entries)
    }

    /// Resolves a single user instruction pointer for `process` at `at_ns` against optional
    /// pre-parsed ELF symbol tables keyed by approved GNU build ID.
    pub fn resolve_ip(
        &self,
        process: &ProcessKey,
        at_ns: u64,
        ip: u64,
        symbol_tables: &BTreeMap<String, ElfSymbolInfo>,
    ) -> ResolvedFrame {
        let Some(entries) = self.entries_at(process, at_ns) else {
            return ResolvedFrame {
                module: None,
                relative_code_offset: 0,
                symbol: String::new(),
                reason: Some(FrameReason::FrameUnresolved),
            };
        };
        resolve_ip_in_entries(&entries, ip, symbol_tables)
    }
}

/// Resolves `ip` against a sorted, disjoint mapping table + optional symbol tables.
pub fn resolve_ip_in_entries(
    entries: &[MappingEntry],
    ip: u64,
    symbol_tables: &BTreeMap<String, ElfSymbolInfo>,
) -> ResolvedFrame {
    let idx = entries.partition_point(|e| e.end <= ip);
    let Some(entry) = entries.get(idx) else {
        return ResolvedFrame {
            module: None,
            relative_code_offset: 0,
            symbol: String::new(),
            reason: Some(FrameReason::FrameUnresolved),
        };
    };
    if ip < entry.start || ip >= entry.end {
        return ResolvedFrame {
            module: None,
            relative_code_offset: 0,
            symbol: String::new(),
            reason: Some(FrameReason::FrameUnresolved),
        };
    }
    if let Some(reason) = entry.reason {
        return ResolvedFrame {
            module: None,
            relative_code_offset: 0,
            symbol: String::new(),
            reason: Some(reason),
        };
    }
    let Some(ref module) = entry.module else {
        return ResolvedFrame {
            module: None,
            relative_code_offset: 0,
            symbol: String::new(),
            reason: Some(FrameReason::BuildNotApproved),
        };
    };
    if !valid_build_id(&module.build_id) {
        return ResolvedFrame {
            module: None,
            relative_code_offset: 0,
            symbol: String::new(),
            reason: Some(FrameReason::BuildNotApproved),
        };
    }
    let rel_off = entry.offset + (ip - entry.start);
    if let Some(info) = symbol_tables.get(&module.build_id) {
        if let Some(sym) = info.lookup(rel_off) {
            return ResolvedFrame {
                module: Some(module.clone()),
                relative_code_offset: rel_off,
                symbol: sym.to_owned(),
                reason: None,
            };
        }
        return ResolvedFrame {
            module: Some(module.clone()),
            relative_code_offset: rel_off,
            symbol: String::new(),
            reason: Some(FrameReason::FrameUnresolved),
        };
    }
    ResolvedFrame {
        module: Some(module.clone()),
        relative_code_offset: rel_off,
        symbol: String::new(),
        reason: Some(FrameReason::ArtifactUnavailable),
    }
}

fn entry_of(u: &MappingUpdate) -> MappingEntry {
    match &u.build_id {
        Some(build_id) => MappingEntry {
            start: u.start,
            end: u.end,
            offset: u.file_offset,
            module: Some(SafeModule {
                id: module_identity(build_id),
                build_id: build_id.clone(),
            }),
            reason: None,
        },
        None => MappingEntry {
            start: u.start,
            end: u.end,
            offset: 0,
            module: None,
            reason: u.reason,
        },
    }
}

fn unknown_entries() -> Vec<MappingEntry> {
    vec![MappingEntry {
        start: 0,
        end: USER_SPACE_END,
        offset: 0,
        module: None,
        reason: Some(FrameReason::GenerationChanged),
    }]
}

fn unknown_range(u: &MappingUpdate) -> MappingEntry {
    MappingEntry {
        start: u.start,
        end: u.end,
        offset: 0,
        module: None,
        reason: Some(FrameReason::GenerationChanged),
    }
}

/// Overwrites `[e.start, e.end)` in a sorted, disjoint `entries` table, trimming any overlapping
/// segments while adjusting the file offset of right-hand remainders.
pub fn paint(entries: Vec<MappingEntry>, e: MappingEntry) -> Vec<MappingEntry> {
    let first = entries.partition_point(|x| x.end <= e.start);
    let mut last = first;
    while last < entries.len() && entries[last].start < e.end {
        last += 1;
    }
    let mut out = Vec::with_capacity(entries.len() + 2);
    out.extend_from_slice(&entries[..first]);
    for x in &entries[first..last] {
        if x.start < e.start {
            let mut left = x.clone();
            left.end = e.start;
            out.push(left);
        }
    }
    let e_end = e.end;
    out.push(e);
    for x in &entries[first..last] {
        if x.end > e_end {
            let mut right = x.clone();
            if right.module.is_some() {
                right.offset += e_end - right.start;
            }
            right.start = e_end;
            out.push(right);
        }
    }
    out.extend_from_slice(&entries[last..]);
    out
}

/// Computes the minimal merged reconciliation diff between predicted mappings (from sideband
/// `PERF_RECORD_MMAP2` announcements) and actual mappings.
pub fn diff_entries(
    process: ProcessKey,
    predicted: &[MappingEntry],
    actual: &[MappingEntry],
    since_ns: u64,
) -> Vec<MappingUpdate> {
    let pred: Vec<&MappingEntry> = predicted
        .iter()
        .filter(|e| e.end <= USER_SPACE_END)
        .collect();
    let act: Vec<&MappingEntry> = actual.iter().filter(|e| e.end <= USER_SPACE_END).collect();
    let mut points = Vec::with_capacity(2 * (pred.len() + act.len()));
    for e in &pred {
        points.push(e.start);
        points.push(e.end);
    }
    for e in &act {
        points.push(e.start);
        points.push(e.end);
    }
    points.sort_unstable();
    points.dedup();

    fn owner_at<'a>(list: &[&'a MappingEntry], a: u64) -> Option<&'a MappingEntry> {
        let i = list.partition_point(|e| e.end <= a);
        list.get(i).copied().filter(|e| e.start <= a)
    }
    let offset_at = |e: &MappingEntry, a: u64| -> u64 { e.offset + (a - e.start) };

    let mut rows: Vec<MappingUpdate> = Vec::new();
    for win in points.windows(2) {
        let (a, b) = (win[0], win[1]);
        if a == b {
            continue;
        }
        let p = owner_at(&pred, a);
        let q = owner_at(&act, a);
        match (p, q) {
            (None, None) => continue,
            (Some(pe), Some(qe))
                if pe.module == qe.module
                    && pe.reason == qe.reason
                    && (pe.module.is_none() || offset_at(pe, a) == offset_at(qe, a)) =>
            {
                continue;
            }
            _ => {}
        }
        let row = match q {
            None => MappingUpdate {
                process: process.clone(),
                start: a,
                end: b,
                file_offset: 0,
                build_id: None,
                reason: Some(FrameReason::FrameUnresolved),
                snapshot: true,
                since_ns,
                confirm: false,
            },
            Some(qe) => match &qe.module {
                Some(m) => MappingUpdate {
                    process: process.clone(),
                    start: a,
                    end: b,
                    file_offset: offset_at(qe, a),
                    build_id: Some(m.build_id.clone()),
                    reason: None,
                    snapshot: true,
                    since_ns,
                    confirm: false,
                },
                None => MappingUpdate {
                    process: process.clone(),
                    start: a,
                    end: b,
                    file_offset: 0,
                    build_id: None,
                    reason: Some(qe.reason.unwrap_or(FrameReason::BuildNotApproved)),
                    snapshot: true,
                    since_ns,
                    confirm: false,
                },
            },
        };
        if let Some(last) = rows.last_mut()
            && last.end == a
            && last.build_id == row.build_id
            && last.reason == row.reason
            && (row.build_id.is_none()
                || last.file_offset + (last.end - last.start) == row.file_offset)
        {
            last.end = row.end;
            continue;
        }
        rows.push(row);
    }
    rows
}

// ------------------------------------------------------------------------------------------------
// Borrowed Perf Ring Record View & Pure Decoders (zero-unsafe, zero raw-byte persistence)
// ------------------------------------------------------------------------------------------------

/// Borrowed view over up to two slices of a circular perf mmap ring buffer.
/// Never copies raw record bytes; cannot outlive the ring consumer callback.
#[derive(Clone, Copy, Debug)]
pub struct KernelRecordView<'a> {
    pub first: &'a [u8],
    pub second: &'a [u8],
}

impl<'a> KernelRecordView<'a> {
    pub const fn from_slice(data: &'a [u8]) -> Self {
        Self {
            first: data,
            second: &[],
        }
    }

    pub const fn len(&self) -> usize {
        self.first.len() + self.second.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn byte_at(&self, i: usize) -> Option<u8> {
        if i < self.first.len() {
            Some(self.first[i])
        } else {
            self.second.get(i - self.first.len()).copied()
        }
    }

    pub fn u16_at(&self, i: usize) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte_at(i)?, self.byte_at(i + 1)?]))
    }

    pub fn u32_at(&self, i: usize) -> Option<u32> {
        Some(u32::from_le_bytes([
            self.byte_at(i)?,
            self.byte_at(i + 1)?,
            self.byte_at(i + 2)?,
            self.byte_at(i + 3)?,
        ]))
    }

    pub fn u64_at(&self, i: usize) -> Option<u64> {
        Some(u64::from_le_bytes([
            self.byte_at(i)?,
            self.byte_at(i + 1)?,
            self.byte_at(i + 2)?,
            self.byte_at(i + 3)?,
            self.byte_at(i + 4)?,
            self.byte_at(i + 5)?,
            self.byte_at(i + 6)?,
            self.byte_at(i + 7)?,
        ]))
    }

    pub fn valid(&self) -> bool {
        self.len() >= 8
            && self
                .u16_at(6)
                .is_some_and(|sz| usize::from(sz) == self.len())
    }
}

/// Translates documented Linux `PERF_CONTEXT_*` sentinels into closed [`CallchainContext`] values.
pub const fn callchain_marker(ip: u64) -> Option<CallchainContext> {
    match ip {
        0xffff_ffff_ffff_ffe0 => Some(CallchainContext::Hypervisor), // !31
        0xffff_ffff_ffff_ff80 => Some(CallchainContext::Kernel),     // !127
        0xffff_ffff_ffff_fe00 => Some(CallchainContext::User),       // !511
        0xffff_ffff_ffff_f800 => Some(CallchainContext::Guest),      // !2047
        0xffff_ffff_ffff_f780 => Some(CallchainContext::GuestKernel), // !2175
        0xffff_ffff_ffff_f600 => Some(CallchainContext::GuestUser),  // !2559
        _ => None,
    }
}

/// Decodes a `PERF_RECORD_SAMPLE` from a CPU ring into a sanitized [`CpuSample`].
pub fn decode_cpu_sample(
    v: KernelRecordView<'_>,
    method: SamplingMethod,
    max_frames: u16,
) -> Result<CpuSample, NativeError> {
    if !v.valid()
        || v.u32_at(0) != Some(PERF_RECORD_SAMPLE)
        || v.len() < 56
        || (v.u16_at(4).unwrap_or(0) & PERF_MISC_CPUMODE_MASK) != PERF_MISC_USER
        || max_frames == 0
        || usize::from(max_frames) > MAX_CALLCHAIN_FRAMES
    {
        return Err(NativeError::RingMalformed);
    }
    let ip = v.u64_at(8).ok_or(NativeError::RingMalformed)?;
    let period = v.u64_at(40).ok_or(NativeError::RingMalformed)?;
    let reserved = v.u32_at(36).ok_or(NativeError::RingMalformed)?;
    if !safe_user_ip(ip) || period == 0 || reserved != 0 {
        return Err(NativeError::RingMalformed);
    }
    let count = v.u64_at(48).ok_or(NativeError::RingMalformed)?;
    let avail_words = ((v.len() - 56) / 8) as u64;
    if count > avail_words || count * 8 != (v.len() - 56) as u64 {
        return Err(NativeError::RingMalformed);
    }
    let mut truncated = if count >= u64::from(max_frames.min(127)) {
        Some(Reason::CallchainTruncated)
    } else {
        None
    };
    let cap = (count as usize).min(usize::from(max_frames));
    let mut callchain = Vec::with_capacity(cap);
    let mut ctx = Some(CallchainContext::User);
    let mut user_frames = 0usize;

    for n in 0..(count as usize) {
        let entry_ip = v.u64_at(56 + n * 8).ok_or(NativeError::RingMalformed)?;
        if let Some(marker) = callchain_marker(entry_ip) {
            ctx = Some(marker);
            if callchain.len() < usize::from(max_frames) {
                callchain.push(CallchainEntry::from_context(marker));
            } else {
                truncated = Some(Reason::CallchainTruncated);
            }
            continue;
        }
        if entry_ip >= (1u64 << 63) {
            ctx = None;
        }
        if ctx != Some(CallchainContext::User) || !safe_user_ip(entry_ip) {
            if truncated != Some(Reason::CallchainTruncated) {
                truncated = Some(Reason::FrameUnresolved);
            }
            continue;
        }
        if callchain.len() == usize::from(max_frames) {
            truncated = Some(Reason::CallchainTruncated);
            continue;
        }
        callchain.push(CallchainEntry::from_ip(entry_ip));
        user_frames += 1;
    }
    if user_frames == 0 && truncated.is_none() {
        truncated = Some(Reason::MissingCallchain);
    }
    Ok(CpuSample {
        ip,
        callchain,
        method,
        unit: method.expected_unit(),
        requested_hz: FIXED_CPU_HZ,
        period,
        truncated,
        throttle: None,
    })
}

/// Decodes a `PERF_RECORD_LOST`, `PERF_RECORD_LOST_SAMPLES`, `PERF_RECORD_THROTTLE`, or
/// `PERF_RECORD_UNTHROTTLE` record.
pub fn decode_cpu_loss(v: KernelRecordView<'_>) -> Result<(LossEvent, u64), NativeError> {
    if !v.valid() {
        return Err(NativeError::RingMalformed);
    }
    let rec_type = v.u32_at(0).ok_or(NativeError::RingMalformed)?;
    let base = match rec_type {
        PERF_RECORD_LOST => 24,
        PERF_RECORD_LOST_SAMPLES => 16,
        PERF_RECORD_THROTTLE | PERF_RECORD_UNTHROTTLE => 32,
        _ => return Err(NativeError::RingMalformed),
    };
    let size = v.len();
    if size != base && size != base + 24 {
        return Err(NativeError::RingMalformed);
    }
    let mut timestamp = 0u64;
    if size == base + 24 {
        if v.u32_at(size - 4) != Some(0) {
            return Err(NativeError::RingMalformed);
        }
        timestamp = v.u64_at(size - 16).ok_or(NativeError::RingMalformed)?;
    }
    let loss = match rec_type {
        PERF_RECORD_LOST => LossEvent {
            count: v.u64_at(16).ok_or(NativeError::RingMalformed)?,
            reason: Reason::RecordsLost,
            throttle: None,
        },
        PERF_RECORD_LOST_SAMPLES => LossEvent {
            count: v.u64_at(8).ok_or(NativeError::RingMalformed)?,
            reason: Reason::SamplesLost,
            throttle: None,
        },
        PERF_RECORD_THROTTLE | PERF_RECORD_UNTHROTTLE => {
            let reason = if rec_type == PERF_RECORD_UNTHROTTLE {
                Reason::Unthrottled
            } else {
                Reason::Throttled
            };
            timestamp = v.u64_at(8).ok_or(NativeError::RingMalformed)?;
            LossEvent {
                count: 0,
                reason,
                throttle: Some(ThrottleEvidence {
                    reason,
                    event_id: v.u64_at(16).ok_or(NativeError::RingMalformed)?,
                    stream_id: v.u64_at(24).ok_or(NativeError::RingMalformed)?,
                }),
            }
        }
        _ => return Err(NativeError::RingMalformed),
    };
    if !loss.valid() {
        return Err(NativeError::RingMalformed);
    }
    Ok((loss, timestamp))
}

/// Decodes a `PERF_RECORD_MMAP2` sideband record reading ONLY fixed numeric offsets.
/// The mapped filename bytes are NEVER read, copied, logged, or hashed (`C10-2`, `D10.2-1`, `R08-1`).
pub fn decode_mmap2(
    v: KernelRecordView<'_>,
    task: &TaskKey,
    domain: &NativeClockDomain,
    approved_builds: &[String],
) -> Result<Option<SanitizedEvent>, NativeError> {
    let size = v.len();
    if !v.valid()
        || v.u32_at(0) != Some(PERF_RECORD_MMAP2)
        || !(MMAP2_MIN_BYTES..=MMAP2_MAX_BYTES).contains(&size)
        || !size.is_multiple_of(8)
        || (v.u16_at(4).unwrap_or(0) & PERF_MISC_CPUMODE_MASK) != PERF_MISC_USER
    {
        return Err(NativeError::RingMalformed);
    }
    let pid = v.u32_at(8).ok_or(NativeError::RingMalformed)?;
    let tid = v.u32_at(12).ok_or(NativeError::RingMalformed)?;
    if pid != task.tgid || tid != task.tid {
        return Err(NativeError::TargetIdentity);
    }
    // sample_id trailer at end: pid(4), tid(4), time(8), cpu(4), res(4).
    if v.u32_at(size - 24) != Some(pid) || v.u32_at(size - 20) != Some(tid) {
        return Err(NativeError::RingMalformed);
    }
    let at_ns = v.u64_at(size - 16).ok_or(NativeError::RingMalformed)?;
    let cpu = v.u32_at(size - 8).ok_or(NativeError::RingMalformed)?;
    let start = v.u64_at(16).ok_or(NativeError::RingMalformed)?;
    let length = v.u64_at(24).ok_or(NativeError::RingMalformed)?;
    let pgoff = v.u64_at(32).ok_or(NativeError::RingMalformed)?;
    if at_ns == 0
        || length == 0
        || start == 0
        || start > USER_SPACE_END
        || length > USER_SPACE_END - start
        || pgoff > u64::MAX - length
    {
        return Err(NativeError::RingMalformed);
    }
    let prot = v.u32_at(64).ok_or(NativeError::RingMalformed)?;
    if (prot & PROT_EXEC) == 0 {
        return Ok(None);
    }
    let misc = v.u16_at(4).ok_or(NativeError::RingMalformed)?;
    let mut update = MappingUpdate {
        process: task.process_key(),
        start,
        end: start + length,
        file_offset: 0,
        build_id: None,
        reason: None,
        snapshot: false,
        since_ns: 0,
        confirm: false,
    };
    if (misc & PERF_MISC_MMAP_BUILD_ID) != 0 {
        let n = usize::from(v.byte_at(40).ok_or(NativeError::RingMalformed)?);
        if n == 0 || n > MMAP2_BUILD_ID_MAX_BYTES {
            return Err(NativeError::RingMalformed);
        }
        let mut raw = [0u8; MMAP2_BUILD_ID_MAX_BYTES];
        for (i, slot) in raw.iter_mut().take(n).enumerate() {
            *slot = v.byte_at(44 + i).ok_or(NativeError::RingMalformed)?;
        }
        let id = hex_lower(&raw[..n]);
        if approved_builds.iter().any(|b| b == &id) {
            update.build_id = Some(id);
            update.file_offset = pgoff;
        } else {
            update.reason = Some(FrameReason::BuildNotApproved);
        }
    } else if v.u32_at(40) == Some(0) && v.u32_at(44) == Some(0) && v.u64_at(48) == Some(0) {
        // Anonymous executable mapping (e.g. JIT code).
        update.reason = Some(FrameReason::JitOrAnonymousMapUnavailable);
    } else {
        update.reason = Some(FrameReason::BuildNotApproved);
    }
    Ok(Some(SanitizedEvent {
        time_ns: at_ns,
        cpu,
        sequence: 0,
        domain: domain.clone(),
        task: None,
        payload: SanitizedPayload::MappingUpdate(update),
    }))
}

/// Decodes any record from a task-scoped CPU perf ring (`C10-2`, `D10.2-1`).
/// `PERF_RECORD_COMM` name bytes are NEVER copied or inspected — only `PERF_MISC_COMM_EXEC`
/// is checked to detect same-file `exec()`.
pub fn decode_cpu_record(
    v: KernelRecordView<'_>,
    task: &TaskKey,
    domain: &NativeClockDomain,
    method: SamplingMethod,
    max_frames: u16,
    approved_builds: &[String],
) -> Result<Option<SanitizedEvent>, NativeError> {
    if !v.valid() {
        return Err(NativeError::RingMalformed);
    }
    match v.u32_at(0).ok_or(NativeError::RingMalformed)? {
        PERF_RECORD_SAMPLE => {
            let sample = decode_cpu_sample(v, method, max_frames)?;
            if v.u32_at(16) != Some(task.tgid) || v.u32_at(20) != Some(task.tid) {
                return Err(NativeError::TargetIdentity);
            }
            let time_ns = v.u64_at(24).ok_or(NativeError::RingMalformed)?;
            let cpu = v.u32_at(32).ok_or(NativeError::RingMalformed)?;
            Ok(Some(SanitizedEvent {
                time_ns,
                cpu,
                sequence: 0,
                domain: domain.clone(),
                task: Some(task.clone()),
                payload: SanitizedPayload::CpuSample(sample),
            }))
        }
        rec @ (PERF_RECORD_LOST
        | PERF_RECORD_LOST_SAMPLES
        | PERF_RECORD_THROTTLE
        | PERF_RECORD_UNTHROTTLE) => {
            let base = match rec {
                PERF_RECORD_LOST => 24,
                PERF_RECORD_LOST_SAMPLES => 16,
                _ => 32,
            };
            if v.len() != base + 24 {
                return Err(NativeError::RingMalformed);
            }
            let (loss, time_ns) = decode_cpu_loss(v)?;
            let cpu = v.u32_at(v.len() - 8).ok_or(NativeError::RingMalformed)?;
            Ok(Some(SanitizedEvent {
                time_ns,
                cpu,
                sequence: 0,
                domain: domain.clone(),
                task: None,
                payload: SanitizedPayload::Loss(loss),
            }))
        }
        PERF_RECORD_COMM => {
            if v.len() < 41 {
                return Err(NativeError::RingMalformed);
            }
            if (v.u16_at(4).unwrap_or(0) & PERF_MISC_COMM_EXEC) != 0 {
                return Err(NativeError::TargetIdentity);
            }
            Ok(None)
        }
        PERF_RECORD_MMAP2 => decode_mmap2(v, task, domain, approved_builds),
        PERF_RECORD_FORK | PERF_RECORD_EXIT => {
            if v.len() != 56 {
                return Err(NativeError::RingMalformed);
            }
            Err(NativeError::ThreadCoverageChanged)
        }
        _ => Err(NativeError::RingMalformed),
    }
}

/// Decodes a tracepoint `PERF_RECORD_SAMPLE` from a scheduler ring, reading ONLY allowlisted
/// numeric offsets from `layout` and filtering to `authorized_tasks` BEFORE buffering (`C10-2`,
/// `O39-1`). Command name bytes (`prev_comm`, `next_comm`, `comm`) are NEVER read!
pub fn decode_scheduler_record(
    v: KernelRecordView<'_>,
    layout: &NumericLayout,
    domain: &NativeClockDomain,
    authorized_tasks: &[TaskKey],
) -> Result<Option<SanitizedEvent>, NativeError> {
    if !v.valid()
        || v.u32_at(0) != Some(PERF_RECORD_SAMPLE)
        || v.len() < 44
        || v.u32_at(28) != Some(0)
    {
        return Err(NativeError::RingMalformed);
    }
    let count = v.u64_at(32).ok_or(NativeError::RingMalformed)?;
    if count > MAX_CALLCHAIN_FRAMES as u64 || count > ((v.len() - 44) / 8) as u64 {
        return Err(NativeError::RingMalformed);
    }
    let raw = 44 + (count as usize) * 8;
    let raw_size = v.u32_at(raw - 4).ok_or(NativeError::RingMalformed)? as usize;
    if raw_size < layout.raw_size || raw + raw_size > v.len() || v.len() - (raw + raw_size) > 7 {
        return Err(NativeError::RingMalformed);
    }
    let lookup_task = |pid: u32| -> Option<TaskKey> {
        if pid == 0 || pid > i32::MAX as u32 {
            return None;
        }
        authorized_tasks.iter().find(|t| t.tid == pid).cloned()
    };
    let time_ns = v.u64_at(16).ok_or(NativeError::RingMalformed)?;
    let cpu = v.u32_at(24).ok_or(NativeError::RingMalformed)?;

    match layout.kind {
        SchedulerKind::SchedSwitch => {
            let prev_pid = v
                .u32_at(raw + layout.prev_pid.offset)
                .ok_or(NativeError::RingMalformed)?;
            let next_pid = v
                .u32_at(raw + layout.next_pid.offset)
                .ok_or(NativeError::RingMalformed)?;
            let previous = lookup_task(prev_pid);
            let next = lookup_task(next_pid);
            if previous.is_none() && next.is_none() {
                // Foreign/idle switch filtered out BEFORE buffering (`O39-1`).
                return Ok(None);
            }
            let mut sw = SchedulerSwitch {
                previous,
                next,
                previous_state: 0,
                previous_state_unknown: false,
                preempted: false,
                switch_out_callchain: Vec::new(),
                missing_callchain: None,
            };
            if sw.previous.is_some() {
                let state = v
                    .u64_at(raw + layout.prev_state.offset)
                    .ok_or(NativeError::RingMalformed)?;
                let classified = classify_prev_state(layout.kernel, state);
                sw.previous_state = state;
                sw.preempted = classified.preempted;
                sw.previous_state_unknown = classified.unknown;
                sw.missing_callchain = Some(Reason::MissingSwitchCallchain);

                let limit = if layout.max_frames == 0 {
                    127usize
                } else {
                    usize::from(layout.max_frames)
                };
                let mut ctx = CallchainContext::Kernel;
                let mut truncated = count >= limit as u64;
                let mut unresolved = false;
                for n in 0..(count as usize) {
                    let ip = v.u64_at(40 + n * 8).ok_or(NativeError::RingMalformed)?;
                    if let Some(marker) = callchain_marker(ip) {
                        ctx = marker;
                        continue;
                    }
                    if ctx == CallchainContext::User {
                        if !safe_user_ip(ip) {
                            unresolved = true;
                            continue;
                        }
                        if sw.switch_out_callchain.len() < limit {
                            sw.switch_out_callchain.push(CallchainEntry::from_ip(ip));
                        } else {
                            truncated = true;
                        }
                    }
                }
                if !sw.switch_out_callchain.is_empty() {
                    sw.missing_callchain = None;
                    if unresolved {
                        sw.missing_callchain = Some(Reason::FrameUnresolved);
                    }
                    if truncated {
                        sw.missing_callchain = Some(Reason::CallchainTruncated);
                    }
                }
            }
            Ok(Some(SanitizedEvent {
                time_ns,
                cpu,
                sequence: 0,
                domain: domain.clone(),
                task: None,
                payload: SanitizedPayload::SchedulerSwitch(sw),
            }))
        }
        SchedulerKind::SchedWakeup | SchedulerKind::SchedWakeupNew => {
            let pid = v
                .u32_at(raw + layout.wakeup_pid.offset)
                .ok_or(NativeError::RingMalformed)?;
            let Some(target) = lookup_task(pid) else {
                // Foreign wakeup filtered out BEFORE buffering (`O39-1`).
                return Ok(None);
            };
            let target_cpu = v
                .u32_at(raw + layout.target_cpu.offset)
                .ok_or(NativeError::RingMalformed)?;
            if target_cpu > i32::MAX as u32 {
                return Err(NativeError::RingMalformed);
            }
            Ok(Some(SanitizedEvent {
                time_ns,
                cpu,
                sequence: 0,
                domain: domain.clone(),
                task: Some(target.clone()),
                payload: SanitizedPayload::SchedulerWakeup(SchedulerWakeup { target, target_cpu }),
            }))
        }
    }
}
