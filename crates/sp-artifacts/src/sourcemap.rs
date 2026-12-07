// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned, inert Source Map v3 & indexed-map VLQ decoder, sanitizer, and JavaScript
//! exception stack parser (`C07-1`, `D9-5`, `O7-1`).
//!
//! Never fetches runtime URLs, remote section maps, symbols, or sources.

use std::collections::BTreeMap;
use std::io::Read;

use serde_json::{Map, Value};
use sp_model::{Cause, Fault, InvalidReason, SanitizedFrame};

/// Maximum source-map document size in bytes (32 MiB, `C07-1`).
pub const MAX_BYTES: usize = 32 << 20;
/// Maximum source files or sections per bundle (`C07-1`).
pub const MAX_FILES: usize = 1024;
/// Maximum section nesting depth (`C07-1`).
pub const MAX_DEPTH: usize = 8;
/// Maximum decoded mapping segments per bundle (`C07-1`).
pub const MAX_SEGMENTS: usize = 1 << 20;
/// Maximum bytes returned for one line of private source context.
pub const MAX_SOURCE_CONTEXT_BYTES: usize = 4096;
/// Maximum parsed frames per JavaScript exception stack (`O7-1`).
pub const MAX_STACK_FRAMES: usize = 64;
/// Maximum raw stack string bytes accepted by the JS stack parser (`O7-1`).
pub const MAX_STACK_BYTES: usize = 64 << 10;

/// Fixed, content-free errors returned by source-map decoding and lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMapError {
    /// Malformed JSON, invalid VLQ, unsafe path, remote URL, or invalid map structure.
    Invalid,
    /// Size, file count, nesting depth, or segment budget exceeded.
    Limit,
    /// Invalid generated position (for example, line 0).
    Position,
}

impl std::fmt::Display for SourceMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceMapError::Invalid => f.write_str("invalid source map"),
            SourceMapError::Limit => f.write_str("source map limit exceeded"),
            SourceMapError::Position => f.write_str("invalid generated position"),
        }
    }
}

impl std::error::Error for SourceMapError {}

impl From<SourceMapError> for Fault {
    fn from(err: SourceMapError) -> Self {
        match err {
            SourceMapError::Invalid | SourceMapError::Position => {
                Fault::from(Cause::Invalid(InvalidReason::Json))
            }
            SourceMapError::Limit => Fault::from(Cause::TooLarge),
        }
    }
}

/// Ceilings for source-map decoding. Values may tighten, never raise, the C07 ceilings.
/// Zero selects the ceiling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_files: usize,
    pub max_depth: usize,
    pub max_segments: usize,
}

impl Limits {
    fn effective(self) -> Limits {
        Limits {
            max_bytes: if self.max_bytes == 0 || self.max_bytes > MAX_BYTES {
                MAX_BYTES
            } else {
                self.max_bytes
            },
            max_files: if self.max_files == 0 || self.max_files > MAX_FILES {
                MAX_FILES
            } else {
                self.max_files
            },
            max_depth: if self.max_depth == 0 || self.max_depth > MAX_DEPTH {
                MAX_DEPTH
            } else {
                self.max_depth
            },
            max_segments: if self.max_segments == 0 || self.max_segments > MAX_SEGMENTS {
                MAX_SEGMENTS
            } else {
                self.max_segments
            },
        }
    }
}

/// Safe project-relative source identity and optional symbol name.
/// Lines are 1-based; columns are 0-based UTF-16 code-unit offsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Position {
    pub source_id: String,
    pub name: String,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug)]
struct Segment {
    line: u32,
    column: u32,
    position: Option<Position>,
}

#[derive(Clone, Debug)]
struct Section {
    line: u32,
    column: u32,
    child: SourceMap,
}

/// Decoded, indexed Source Map v3 document (flat or indexed sections).
#[derive(Clone, Debug, Default)]
pub struct SourceMap {
    segments: Vec<Segment>,
    sections: Vec<Section>,
}

impl SourceMap {
    /// Decodes a Source Map v3 document from a reader, consuming at most `max_bytes + 1` bytes.
    pub fn decode<R: Read>(input: R, limits: Limits) -> Result<SourceMap, SourceMapError> {
        let effective = limits.effective();
        let mut buf = Vec::new();
        let mut limited = input.take((effective.max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .map_err(|_| SourceMapError::Invalid)?;
        decode_buffered(&buf, effective)
    }

    /// Decodes a Source Map v3 document from an in-memory byte slice.
    pub fn decode_bytes(raw: &[u8], limits: Limits) -> Result<SourceMap, SourceMapError> {
        decode_buffered(raw, limits.effective())
    }

    /// Looks up the greatest-lower-bound mapping on the same generated line.
    /// `generated_line` is 1-based; `generated_column` is 0-based.
    /// Never interpolates columns, crosses lines, or guesses function names.
    pub fn lookup(
        &self,
        generated_line: u32,
        generated_column: u32,
    ) -> Result<Option<Position>, SourceMapError> {
        if generated_line == 0 {
            return Err(SourceMapError::Position);
        }
        Ok(self.lookup_zero_based(generated_line - 1, generated_column))
    }

    fn lookup_zero_based(&self, mut line: u32, mut column: u32) -> Option<Position> {
        if !self.sections.is_empty() {
            let idx = self
                .sections
                .partition_point(|s| !pos_less(line, column, s.line, s.column));
            if idx == 0 {
                return None;
            }
            let sec = &self.sections[idx - 1];
            line -= sec.line;
            if line == 0 {
                column -= sec.column;
            }
            return sec.child.lookup_zero_based(line, column);
        }
        let idx = self
            .segments
            .partition_point(|s| !pos_less(line, column, s.line, s.column));
        if idx == 0 {
            return None;
        }
        let seg = &self.segments[idx - 1];
        if seg.line != line {
            return None;
        }
        seg.position.clone()
    }

    fn last(&self) -> Option<(u32, u32)> {
        if !self.sections.is_empty() {
            for sec in self.sections.iter().rev() {
                if let Some((cl, cc)) = sec.child.last() {
                    return offset_pos(sec.line, sec.column, cl, cc).ok();
                }
            }
            return None;
        }
        self.segments.last().map(|s| (s.line, s.column))
    }
}

fn pos_less(al: u32, ac: u32, bl: u32, bc: u32) -> bool {
    al < bl || (al == bl && ac < bc)
}

fn offset_pos(
    line: u32,
    column: u32,
    child_line: u32,
    child_column: u32,
) -> Result<(u32, u32), SourceMapError> {
    let l = u64::from(line) + u64::from(child_line);
    let mut c = u64::from(child_column);
    if child_line == 0 {
        c += u64::from(column);
    }
    if l >= u64::from(u32::MAX) || c > u64::from(u32::MAX) {
        return Err(SourceMapError::Invalid);
    }
    Ok((l as u32, c as u32))
}

struct Budget {
    limits: Limits,
    files: usize,
    segments: usize,
    maps: usize,
}

fn decode_buffered(raw: &[u8], limits: Limits) -> Result<SourceMap, SourceMapError> {
    if raw.len() > limits.max_bytes {
        return Err(SourceMapError::Limit);
    }
    if std::str::from_utf8(raw).is_err() {
        return Err(SourceMapError::Invalid);
    }
    // Reject duplicate keys, lone surrogates, and excessive JSON nesting.
    sp_model::validate(raw).map_err(|_| SourceMapError::Invalid)?;
    let value: Value = serde_json::from_slice(raw).map_err(|_| SourceMapError::Invalid)?;
    let mut budget = Budget {
        limits,
        files: 0,
        segments: 0,
        maps: 0,
    };
    budget.decode_value(&value, 1)
}

impl Budget {
    fn decode_value(&mut self, value: &Value, depth: usize) -> Result<SourceMap, SourceMapError> {
        if depth > self.limits.max_depth {
            return Err(SourceMapError::Limit);
        }
        self.maps += 1;
        if self.maps > self.limits.max_files {
            return Err(SourceMapError::Limit);
        }
        let obj = value.as_object().ok_or(SourceMapError::Invalid)?;
        let version = obj
            .get("version")
            .and_then(Value::as_u64)
            .ok_or(SourceMapError::Invalid)?;
        if version != 3 {
            return Err(SourceMapError::Invalid);
        }

        if let Some(sections_val) = obj.get("sections") {
            if obj.contains_key("mappings")
                || obj.contains_key("sources")
                || obj.contains_key("names")
                || obj
                    .get("sourceRoot")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                return Err(SourceMapError::Invalid);
            }
            let sections_arr = sections_val.as_array().ok_or(SourceMapError::Invalid)?;
            if sections_arr.len() > self.limits.max_files {
                return Err(SourceMapError::Limit);
            }
            let mut map = SourceMap::default();
            for sec_val in sections_arr {
                let sec_obj = sec_val.as_object().ok_or(SourceMapError::Invalid)?;
                // Remote section map URLs are strictly refused (D9-5).
                if sec_obj.contains_key("url") {
                    return Err(SourceMapError::Invalid);
                }
                let offset_obj = sec_obj
                    .get("offset")
                    .and_then(Value::as_object)
                    .ok_or(SourceMapError::Invalid)?;
                let line_u64 = offset_obj
                    .get("line")
                    .and_then(Value::as_u64)
                    .ok_or(SourceMapError::Invalid)?;
                let col_u64 = offset_obj
                    .get("column")
                    .and_then(Value::as_u64)
                    .ok_or(SourceMapError::Invalid)?;
                let line = u32::try_from(line_u64).map_err(|_| SourceMapError::Invalid)?;
                let col = u32::try_from(col_u64).map_err(|_| SourceMapError::Invalid)?;
                if line == u32::MAX {
                    return Err(SourceMapError::Invalid);
                }
                if let Some(prev) = map.sections.last() {
                    if !pos_less(prev.line, prev.column, line, col) {
                        return Err(SourceMapError::Invalid);
                    }
                    if let Some((end_line, end_col)) = prev.child.last() {
                        let (el, ec) = offset_pos(prev.line, prev.column, end_line, end_col)?;
                        if !pos_less(el, ec, line, col) {
                            return Err(SourceMapError::Invalid);
                        }
                    }
                }
                let child_val = sec_obj.get("map").ok_or(SourceMapError::Invalid)?;
                let child = self.decode_value(child_val, depth + 1)?;
                if let Some((el, ec)) = child.last() {
                    let _ = offset_pos(line, col, el, ec)?;
                }
                map.sections.push(Section {
                    line,
                    column: col,
                    child,
                });
            }
            return Ok(map);
        }

        let mappings = obj
            .get("mappings")
            .and_then(Value::as_str)
            .ok_or(SourceMapError::Invalid)?;
        let raw_sources = obj
            .get("sources")
            .and_then(Value::as_array)
            .ok_or(SourceMapError::Invalid)?;
        let source_root = match obj.get("sourceRoot") {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Err(SourceMapError::Invalid),
        };
        self.files += raw_sources.len();
        if self.files > self.limits.max_files {
            return Err(SourceMapError::Limit);
        }
        let mut sources = Vec::with_capacity(raw_sources.len());
        for s in raw_sources {
            let s_str = s.as_str().ok_or(SourceMapError::Invalid)?;
            sources.push(normalize_source_id(source_root, s_str)?);
        }

        let mut names = Vec::new();
        if let Some(names_val) = obj.get("names")
            && !names_val.is_null()
        {
            let arr = names_val.as_array().ok_or(SourceMapError::Invalid)?;
            names.reserve(arr.len());
            for item in arr {
                let name = item.as_str().ok_or(SourceMapError::Invalid)?;
                if !is_safe_text(name, 256) {
                    return Err(SourceMapError::Invalid);
                }
                names.push(name.to_owned());
            }
        }

        let mut map = SourceMap::default();
        self.decode_mappings(&mut map, mappings, &sources, &names)?;
        Ok(map)
    }

    fn decode_mappings(
        &mut self,
        map: &mut SourceMap,
        text: &str,
        sources: &[String],
        names: &[String],
    ) -> Result<(), SourceMapError> {
        let bytes = text.as_bytes();
        let mut line: u32 = 0;
        let mut column: i64 = 0;
        let mut source: i64 = 0;
        let mut original_line: i64 = 0;
        let mut original_column: i64 = 0;
        let mut name: i64 = 0;
        let mut at: usize = 0;
        let mut new_line = true;

        while at < bytes.len() {
            if bytes[at] == b';' {
                if line == u32::MAX - 1 {
                    return Err(SourceMapError::Invalid);
                }
                line += 1;
                column = 0;
                new_line = true;
                at += 1;
                continue;
            }
            if bytes[at] == b',' {
                return Err(SourceMapError::Invalid);
            }
            let mut fields = [0i64; 5];
            let mut n = 0usize;
            while at < bytes.len() && bytes[at] != b',' && bytes[at] != b';' {
                if n == fields.len() {
                    return Err(SourceMapError::Invalid);
                }
                fields[n] = decode_vlq(bytes, &mut at)?;
                n += 1;
            }
            if n != 1 && n != 4 && n != 5 {
                return Err(SourceMapError::Invalid);
            }
            let next_col = apply_delta(column, fields[0])?;
            if !new_line && next_col <= column {
                return Err(SourceMapError::Invalid);
            }
            column = next_col;
            new_line = false;

            let position = if n > 1 {
                source = apply_delta(source, fields[1])?;
                if (source as usize) >= sources.len() {
                    return Err(SourceMapError::Invalid);
                }
                original_line = apply_delta(original_line, fields[2])?;
                if original_line == i64::from(u32::MAX) {
                    return Err(SourceMapError::Invalid);
                }
                original_column = apply_delta(original_column, fields[3])?;
                let sym_name = if n == 5 {
                    name = apply_delta(name, fields[4])?;
                    if (name as usize) >= names.len() {
                        return Err(SourceMapError::Invalid);
                    }
                    names[name as usize].clone()
                } else {
                    String::new()
                };
                Some(Position {
                    source_id: sources[source as usize].clone(),
                    name: sym_name,
                    line: (original_line as u32) + 1,
                    column: original_column as u32,
                })
            } else {
                None
            };

            self.segments += 1;
            if self.segments > self.limits.max_segments {
                return Err(SourceMapError::Limit);
            }
            map.segments.push(Segment {
                line,
                column: column as u32,
                position,
            });

            if at < bytes.len() && bytes[at] == b',' {
                at += 1;
                if at == bytes.len() || bytes[at] == b';' {
                    return Err(SourceMapError::Invalid);
                }
            }
        }
        Ok(())
    }
}

/// Decodes one signed base64-VLQ integer within `u32` magnitude.
/// Intermediate arithmetic is widened to `u64` to prevent continuation wraparound.
pub fn decode_vlq(bytes: &[u8], at: &mut usize) -> Result<i64, SourceMapError> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    while shift <= 30 {
        if *at >= bytes.len() {
            return Err(SourceMapError::Invalid);
        }
        let c = bytes[*at];
        *at += 1;
        let digit: u64 = match c {
            b'A'..=b'Z' => u64::from(c - b'A'),
            b'a'..=b'z' => u64::from(c - b'a') + 26,
            b'0'..=b'9' => u64::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(SourceMapError::Invalid),
        };
        value |= (digit & 31) << shift;
        if value > 0x1_ffff_ffff {
            return Err(SourceMapError::Invalid);
        }
        if (digit & 32) == 0 {
            let mut mag = (value >> 1) as i64;
            if (value & 1) != 0 {
                if mag == 0 {
                    return Err(SourceMapError::Invalid);
                }
                mag = -mag;
            }
            return Ok(mag);
        }
        shift += 5;
    }
    Err(SourceMapError::Invalid)
}

/// Encodes one signed integer into base64-VLQ (useful for deterministic tests and builders).
pub fn encode_vlq(value: i64, out: &mut String) {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut vlq: u64 = if value < 0 {
        ((-value) as u64) << 1 | 1
    } else {
        (value as u64) << 1
    };
    loop {
        let mut digit = (vlq & 31) as usize;
        vlq >>= 5;
        if vlq > 0 {
            digit |= 32;
        }
        out.push(B64[digit] as char);
        if vlq == 0 {
            break;
        }
    }
}

fn apply_delta(previous: i64, change: i64) -> Result<i64, SourceMapError> {
    let v = previous
        .checked_add(change)
        .ok_or(SourceMapError::Invalid)?;
    if v < 0 || v > i64::from(u32::MAX) {
        return Err(SourceMapError::Invalid);
    }
    Ok(v)
}

/// Returns `true` when `c` is a Unicode Format (`Cf`) code point (bidi overrides, zero-width
/// joiners, soft hyphen, BOM, etc.) that must not appear in inert identities.
pub(crate) fn is_unicode_format_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

pub(crate) fn is_safe_text(s: &str, max_bytes: usize) -> bool {
    if s.len() > max_bytes {
        return false;
    }
    !s.chars()
        .any(|c| c.is_control() || is_unicode_format_char(c))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_unescape(s: &str) -> Result<String, SourceMapError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SourceMapError::Invalid);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(SourceMapError::Invalid)?;
            let lo = hex_val(bytes[i + 2]).ok_or(SourceMapError::Invalid)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| SourceMapError::Invalid)
}

pub(crate) fn clean_posix_path(input: &str) -> String {
    if input.is_empty() {
        return ".".to_owned();
    }
    let rooted = input.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in input.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !rooted {
                        parts.push("..");
                    }
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if rooted {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// Validates and normalizes `(sourceRoot, source)` into a safe project-relative source ID.
pub fn normalize_source_id(root: &str, source: &str) -> Result<String, SourceMapError> {
    if source.is_empty() || !is_safe_text(source, 4096) || !is_safe_text(root, 4096) {
        return Err(SourceMapError::Invalid);
    }
    let decoded_root = path_unescape(root)?;
    let decoded_source = path_unescape(source)?;
    for part in [&decoded_root, &decoded_source] {
        if part.contains(['\\', ':', '?', '#', '%'])
            || part.starts_with('/')
            || !is_safe_text(part, 4096)
        {
            return Err(SourceMapError::Invalid);
        }
    }
    let joined = if decoded_root.is_empty() {
        decoded_source
    } else {
        format!("{decoded_root}/{decoded_source}")
    };
    let mut depth: i32 = 0;
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(SourceMapError::Invalid);
                }
            }
            _ => depth += 1,
        }
    }
    let id = clean_posix_path(&joined);
    if id == "." || id == ".." || id.len() > 4096 {
        return Err(SourceMapError::Invalid);
    }
    Ok(id)
}

/// Sanitizes an uploaded Source Map v3 document (`C07-1`, `D9-5`, `P-artifacts-2`):
///
/// 1. Validates structure, VLQ mappings, paths, and bounds via [`SourceMap::decode_bytes`].
/// 2. Strips `sourcesContent` and all unknown v3 extensions recursively across nested sections,
///    retaining ONLY `version`, `sources`, `sourceRoot`, `names`, `mappings`, and `sections`.
/// 3. When `include_sources == true`, extracts `sources`, `sourceRoot`, `sourcesContent`, and
///    `sections` into a separate private-sources canonical JSON blob.
pub fn transform_map(
    raw: &[u8],
    include_sources: bool,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Fault> {
    let _ = SourceMap::decode_bytes(
        raw,
        Limits {
            max_bytes: MAX_BYTES,
            max_files: MAX_FILES,
            max_depth: MAX_DEPTH,
            max_segments: MAX_SEGMENTS,
        },
    )?;
    let value: Value = serde_json::from_slice(raw)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let obj = value
        .as_object()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let (clean, private) = transform_document(obj, include_sources, 1)?;
    let public_raw = serde_json::to_vec(&Value::Object(clean))
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let public_canonical = sp_model::canonicalize(&public_raw)?;
    let private_canonical = if include_sources {
        let priv_raw = serde_json::to_vec(&Value::Object(private))
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        Some(sp_model::canonicalize(&priv_raw)?)
    } else {
        None
    };
    let total_len = public_canonical.len() + private_canonical.as_ref().map_or(0, Vec::len);
    if total_len > MAX_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }
    Ok((public_canonical, private_canonical))
}

type JsonObject = Map<String, Value>;

fn transform_document(
    input: &JsonObject,
    include_sources: bool,
    depth: usize,
) -> Result<(JsonObject, JsonObject), Fault> {
    if depth > MAX_DEPTH {
        return Err(Fault::from(Cause::TooLarge));
    }
    let mut clean = BTreeMap::new();
    let mut private = BTreeMap::new();
    for key in ["version", "sources", "sourceRoot", "names", "mappings"] {
        if let Some(val) = input.get(key) {
            clean.insert(key.to_owned(), val.clone());
        }
    }
    if let Some(sections_val) = input.get("sections") {
        let sections = sections_val
            .as_array()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        if sections.len() > MAX_FILES {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
        }
        let mut pub_sections = Vec::with_capacity(sections.len());
        let mut priv_sections = Vec::with_capacity(sections.len());
        for sec in sections {
            let sec_obj = sec
                .as_object()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            let offset_obj = sec_obj
                .get("offset")
                .and_then(Value::as_object)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            let line_val = offset_obj
                .get("line")
                .and_then(Value::as_u64)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            let col_val = offset_obj
                .get("column")
                .and_then(Value::as_u64)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            let mut clean_offset = Map::new();
            clean_offset.insert("column".to_owned(), Value::Number(col_val.into()));
            clean_offset.insert("line".to_owned(), Value::Number(line_val.into()));
            let offset = Value::Object(clean_offset);
            let child_obj = sec_obj
                .get("map")
                .and_then(Value::as_object)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            let (c, p) = transform_document(child_obj, include_sources, depth + 1)?;
            let mut pub_sec = Map::new();
            pub_sec.insert("map".to_owned(), Value::Object(c));
            pub_sec.insert("offset".to_owned(), offset.clone());
            pub_sections.push(Value::Object(pub_sec));
            if include_sources {
                let mut priv_sec = Map::new();
                priv_sec.insert("map".to_owned(), Value::Object(p));
                priv_sec.insert("offset".to_owned(), offset);
                priv_sections.push(Value::Object(priv_sec));
            }
        }
        clean.insert("sections".to_owned(), Value::Array(pub_sections));
        if include_sources {
            private.insert("sections".to_owned(), Value::Array(priv_sections));
        }
    }
    if include_sources {
        let mut sources_len = 0usize;
        if let Some(sources_val) = input.get("sources") {
            let arr = sources_val
                .as_array()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            sources_len = arr.len();
            private.insert("sources".to_owned(), sources_val.clone());
        }
        if let Some(content_val) = input.get("sourcesContent") {
            let arr = content_val
                .as_array()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            if arr.len() != sources_len {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
            }
            for item in arr {
                if !item.is_null() && !item.is_string() {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
                }
            }
            private.insert("sourcesContent".to_owned(), content_val.clone());
        }
        if let Some(root_val) = input.get("sourceRoot") {
            private.insert("sourceRoot".to_owned(), root_val.clone());
        }
    }
    let clean_map: Map<String, Value> = clean.into_iter().collect();
    let priv_map: Map<String, Value> = private.into_iter().collect();
    Ok((clean_map, priv_map))
}

/// Extracts one bounded source line (<= 4096 UTF-8 bytes) from a separate private-sources JSON
/// document for `(gen_line_zero_based, gen_column, source_id, source_line_1based)`.
pub fn extract_source_context(
    sources_json: &[u8],
    gen_line_zero_based: u32,
    gen_column: u32,
    source_id: &str,
    source_line_1based: u32,
) -> Option<String> {
    let val: Value = serde_json::from_slice(sources_json).ok()?;
    extract_context_from_value(
        &val,
        gen_line_zero_based,
        gen_column,
        source_id,
        source_line_1based,
        1,
    )
}

fn extract_context_from_value(
    val: &Value,
    mut line: u32,
    mut column: u32,
    source_id: &str,
    source_line_1based: u32,
    depth: usize,
) -> Option<String> {
    if depth > MAX_DEPTH || source_line_1based == 0 {
        return None;
    }
    let obj = val.as_object()?;
    if let Some(sections) = obj.get("sections").and_then(Value::as_array)
        && !sections.is_empty()
    {
        let mut selected: Option<(u32, u32, &Value)> = None;
        for sec in sections {
            let so = sec.as_object()?;
            let off = so.get("offset")?.as_object()?;
            let ol = u32::try_from(off.get("line")?.as_u64()?).ok()?;
            let oc = u32::try_from(off.get("column")?.as_u64()?).ok()?;
            if ol < line || (ol == line && oc <= column) {
                selected = Some((ol, oc, so.get("map")?));
            }
        }
        let (ol, oc, child) = selected?;
        line -= ol;
        if line == 0 {
            column -= oc;
        }
        return extract_context_from_value(
            child,
            line,
            column,
            source_id,
            source_line_1based,
            depth + 1,
        );
    }
    let sources = obj.get("sources")?.as_array()?;
    let content = obj.get("sourcesContent")?.as_array()?;
    let root = obj.get("sourceRoot").and_then(Value::as_str).unwrap_or("");
    let mut selected: Option<usize> = None;
    for (i, s) in sources.iter().enumerate() {
        let s_str = s.as_str()?;
        let normalized = normalize_source_id(root, s_str).ok()?;
        if normalized == source_id {
            if selected.is_some() {
                return None;
            }
            selected = Some(i);
        }
    }
    let idx = selected?;
    let mut text = content.get(idx)?.as_str()?;
    for _ in 1..source_line_1based {
        let pos = text.find('\n')?;
        text = &text[pos + 1..];
    }
    if let Some(pos) = text.find('\n') {
        text = &text[..pos];
    }
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.len() <= MAX_SOURCE_CONTEXT_BYTES {
        return Some(text.to_owned());
    }
    let mut end = MAX_SOURCE_CONTEXT_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    Some(text[..end].to_owned())
}

// ------------------------------------------------------------------------------------------------
// JavaScript Exception Stack Parser (`O7-1`)
// ------------------------------------------------------------------------------------------------

/// Descriptor of how a JavaScript exception's `stack` property was observed (`O7-1`).
///
/// The SDK reads `error.stack` ONLY when it is a plain own data property (never invoking
/// accessors or Proxy traps). Anything else yields zero frames and a named reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StackInput<'a> {
    /// Plain own data property holding a string value.
    OwnString(&'a str),
    /// Property is an accessor (getter) or behind a Proxy; not evaluated.
    AccessorOrProxy,
    /// Property is missing or inherited from prototype.
    Missing,
    /// Own data property is not a string.
    NonString,
}

/// Closed reason codes explaining why a JS stack yielded no frames or was truncated (`O7-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackParseReason {
    Ok,
    AccessorOrProxy,
    MissingStack,
    NonStringStack,
    EmptyStack,
    OversizedStack,
    UnrecognizedFormat,
    Truncated,
}

impl StackParseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            StackParseReason::Ok => "ok",
            StackParseReason::AccessorOrProxy => "accessor_or_proxy",
            StackParseReason::MissingStack => "missing_stack",
            StackParseReason::NonStringStack => "non_string_stack",
            StackParseReason::EmptyStack => "empty_stack",
            StackParseReason::OversizedStack => "oversized_stack",
            StackParseReason::UnrecognizedFormat => "unrecognized_format",
            StackParseReason::Truncated => "truncated",
        }
    }
}

/// Result of parsing a JavaScript exception stack (`O7-1`).
/// Never carries source code text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedStack {
    pub frames: Vec<SanitizedFrame>,
    pub reason: StackParseReason,
}

/// Parses recognized V8, JavaScriptCore, and SpiderMonkey stack lines into bounded
/// [`SanitizedFrame`] values without source text (`O7-1`).
///
/// Unreadable stacks (accessor/proxy, missing, non-string, oversized, empty, or unrecognized
/// format) yield zero frames and a named [`StackParseReason`].
pub fn parse_js_stack(input: StackInput<'_>) -> ParsedStack {
    let raw = match input {
        StackInput::OwnString(s) => s,
        StackInput::AccessorOrProxy => {
            return ParsedStack {
                frames: Vec::new(),
                reason: StackParseReason::AccessorOrProxy,
            };
        }
        StackInput::Missing => {
            return ParsedStack {
                frames: Vec::new(),
                reason: StackParseReason::MissingStack,
            };
        }
        StackInput::NonString => {
            return ParsedStack {
                frames: Vec::new(),
                reason: StackParseReason::NonStringStack,
            };
        }
    };
    if raw.trim().is_empty() {
        return ParsedStack {
            frames: Vec::new(),
            reason: StackParseReason::EmptyStack,
        };
    }
    if raw.len() > MAX_STACK_BYTES {
        return ParsedStack {
            frames: Vec::new(),
            reason: StackParseReason::OversizedStack,
        };
    }

    let mut frames = Vec::new();
    let mut truncated = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(frame) = parse_v8_line(trimmed).or_else(|| parse_jsc_sm_line(trimmed)) {
            if frames.len() >= MAX_STACK_FRAMES {
                truncated = true;
                break;
            }
            frames.push(frame);
        }
    }
    if frames.is_empty() {
        return ParsedStack {
            frames,
            reason: StackParseReason::UnrecognizedFormat,
        };
    }
    ParsedStack {
        frames,
        reason: if truncated {
            StackParseReason::Truncated
        } else {
            StackParseReason::Ok
        },
    }
}

fn sanitize_frame_location(raw_loc: &str) -> Option<(String, u32, Option<u32>)> {
    let loc = raw_loc.trim();
    if loc.is_empty() {
        return None;
    }
    // Try `file:line:col` first, then `file:line`.
    let (before_last, last) = loc.rsplit_once(':')?;
    let last_num = last.parse::<u32>().ok()?;
    let (file_raw, line, col) = if let Some((file_part, mid)) = before_last.rsplit_once(':')
        && let Ok(line_num) = mid.parse::<u32>()
    {
        (file_part, line_num, Some(last_num))
    } else {
        (before_last, last_num, None)
    };
    if line == 0 {
        return None;
    }
    let artifact_id = sanitize_artifact_ref(file_raw)?;
    Some((artifact_id, line, col))
}

fn sanitize_artifact_ref(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    // Strip scheme + authority if a runtime URL appeared in the stack, keeping only a safe
    // project-relative path (never an absolute path, traversal, or URL).
    if let Some(pos) = s.find("://") {
        let rest = &s[pos + 3..];
        let slash = rest.find('/')?;
        s = &rest[slash + 1..];
    }
    if let Some(pos) = s.find(['?', '#']) {
        s = &s[..pos];
    }
    s = s.trim_start_matches('/');
    if s.is_empty() {
        return None;
    }
    normalize_source_id("", s).ok()
}

fn sanitize_fn_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !is_safe_text(trimmed, 256) {
        return String::new();
    }
    trimmed.to_owned()
}

fn parse_v8_line(line: &str) -> Option<SanitizedFrame> {
    let rest = line.strip_prefix("at ")?.trim();
    let (is_async, rest) = if let Some(after) = rest.strip_prefix("async ") {
        (true, after.trim())
    } else {
        (false, rest)
    };
    let (func, loc) = if rest.ends_with(')')
        && let Some(open) = rest.rfind('(')
    {
        let fn_part = rest[..open].trim();
        let loc_part = &rest[open + 1..rest.len() - 1];
        (sanitize_fn_name(fn_part), loc_part)
    } else {
        (String::new(), rest)
    };
    let (artifact_id, line_num, col) = sanitize_frame_location(loc)?;
    Some(SanitizedFrame {
        module_id: artifact_id.clone(),
        function: func,
        artifact_id,
        line: line_num,
        column: col,
        in_app: true,
        is_async,
    })
}

fn parse_jsc_sm_line(line: &str) -> Option<SanitizedFrame> {
    let (fn_part, loc_part) = line.split_once('@')?;
    let (is_async, fn_clean) = if let Some(after) = fn_part.trim().strip_prefix("async ") {
        (true, after)
    } else {
        (false, fn_part)
    };
    let (artifact_id, line_num, col) = sanitize_frame_location(loc_part)?;
    Some(SanitizedFrame {
        module_id: artifact_id.clone(),
        function: sanitize_fn_name(fn_clean),
        artifact_id,
        line: line_num,
        column: col,
        in_app: true,
        is_async,
    })
}
