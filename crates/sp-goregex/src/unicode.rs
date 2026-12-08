// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Edition-accurate Unicode classification, case conversion, case folding, and
//! character-class table lookups for Go 1.23, Go 1.24, and Go 1.26.

use crate::unicode_data::{
    CASE_ORBIT_123, CASE_RANGES_123, CATEGORIES_123, CATEGORIES_126, CATEGORY_ALIASES_126,
    CaseRange, DIGIT_123, DIGIT_126, FOLD_CATEGORIES_123, FOLD_CATEGORIES_126, FOLD_SCRIPTS_123,
    FOLD_SCRIPTS_126, LETTER_123, LETTER_126, Range, SCRIPTS_123, SCRIPTS_126, WHITE_SPACE_123,
    WHITE_SPACE_126, table_slice,
};

/// Maximum valid Unicode scalar/rune value.
pub const MAX_RUNE: u32 = 0x10_FFFF;

/// Pinned Go `regexp` / `unicode` edition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Edition {
    /// Go 1.23 (`promql-prometheus-3.1.0`, Unicode 15.0.0, includes 3.1.0 `fold_quirk`).
    Go123,
    /// Go 1.24 (`logql-loki-3.5.2`, Unicode 15.0.0).
    Go124,
    /// Go 1.26 (`promql-prometheus-3.13.5`, Unicode 15.0.0 + `Cn`/`LC`/aliases/`ASCII`/`Assigned`).
    Go126,
}

impl Edition {
    /// Resolves an edition from a Soundpost pinned profile ID.
    pub fn from_profile_id(id: &str) -> Option<Self> {
        match id {
            "promql-prometheus-3.1.0" => Some(Self::Go123),
            "logql-loki-3.5.2" => Some(Self::Go124),
            "promql-prometheus-3.13.5" => Some(Self::Go126),
            _ => None,
        }
    }
}

/// Checks membership of `r` in a sorted slice of `(lo, hi, stride)` Unicode ranges.
pub fn is_in_ranges(r: u32, ranges: &[Range]) -> bool {
    let mut lo = 0usize;
    let mut hi = ranges.len();
    while lo < hi {
        let m = lo + (hi - lo) / 2;
        let (rlo, rhi, stride) = ranges[m];
        if r >= rlo && r <= rhi {
            return stride == 1 || (r - rlo).is_multiple_of(stride);
        }
        if r < rlo {
            hi = m;
        } else {
            lo = m + 1;
        }
    }
    false
}

/// Reports whether `r` is a Unicode letter in `edition`.
pub fn is_letter(edition: Edition, r: u32) -> bool {
    if r <= 0x7F {
        return (r as u8).is_ascii_alphabetic();
    }
    let tid = match edition {
        Edition::Go123 | Edition::Go124 => LETTER_123,
        Edition::Go126 => LETTER_126,
    };
    is_in_ranges(r, table_slice(tid))
}

/// Reports whether `r` is a Unicode decimal digit (`Nd`) in `edition`.
pub fn is_digit(edition: Edition, r: u32) -> bool {
    if r <= 0x7F {
        return (r as u8).is_ascii_digit();
    }
    let tid = match edition {
        Edition::Go123 | Edition::Go124 => DIGIT_123,
        Edition::Go126 => DIGIT_126,
    };
    is_in_ranges(r, table_slice(tid))
}

/// Reports whether `r` is Unicode whitespace in `edition` (matching Go `unicode.IsSpace`).
pub fn is_space(edition: Edition, r: u32) -> bool {
    if r <= 0xFF {
        return matches!(r, 0x09..=0x0D | 0x20 | 0x85 | 0xA0);
    }
    let tid = match edition {
        Edition::Go123 | Edition::Go124 => WHITE_SPACE_123,
        Edition::Go126 => WHITE_SPACE_126,
    };
    is_in_ranges(r, table_slice(tid))
}

/// Reports whether `r` is printable in `edition` (matching Go `unicode.IsPrint`:
/// ASCII `0x20..=0x7E`, Latin-1 `0xA1..=0xFF` except `0xAD`, or categories `L|M|N|P|S`).
pub fn is_print(edition: Edition, r: u32) -> bool {
    if r <= 0xFF {
        return (0x20..=0x7E).contains(&r) || ((0xA1..=0xFF).contains(&r) && r != 0xAD);
    }
    let cats = match edition {
        Edition::Go123 | Edition::Go124 => CATEGORIES_123,
        Edition::Go126 => CATEGORIES_126,
    };
    for name in ["L", "M", "N", "P", "S"] {
        if let Some(tid) = lookup_str_id(cats, name)
            && is_in_ranges(r, table_slice(tid))
        {
            return true;
        }
    }
    false
}

fn lookup_case_range(r: u32, ranges: &[CaseRange]) -> Option<&CaseRange> {
    let mut lo = 0usize;
    let mut hi = ranges.len();
    while lo < hi {
        let m = lo + (hi - lo) / 2;
        let cr = &ranges[m];
        if r >= cr.0 && r <= cr.1 {
            return Some(cr);
        }
        if r < cr.0 {
            hi = m;
        } else {
            lo = m + 1;
        }
    }
    None
}

fn convert_case(case_idx: usize, r: u32, cr: &CaseRange) -> u32 {
    let delta = match case_idx {
        0 => cr.2, // UpperCase
        1 => cr.3, // LowerCase
        _ => cr.4, // TitleCase
    };
    if delta > MAX_RUNE as i32 {
        // UpperLower alternating sequence
        return cr.0 + (((r - cr.0) & !1) | (case_idx as u32 & 1));
    }
    ((r as i32) + delta) as u32
}

/// Converts `r` to upper case using `edition`'s Unicode case table.
pub fn to_upper_rune(_edition: Edition, r: u32) -> u32 {
    if r <= 0x7F {
        if (r as u8).is_ascii_lowercase() {
            return r - (b'a' - b'A') as u32;
        }
        return r;
    }
    match lookup_case_range(r, CASE_RANGES_123) {
        Some(cr) => convert_case(0, r, cr),
        None => r,
    }
}

/// Converts `r` to lower case using `edition`'s Unicode case table.
pub fn to_lower_rune(_edition: Edition, r: u32) -> u32 {
    if r <= 0x7F {
        if (r as u8).is_ascii_uppercase() {
            return r + (b'a' - b'A') as u32;
        }
        return r;
    }
    match lookup_case_range(r, CASE_RANGES_123) {
        Some(cr) => convert_case(1, r, cr),
        None => r,
    }
}

/// Converts `r` to title case using `edition`'s Unicode case table.
pub fn to_title_rune(_edition: Edition, r: u32) -> u32 {
    if r <= 0x7F {
        if (r as u8).is_ascii_lowercase() {
            return r - (b'a' - b'A') as u32;
        }
        return r;
    }
    match lookup_case_range(r, CASE_RANGES_123) {
        Some(cr) => convert_case(2, r, cr),
        None => r,
    }
}

/// Maps `s` to upper case using `edition`'s Unicode table.
pub fn to_upper(edition: Edition, s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mapped = to_upper_rune(edition, ch as u32);
        out.push(char::from_u32(mapped).unwrap_or('\u{FFFD}'));
    }
    out
}

/// Maps `s` to lower case using `edition`'s Unicode table.
pub fn to_lower(edition: Edition, s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mapped = to_lower_rune(edition, ch as u32);
        out.push(char::from_u32(mapped).unwrap_or('\u{FFFD}'));
    }
    out
}

/// Maps `s` to title case using `edition`'s Unicode table.
pub fn to_title(edition: Edition, s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mapped = to_title_rune(edition, ch as u32);
        out.push(char::from_u32(mapped).unwrap_or('\u{FFFD}'));
    }
    out
}

/// Maps raw bytes (possibly containing invalid UTF-8) through a rune mapper, replacing invalid
/// UTF-8 sequences with `U+FFFD` identically to Go `strings.Map`.
pub fn map_bytes_utf8<F: Fn(u32) -> u32>(bytes: &[u8], f: F) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let (r, w) = decode_rune_bytes(&bytes[i..]);
        let mapped = f(r);
        out.push(char::from_u32(mapped).unwrap_or('\u{FFFD}'));
        i += w;
    }
    out
}

/// Decodes one UTF-8 rune from `bytes` identically to Go `utf8.DecodeRune`:
/// invalid byte sequences decode to `(0xFFFD, 1)`.
#[inline]
pub fn decode_rune_bytes(bytes: &[u8]) -> (u32, usize) {
    if bytes.is_empty() {
        return (0xFFFD, 0);
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return (b0 as u32, 1);
    }
    if (0xC2..=0xDF).contains(&b0) {
        if bytes.len() >= 2 && (bytes[1] & 0xC0) == 0x80 {
            let r = (((b0 & 0x1F) as u32) << 6) | ((bytes[1] & 0x3F) as u32);
            return (r, 2);
        }
        return (0xFFFD, 1);
    }
    if (0xE0..=0xEF).contains(&b0) {
        if bytes.len() >= 3 && (bytes[1] & 0xC0) == 0x80 && (bytes[2] & 0xC0) == 0x80 {
            let b1 = bytes[1];
            let valid = match b0 {
                0xE0 => b1 >= 0xA0,
                0xED => b1 <= 0x9F, // reject UTF-16 surrogates U+D800..U+DFFF
                _ => true,
            };
            if valid {
                let r = (((b0 & 0x0F) as u32) << 12)
                    | (((b1 & 0x3F) as u32) << 6)
                    | ((bytes[2] & 0x3F) as u32);
                return (r, 3);
            }
        }
        return (0xFFFD, 1);
    }
    if (0xF0..=0xF4).contains(&b0) {
        if bytes.len() >= 4
            && (bytes[1] & 0xC0) == 0x80
            && (bytes[2] & 0xC0) == 0x80
            && (bytes[3] & 0xC0) == 0x80
        {
            let b1 = bytes[1];
            let valid = match b0 {
                0xF0 => b1 >= 0x90,
                0xF4 => b1 <= 0x8F,
                _ => true,
            };
            if valid {
                let r = (((b0 & 0x07) as u32) << 18)
                    | (((b1 & 0x3F) as u32) << 12)
                    | (((bytes[2] & 0x3F) as u32) << 6)
                    | ((bytes[3] & 0x3F) as u32);
                return (r, 4);
            }
        }
        return (0xFFFD, 1);
    }
    (0xFFFD, 1)
}

/// Go `unicode.SimpleFold` for `edition`.
pub fn simple_fold(edition: Edition, r: u32) -> u32 {
    if r > MAX_RUNE {
        return r;
    }
    if r < 128 {
        if (r as u8).is_ascii_uppercase() {
            return r + (b'a' - b'A') as u32;
        }
        if (r as u8).is_ascii_lowercase() {
            return match r as u8 {
                b'k' => 0x212A, // Kelvin sign K
                b's' => 0x017F, // Latin small letter long s ſ
                _ => r - (b'a' - b'A') as u32,
            };
        }
        return r;
    }
    // Check explicit multi-element caseOrbit first
    if let Ok(idx) = CASE_ORBIT_123.binary_search_by_key(&r, |&(from, _)| from) {
        return CASE_ORBIT_123[idx].1;
    }
    let l = to_lower_rune(edition, r);
    if l != r {
        return l;
    }
    to_upper_rune(edition, r)
}

/// Go `strings.EqualFold` using `edition`'s `simple_fold` (operates on arbitrary byte slices,
/// decoding invalid UTF-8 as `U+FFFD` identically to Go).
pub fn equal_fold_bytes(edition: Edition, mut s: &[u8], mut t: &[u8]) -> bool {
    while !s.is_empty() && !t.is_empty() {
        let (sr, sw) = decode_rune_bytes(s);
        let (tr, tw) = decode_rune_bytes(t);
        s = &s[sw..];
        t = &t[tw..];
        if sr == tr {
            continue;
        }
        let (mut a, b) = if sr < tr { (sr, tr) } else { (tr, sr) };
        if b < 0x80 {
            if (b'A' as u32..=b'Z' as u32).contains(&a) && b == a + (b'a' - b'A') as u32 {
                continue;
            }
            return false;
        }
        let mut r = simple_fold(edition, a);
        while r != a && r < b {
            r = simple_fold(edition, r);
        }
        if r != b {
            return false;
        }
        let _ = a;
        a = r;
        let _ = a;
    }
    s.is_empty() && t.is_empty()
}

// ---------------------------------------------------------------------------
// Character class range helpers (sorted disjoint inclusive `(lo, hi)` pairs)
// ---------------------------------------------------------------------------

/// Appends all inclusive `(lo, hi)` spans from a strided Go Unicode range table.
pub fn expand_table_ranges(table: &[Range], out: &mut Vec<(u32, u32)>) {
    for &(lo, hi, stride) in table {
        if stride == 1 {
            out.push((lo, hi));
        } else {
            let mut r = lo;
            while r <= hi {
                out.push((r, r));
                match r.checked_add(stride) {
                    Some(next) => r = next,
                    None => break,
                }
            }
        }
    }
}

/// Sorts and merges overlapping/adjacent `(lo, hi)` inclusive rune ranges.
pub fn clean_ranges(ranges: &mut Vec<(u32, u32)>) {
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut w = 0usize;
    for i in 0..ranges.len() {
        let (lo, hi) = ranges[i];
        if w > 0 && lo <= ranges[w - 1].1.saturating_add(1) {
            if hi > ranges[w - 1].1 {
                ranges[w - 1].1 = hi;
            }
        } else {
            ranges[w] = (lo, hi);
            w += 1;
        }
    }
    ranges.truncate(w);
}

/// Negates a cleaned sorted disjoint list of inclusive `(lo, hi)` ranges over `0..=MAX_RUNE`.
pub fn negate_ranges(cleaned: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(cleaned.len() + 1);
    let mut next_lo = 0u32;
    for &(lo, hi) in cleaned {
        if next_lo < lo {
            out.push((next_lo, lo - 1));
        }
        if hi >= MAX_RUNE {
            return out;
        }
        next_lo = hi + 1;
    }
    if next_lo <= MAX_RUNE {
        out.push((next_lo, MAX_RUNE));
    }
    out
}

/// Appends the case-fold closure of `[lo, hi]` for `edition` into `out`.
pub fn append_folded_range(edition: Edition, lo: u32, hi: u32, out: &mut Vec<(u32, u32)>) {
    const MIN_FOLD: u32 = 0x0041;
    const MAX_FOLD: u32 = 0x1E943;

    if lo <= MIN_FOLD && hi >= MAX_FOLD {
        out.push((lo, hi));
        return;
    }
    if hi < MIN_FOLD || lo > MAX_FOLD {
        out.push((lo, hi));
        return;
    }
    let mut cur_lo = lo;
    let mut cur_hi = hi;
    if cur_lo < MIN_FOLD {
        out.push((cur_lo, MIN_FOLD - 1));
        cur_lo = MIN_FOLD;
    }
    if cur_hi > MAX_FOLD {
        out.push((MAX_FOLD + 1, cur_hi));
        cur_hi = MAX_FOLD;
    }
    out.push((cur_lo, cur_hi));
    for r in cur_lo..=cur_hi {
        let mut f = simple_fold(edition, r);
        while f != r {
            out.push((f, f));
            f = simple_fold(edition, f);
        }
    }
}

/// Checks membership of `r` in a cleaned sorted disjoint slice of `(lo, hi)` pairs.
#[inline]
pub fn match_ranges(r: u32, ranges: &[(u32, u32)]) -> bool {
    if ranges.len() <= 4 {
        for &(lo, hi) in ranges {
            if r < lo {
                return false;
            }
            if r <= hi {
                return true;
            }
        }
        return false;
    }
    let mut lo = 0usize;
    let mut hi = ranges.len();
    while lo < hi {
        let m = lo + (hi - lo) / 2;
        let (rlo, rhi) = ranges[m];
        if r < rlo {
            hi = m;
        } else if r > rhi {
            lo = m + 1;
        } else {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Edition-aware \p{...} / \P{...} Unicode table lookup
// ---------------------------------------------------------------------------

fn lookup_str_id(map: &[(&str, u16)], key: &str) -> Option<u16> {
    map.binary_search_by_key(&key, |&(k, _)| k)
        .ok()
        .map(|i| map[i].1)
}

fn canonical_name_126(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut first = true;
    for b in name.bytes() {
        if matches!(b, b'_' | b'-' | b' ') {
            continue;
        }
        if first {
            out.push(b.to_ascii_uppercase() as char);
            first = false;
        } else {
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    out
}

/// Result of resolving a `\p{name}` Unicode class for a pinned [`Edition`].
pub struct UnicodeClass {
    pub ranges: Vec<(u32, u32)>,
    pub fold_ranges: Option<Vec<(u32, u32)>>,
    pub inverted: bool,
}

/// Resolves a `\p{name}` property name according to the exact Go edition rules.
///
/// In Go 1.26, `stdsyntax` (`Compile`, `allow_go126_aliases = true`) supports canonicalized names,
/// `Assigned`, `ASCII`, and `CategoryAliases`, whereas Grafana's `forksyntax` (`CompileLabel`,
/// `allow_go126_aliases = false`) looks up only exact `Categories`/`Scripts` (including `Cn`/`LC`).
pub fn resolve_unicode_class(
    edition: Edition,
    name: &str,
    allow_go126_aliases: bool,
) -> Option<UnicodeClass> {
    match edition {
        Edition::Go123 | Edition::Go124 => {
            if name == "Any" {
                return Some(UnicodeClass {
                    ranges: vec![(0, MAX_RUNE)],
                    fold_ranges: Some(vec![(0, MAX_RUNE)]),
                    inverted: false,
                });
            }
            if let Some(tid) = lookup_str_id(CATEGORIES_123, name) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_CATEGORIES_123, name).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            if let Some(tid) = lookup_str_id(SCRIPTS_123, name) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_SCRIPTS_123, name).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            None
        }
        Edition::Go126 if !allow_go126_aliases => {
            if name == "Any" {
                return Some(UnicodeClass {
                    ranges: vec![(0, MAX_RUNE)],
                    fold_ranges: Some(vec![(0, MAX_RUNE)]),
                    inverted: false,
                });
            }
            if let Some(tid) = lookup_str_id(CATEGORIES_126, name) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_CATEGORIES_126, name).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            if let Some(tid) = lookup_str_id(SCRIPTS_126, name) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_SCRIPTS_126, name).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            None
        }
        Edition::Go126 => {
            let canon = canonical_name_126(name);
            match canon.as_str() {
                "Any" => {
                    return Some(UnicodeClass {
                        ranges: vec![(0, MAX_RUNE)],
                        fold_ranges: Some(vec![(0, MAX_RUNE)]),
                        inverted: false,
                    });
                }
                "Assigned" => {
                    let cn_id = lookup_str_id(CATEGORIES_126, "Cn")?;
                    let mut ranges = Vec::new();
                    expand_table_ranges(table_slice(cn_id), &mut ranges);
                    return Some(UnicodeClass {
                        fold_ranges: Some(ranges.clone()),
                        ranges,
                        inverted: true,
                    });
                }
                "Ascii" => {
                    return Some(UnicodeClass {
                        ranges: vec![(0, 0x7F)],
                        fold_ranges: Some(vec![(0, 0x7F), (0x017F, 0x017F), (0x212A, 0x212A)]),
                        inverted: false,
                    });
                }
                "Lc" => {
                    let lc_id = lookup_str_id(CATEGORIES_126, "LC")?;
                    let mut ranges = Vec::new();
                    expand_table_ranges(table_slice(lc_id), &mut ranges);
                    let fold = lookup_str_id(FOLD_CATEGORIES_126, "LC").map(|fid| {
                        let mut f = Vec::new();
                        expand_table_ranges(table_slice(fid), &mut f);
                        f
                    });
                    return Some(UnicodeClass {
                        ranges,
                        fold_ranges: fold,
                        inverted: false,
                    });
                }
                _ => {}
            }
            if let Some(tid) = lookup_str_id(CATEGORIES_126, &canon) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_CATEGORIES_126, &canon).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            // Scripts lookup in Go 1.26 checks canonical name (note Go 1.26 parse.go uses Scripts[name])
            if let Some(tid) = lookup_str_id(SCRIPTS_126, &canon) {
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_SCRIPTS_126, &canon).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            if let Ok(idx) = CATEGORY_ALIASES_126.binary_search_by_key(&canon.as_str(), |&(k, _)| k)
            {
                let actual = CATEGORY_ALIASES_126[idx].1;
                let tid = lookup_str_id(CATEGORIES_126, actual)?;
                let mut ranges = Vec::new();
                expand_table_ranges(table_slice(tid), &mut ranges);
                let fold = lookup_str_id(FOLD_CATEGORIES_126, actual).map(|fid| {
                    let mut f = Vec::new();
                    expand_table_ranges(table_slice(fid), &mut f);
                    f
                });
                return Some(UnicodeClass {
                    ranges,
                    fold_ranges: fold,
                    inverted: false,
                });
            }
            None
        }
    }
}
