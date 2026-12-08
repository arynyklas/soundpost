// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Label namespace management, stage collision builder, formatting, and XXH64 stream hashing
//! for LogQL 3.5.2 (`D8-4`, `R00-3`).

use std::collections::{BTreeMap, HashMap, HashSet};

use sp_gofmt::quote;
use sp_goregex::{Edition, ExecuteScope, Mode};
use sp_model::{Cause, Fault, InvalidReason, Label};

use crate::logql::ast::{
    Matcher, PipelineEntry, Scalar, Stage, TypedField, remove_sorted_label, set_sorted_label,
};
use crate::logql::plan::LabelMatchers;
use crate::syntax::QueryError;

pub(crate) fn label_value<'a>(labels: &'a [Label], name: &str) -> &'a str {
    for l in labels {
        if l.name == name {
            return &l.value;
        }
    }
    ""
}

#[allow(dead_code)]
pub(crate) fn label_present(labels: &[Label], name: &str) -> bool {
    labels.iter().any(|l| l.name == name)
}

pub(crate) fn entry_label<'a>(e: &'a PipelineEntry, name: &str) -> Option<&'a str> {
    for ls in [&e.parsed_labels, &e.structured_metadata, &e.stream_labels] {
        for l in ls {
            if l.name == name {
                return Some(&l.value);
            }
        }
    }
    None
}

pub(crate) fn entry_bytes(e: &PipelineEntry) -> i64 {
    let mut n = 192i64
        + e.line.len() as i64
        + e.language_error.len() as i64
        + e.language_error_details.len() as i64
        + (e.fields.len() as i64) * 48;
    for ls in [&e.stream_labels, &e.structured_metadata, &e.parsed_labels] {
        for l in ls {
            n += 32 + l.name.len() as i64 + l.value.len() as i64;
        }
    }
    n
}

/// Builds the effective sorted label set: stream -> structured metadata -> parsed -> error labels.
pub fn combined_labels(e: &PipelineEntry) -> Vec<Label> {
    if e.structured_metadata.is_empty()
        && e.parsed_labels.is_empty()
        && e.language_error.is_empty()
        && e.language_error_details.is_empty()
    {
        return e.stream_labels.clone();
    }
    let mut out = Vec::with_capacity(
        e.stream_labels.len() + e.structured_metadata.len() + e.parsed_labels.len() + 2,
    );
    out.extend(e.stream_labels.iter().cloned());
    out.extend(e.structured_metadata.iter().cloned());
    out.extend(e.parsed_labels.iter().cloned());
    if !e.language_error.is_empty() {
        out.push(Label {
            name: "__error__".to_string(),
            value: e.language_error.clone(),
        });
    }
    if !e.language_error_details.is_empty() {
        out.push(Label {
            name: "__error_details__".to_string(),
            value: e.language_error_details.clone(),
        });
    }
    // Stable sort by name; later categories replace earlier values.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    let mut kept: Vec<Label> = Vec::with_capacity(out.len());
    for l in out {
        if let Some(last) = kept.last_mut()
            && last.name == l.name
        {
            *last = l;
            continue;
        }
        kept.push(l);
    }
    kept
}

impl PipelineEntry {
    pub(crate) fn delete_ordinary(&mut self, name: &str) {
        remove_sorted_label(&mut self.stream_labels, name);
        remove_sorted_label(&mut self.structured_metadata, name);
        remove_sorted_label(&mut self.parsed_labels, name);
    }

    pub(crate) fn delete(&mut self, name: &str) {
        self.delete_ordinary(name);
        if name == "__error__" {
            self.language_error.clear();
        }
        if name == "__error_details__" {
            self.language_error_details.clear();
        }
    }

    pub(crate) fn set_error(&mut self, kind: &str, details: &str) {
        self.language_error = kind.to_string();
        self.language_error_details = details.to_string();
    }

    pub(crate) fn set(&mut self, name: &str, value: String) {
        self.delete_ordinary(name);
        set_sorted_label(&mut self.parsed_labels, name, value);
    }
}

/// Maps every char outside `[A-Za-z0-9_]` to `_` (one per char) and prefixes leading digit with `_`.
pub(crate) fn sanitize_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, ch) in s.chars().enumerate() {
        if ch == '_'
            || ch.is_ascii_lowercase()
            || ch.is_ascii_uppercase()
            || (idx > 0 && ch.is_ascii_digit())
        {
            out.push(ch);
        } else if idx == 0 && ch.is_ascii_digit() {
            out.push('_');
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

pub(crate) fn match_static(m: &Matcher, value: &str) -> Result<bool, QueryError> {
    match m.op.as_str() {
        "" | "=" | "==" => Ok(value == m.value),
        "!=" => Ok(value != m.value),
        "=~" | "!~" => {
            let re = crate::scan::compile_checked_regex(
                Edition::Go124,
                m.value.as_bytes(),
                sp_goregex::Mode::Label,
            )
            .map_err(|_| QueryError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch))))?;
            let ok = re.is_match(value);
            Ok(if m.op == "!~" { !ok } else { ok })
        }
        _ => Err(QueryError::Fault(Fault::from(Cause::Invalid(
            InvalidReason::Batch,
        )))),
    }
}

pub(crate) fn match_scoped(
    scope: &mut ExecuteScope,
    m: &Matcher,
    value: &str,
) -> Result<bool, QueryError> {
    if m.op != "=~" && m.op != "!~" {
        return match_static(m, value);
    }
    let re = scope
        .compile(&m.value, Mode::Label, None)
        .map_err(regex_err_to_query)?;
    let ok = scope
        .is_match(&re, value, None)
        .map_err(regex_err_to_query)?;
    Ok(if m.op == "!~" { !ok } else { ok })
}

pub(crate) fn regex_err_to_query(err: sp_goregex::RegexError) -> QueryError {
    match err {
        sp_goregex::RegexError::Cancelled => QueryError::Fault(Fault::from(Cause::Cancelled)),
        sp_goregex::RegexError::BudgetExceeded => {
            QueryError::Fault(Fault::from(Cause::QuotaExceeded))
        }
        _ => QueryError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

/// Label builder for a single parser stage (`json`, `logfmt`, `regexp`, `pattern`, `unpack`),
/// preserving stream-collision `_extracted` renaming and metadata precedence rules.
pub(crate) struct StageLabels {
    stream: HashSet<String>,
    parsed: HashSet<String>,
    meta: HashSet<String>,
    pending: HashMap<String, String>,
    meta_gone: HashSet<String>,
}

impl StageLabels {
    pub(crate) fn new(e: &PipelineEntry) -> Self {
        let base = e.base_stream.as_deref().unwrap_or(&e.stream_labels);
        Self {
            stream: base.iter().map(|l| l.name.clone()).collect(),
            parsed: e.parsed_labels.iter().map(|l| l.name.clone()).collect(),
            meta: e
                .structured_metadata
                .iter()
                .map(|l| l.name.clone())
                .collect(),
            pending: HashMap::new(),
            meta_gone: HashSet::new(),
        }
    }

    pub(crate) fn stream_has(&self, name: &str) -> bool {
        self.stream.contains(name)
    }

    pub(crate) fn extracted_name(&self, name: &str) -> String {
        if self.stream_has(name) {
            format!("{name}_extracted")
        } else {
            name.to_string()
        }
    }

    pub(crate) fn has_parsed(&self, name: &str) -> bool {
        self.pending.contains_key(name) || self.parsed.contains(name)
    }

    pub(crate) fn has_meta(&self, name: &str) -> bool {
        !self.meta_gone.contains(name) && self.meta.contains(name)
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.has_parsed(name) || self.has_meta(name) || self.stream_has(name)
    }

    pub(crate) fn shadowed_key(&self, k: &str, requested: &HashSet<String>) -> String {
        if requested.contains(k) {
            return k.to_string();
        }
        if self.has_meta(k) || self.has_parsed(k) {
            return format!("{k}_extracted");
        }
        k.to_string()
    }

    /// Plain-stage write (`| json`, `| logfmt`): metadata-owned names are left alone.
    pub(crate) fn put_extracted(&mut self, name: &str, value: String) {
        let final_name = self.extracted_name(name);
        if self.has_meta(&final_name) && !self.has_parsed(&final_name) {
            return;
        }
        self.pending.insert(final_name, value);
    }

    /// Expression-stage write (`| json x="p"`, `| logfmt x="p"`): parsed takes over metadata.
    pub(crate) fn put_requested(&mut self, name: String, value: String) {
        if self.has_meta(&name) {
            self.meta_gone.insert(name.clone());
        }
        self.pending.insert(name, value);
    }

    /// Capture-stage write (`| regexp`, `| pattern`, `| unpack`).
    pub(crate) fn capture(&mut self, name: &str, value: String) {
        let final_name = self.extracted_name(name);
        if !self.pending.contains_key(&final_name)
            && (self.parsed.contains(&final_name) || self.has_meta(&final_name))
        {
            return;
        }
        self.pending.insert(final_name, value);
    }

    /// Flushes collected writes into `e` in sorted order.
    pub(crate) fn flush(mut self, e: &mut PipelineEntry) {
        if !self.meta_gone.is_empty() {
            e.structured_metadata
                .retain(|l| !self.meta_gone.contains(&l.name));
        }
        if self.pending.is_empty() {
            return;
        }
        let mut names: Vec<String> = self.pending.keys().cloned().collect();
        names.sort();
        let old = std::mem::take(&mut e.parsed_labels);
        let mut out = Vec::with_capacity(old.len() + names.len());
        let (mut i, mut j) = (0usize, 0usize);
        while i < old.len() || j < names.len() {
            if j == names.len() || (i < old.len() && old[i].name < names[j]) {
                out.push(old[i].clone());
                i += 1;
            } else if i == old.len() || names[j] < old[i].name {
                let name = names[j].clone();
                let value = self.pending.remove(&name).unwrap_or_default();
                out.push(Label { name, value });
                j += 1;
            } else {
                let name = names[j].clone();
                let value = self.pending.remove(&name).unwrap_or_default();
                out.push(Label { name, value });
                i += 1;
                j += 1;
            }
        }
        e.parsed_labels = out;
    }
}

pub(crate) fn mutate_labels(
    e: &mut PipelineEntry,
    s: &Stage,
    scope: &mut ExecuteScope,
    plan: &LabelMatchers,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    let labels = combined_labels(e);
    let mut del: HashSet<String> = HashSet::new();
    for (i, l) in labels.iter().enumerate() {
        if i & 255 == 0 {
            check()?;
        }
        let mut selected = false;
        if let Some(ms) = plan.by_name.get(&l.name) {
            for m in ms {
                if m.matcher.op.is_empty() {
                    selected = true;
                    break;
                }
                let ok = if let Some(re) = &m.regex {
                    let matched = scope
                        .is_match(re, &l.value, None)
                        .map_err(regex_err_to_query)?;
                    if m.matcher.op == "!~" {
                        !matched
                    } else {
                        matched
                    }
                } else {
                    match_static(&m.matcher, &l.value)?
                };
                if ok {
                    selected = true;
                    break;
                }
            }
        }
        if (s.kind == "drop" && selected)
            || (s.kind == "keep"
                && !selected
                && l.name != "__error__"
                && l.name != "__error_details__")
        {
            del.insert(l.name.clone());
        }
    }
    if del.is_empty() {
        return Ok(());
    }
    e.stream_labels.retain(|l| !del.contains(&l.name));
    e.structured_metadata.retain(|l| !del.contains(&l.name));
    e.parsed_labels.retain(|l| !del.contains(&l.name));
    if del.contains("__error__") {
        e.language_error.clear();
        e.language_error_details.clear();
    }
    if del.contains("__error_details__") {
        e.language_error_details.clear();
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn sorted_fields(fields: &BTreeMap<String, Scalar>) -> Vec<TypedField> {
    fields
        .iter()
        .map(|(name, value)| TypedField {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

/// Renders labels as `{name="value", name2="value2"}` matching Go Prometheus `Labels.String()`.
pub fn label_string(labels: &[Label]) -> String {
    let cap: usize = 2 + labels
        .iter()
        .map(|l| l.name.len() + l.value.len() + 5)
        .sum::<usize>();
    let mut out = String::with_capacity(cap);
    out.push('{');
    for (i, l) in labels.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&l.name);
        out.push('=');
        if plain_quoted(&l.value) {
            out.push('"');
            out.push_str(&l.value);
            out.push('"');
        } else {
            out.push_str(&quote(&l.value));
        }
    }
    out.push('}');
    out
}

fn plain_quoted(v: &str) -> bool {
    v.bytes()
        .all(|c| (0x20..=0x7e).contains(&c) && c != b'"' && c != b'\\')
}

/// Sketch label byte identity: `0xFE` prefix, `0xFF` between components, no trailing separator.
pub(crate) fn metric_append_label_bytes(out: &mut Vec<u8>, labels: &[Label]) {
    out.clear();
    out.push(0xfe);
    for (i, l) in labels.iter().enumerate() {
        if i > 0 {
            out.push(0xff);
        }
        out.extend_from_slice(l.name.as_bytes());
        out.push(0xff);
        out.extend_from_slice(l.value.as_bytes());
    }
}

/// Stream hash byte encoding: `name, 0xFF, value, 0xFF` components without leading `0xFE`.
pub(crate) fn metric_stream_hash_bytes(out: &mut Vec<u8>, labels: &[Label]) {
    out.clear();
    for l in labels {
        out.extend_from_slice(l.name.as_bytes());
        out.push(0xff);
        out.extend_from_slice(l.value.as_bytes());
        out.push(0xff);
    }
}

/// XXH64 (seed 0) over arbitrary bytes.
pub(crate) fn metric_xxh64(mut data: &[u8]) -> u64 {
    const A: u64 = 11_400_714_785_074_694_791;
    const B: u64 = 14_029_467_366_897_019_727;
    const C: u64 = 1_609_587_929_392_839_161;
    const D: u64 = 9_650_029_242_287_828_579;
    const E: u64 = 2_870_177_450_012_600_261;
    let round = |acc: u64, word: u64| -> u64 {
        acc.wrapping_add(word.wrapping_mul(B))
            .rotate_left(31)
            .wrapping_mul(A)
    };
    let size = data.len() as u64;
    let mut h = E;
    if data.len() >= 32 {
        let mut state = [A.wrapping_add(B), B, 0u64, 0u64.wrapping_sub(A)];
        while data.len() >= 32 {
            for (lane, st) in state.iter_mut().enumerate() {
                let off = lane * 8;
                let word = u64::from_le_bytes([
                    data[off],
                    data[off + 1],
                    data[off + 2],
                    data[off + 3],
                    data[off + 4],
                    data[off + 5],
                    data[off + 6],
                    data[off + 7],
                ]);
                *st = round(*st, word);
            }
            data = &data[32..];
        }
        h = state[0]
            .rotate_left(1)
            .wrapping_add(state[1].rotate_left(7))
            .wrapping_add(state[2].rotate_left(12))
            .wrapping_add(state[3].rotate_left(18));
        for v in state {
            h = (h ^ round(0, v)).wrapping_mul(A).wrapping_add(D);
        }
    }
    h = h.wrapping_add(size);
    while data.len() >= 8 {
        let word = u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]);
        h = (h ^ round(0, word))
            .rotate_left(27)
            .wrapping_mul(A)
            .wrapping_add(D);
        data = &data[8..];
    }
    if data.len() >= 4 {
        let word = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as u64;
        h = (h ^ word.wrapping_mul(A))
            .rotate_left(23)
            .wrapping_mul(B)
            .wrapping_add(C);
        data = &data[4..];
    }
    for &v in data {
        h = (h ^ (v as u64).wrapping_mul(E))
            .rotate_left(11)
            .wrapping_mul(A);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(B);
    h ^= h >> 29;
    h = h.wrapping_mul(C);
    h ^ (h >> 32)
}
