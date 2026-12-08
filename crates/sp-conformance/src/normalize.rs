// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Rust input-normalization translators and corpus runner (`soundpost-querycheck normalize`,
//! `conformance/query/cases/input-normalization.json`).
//!
//! Translates OpenMetrics text, Prometheus remote-write v1/v2 (Snappy + protobuf), and
//! Loki push (JSON, gzip-JSON, Snappy protobuf) into canonical Soundpost metric/log records
//! with strict bounded decoding, lossless IEEE-754 bit preservation, typed rejection reasons,
//! and explicit normalization report counts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::manifest::{SourceLock, read_locked_bytes, sha256_hex, validate_source_lock};

const CORPUS_MIN_TS: i64 = 1_600_000_000_000_000_000;
const CORPUS_MAX_TS: i64 = 1_800_000_000_000_000_000;
const CORPUS_DEFAULT_TS: i64 = 1_700_000_005_000_000_000;
const STALE_BITS: u64 = 0x7ff0_0000_0000_0002;
const CORPUS_MIN_ROWS: usize = 30;
const CORPUS_MIN_POSITIVE: usize = 7;
const CORPUS_MIN_NEGATIVE: usize = 20;

/// Per-case execution outcome inside [`NormalizeReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizeRow {
    pub id: String,
    pub format: String,
    pub outcome: String,
    pub records: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub report_counts: BTreeMap<String, u64>,
    pub matched: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mismatch: String,
}

/// Input-normalization corpus verification report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizeReport {
    pub locked: bool,
    pub executed: bool,
    pub corpus_sha256: String,
    pub rows: usize,
    pub validated_rows: usize,
    pub positive: usize,
    pub negative: usize,
    pub records: usize,
    pub passed: usize,
    pub failed: usize,
    #[serde(default)]
    pub details: Vec<NormalizeRow>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Malformed,
    TooLarge,
    LimitExceeded,
    DuplicateLabel,
    InvalidName,
    TimestampOutOfRange,
    OutOfOrder,
    ConflictingDuplicate,
    Unrepresentable,
    MalformedCompression,
    InvalidProfile,
}

impl Reason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::LimitExceeded => "limit_exceeded",
            Self::DuplicateLabel => "duplicate_label",
            Self::InvalidName => "invalid_name",
            Self::TimestampOutOfRange => "timestamp_out_of_range",
            Self::OutOfOrder => "out_of_order",
            Self::ConflictingDuplicate => "conflicting_duplicate",
            Self::Unrepresentable => "unrepresentable",
            Self::MalformedCompression => "malformed_compression",
            Self::InvalidProfile => "invalid_profile",
        }
    }
}

#[derive(Clone, Debug)]
struct NormErr {
    reason: Reason,
    detail: String,
}

impl NormErr {
    fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug)]
struct ProfileCfg {
    min_ts: i64,
    max_ts: i64,
    default_ts: i64,
    default_unit: String,
    names_utf8: bool,
    out_of_order_reject: bool,
    histograms_reject: bool,
    exemplars_trace_link: bool,
    help_discard: bool,
    loki_encoding: String,
    loki_template_id: String,
    loki_template_rev: u64,
    loki_line_field: String,
    loki_metadata_fields: BTreeSet<String>,
    max_compressed_bytes: usize,
    max_decoded_bytes: usize,
    max_series: usize,
    max_samples: usize,
    max_labels: usize,
    max_label_name_bytes: usize,
    max_label_value_bytes: usize,
    max_line_bytes: usize,
    max_streams: usize,
    max_buckets: usize,
}

impl Default for ProfileCfg {
    fn default() -> Self {
        let mut md = BTreeSet::new();
        md.insert("tenant".to_owned());
        Self {
            min_ts: CORPUS_MIN_TS,
            max_ts: CORPUS_MAX_TS,
            default_ts: CORPUS_DEFAULT_TS,
            default_unit: "1".to_owned(),
            names_utf8: false,
            out_of_order_reject: false,
            histograms_reject: false,
            exemplars_trace_link: false,
            help_discard: false,
            loki_encoding: "json".to_owned(),
            loki_template_id: "migrated.meta".to_owned(),
            loki_template_rev: 1,
            loki_line_field: "line".to_owned(),
            loki_metadata_fields: md,
            max_compressed_bytes: 4 << 20,
            max_decoded_bytes: 16 << 20,
            max_series: 20_000,
            max_samples: 200_000,
            max_labels: 64,
            max_label_name_bytes: 256,
            max_label_value_bytes: 2048,
            max_line_bytes: 4096,
            max_streams: 1000,
            max_buckets: 1024,
        }
    }
}

#[derive(Default)]
struct ReportCounts(BTreeMap<String, u64>);

impl ReportCounts {
    fn add(&mut self, key: &str, n: u64) {
        if n > 0 {
            *self.0.entry(key.to_owned()).or_insert(0) += n;
        }
    }
}

// ---------------------------------------------------------------------------
// Wire codecs (Protobuf + Snappy + Gzip)
// ---------------------------------------------------------------------------

fn append_uvarint(dst: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        dst.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    dst.push(v as u8);
}

fn read_uvarint(src: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &b) in src.iter().enumerate() {
        if i == 10 {
            return None;
        }
        if b < 0x80 {
            if i == 9 && b > 1 {
                return None;
            }
            return Some((x | (u64::from(b) << s), i + 1));
        }
        x |= u64::from(b & 0x7f) << s;
        s += 7;
    }
    None
}

fn zigzag_enc(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn zigzag_dec(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

#[derive(Default)]
struct PbWriter(Vec<u8>);

impl PbWriter {
    fn tag(&mut self, num: u64, wt: u64) {
        append_uvarint(&mut self.0, (num << 3) | wt);
    }
    fn varint(&mut self, num: u64, v: u64) {
        self.tag(num, 0);
        append_uvarint(&mut self.0, v);
    }
    fn fixed64(&mut self, num: u64, v: u64) {
        self.tag(num, 1);
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, num: u64, b: &[u8]) {
        self.tag(num, 2);
        append_uvarint(&mut self.0, b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn msg(&mut self, num: u64, f: impl FnOnce(&mut PbWriter)) {
        let mut inner = PbWriter::default();
        f(&mut inner);
        self.bytes(num, &inner.0);
    }
    fn packed_sint(&mut self, num: u64, vals: &[i64]) {
        let mut inner = Vec::new();
        for &v in vals {
            append_uvarint(&mut inner, zigzag_enc(v));
        }
        self.bytes(num, &inner);
    }
    fn packed_bits(&mut self, num: u64, vals: &[u64]) {
        let mut inner = Vec::with_capacity(vals.len() * 8);
        for &v in vals {
            inner.extend_from_slice(&v.to_le_bytes());
        }
        self.bytes(num, &inner);
    }
    fn packed_uint(&mut self, num: u64, vals: &[u64]) {
        let mut inner = Vec::new();
        for &v in vals {
            append_uvarint(&mut inner, v);
        }
        self.bytes(num, &inner);
    }
}

struct PbField<'a> {
    num: u64,
    wt: u8,
    v: u64,
    b: &'a [u8],
}

fn pb_walk<'a>(
    mut src: &'a [u8],
    mut f: impl FnMut(PbField<'a>) -> Result<(), NormErr>,
) -> Result<(), NormErr> {
    while !src.is_empty() {
        let Some((tag, n)) = read_uvarint(src) else {
            return Err(NormErr::new(Reason::Malformed, "pb_tag"));
        };
        src = &src[n..];
        let num = tag >> 3;
        let wt = (tag & 7) as u8;
        if num == 0 || num > (1 << 29) - 1 {
            return Err(NormErr::new(Reason::Malformed, "pb_field_num"));
        }
        let field = match wt {
            0 => {
                let Some((v, k)) = read_uvarint(src) else {
                    return Err(NormErr::new(Reason::Malformed, "pb_varint"));
                };
                src = &src[k..];
                PbField { num, wt, v, b: &[] }
            }
            1 => {
                if src.len() < 8 {
                    return Err(NormErr::new(Reason::Malformed, "pb_fixed64"));
                }
                let v = u64::from_le_bytes(src[..8].try_into().unwrap());
                src = &src[8..];
                PbField { num, wt, v, b: &[] }
            }
            2 => {
                let Some((len, k)) = read_uvarint(src) else {
                    return Err(NormErr::new(Reason::Malformed, "pb_len"));
                };
                src = &src[k..];
                let len = usize::try_from(len)
                    .map_err(|_| NormErr::new(Reason::Malformed, "pb_len_overflow"))?;
                if len > src.len() {
                    return Err(NormErr::new(Reason::Malformed, "pb_len_eof"));
                }
                let b = &src[..len];
                src = &src[len..];
                PbField { num, wt, v: 0, b }
            }
            _ => return Err(NormErr::new(Reason::Unrepresentable, "pb_wire_type")),
        };
        f(field)?;
    }
    Ok(())
}

fn snappy_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() + 16);
    append_uvarint(&mut out, src.len() as u64);
    let mut rem = src;
    while !rem.is_empty() {
        let n = rem.len().min(256);
        if n <= 60 {
            out.push(((n - 1) as u8) << 2);
        } else {
            out.push(60 << 2);
            out.push((n - 1) as u8);
        }
        out.extend_from_slice(&rem[..n]);
        rem = &rem[n..];
    }
    out
}

fn snappy_decode(mut src: &[u8], max_decoded: usize) -> Result<Vec<u8>, NormErr> {
    let bad = || NormErr::new(Reason::MalformedCompression, "snappy");
    let Some((dlen, n)) = read_uvarint(src) else {
        return Err(bad());
    };
    if dlen > max_decoded as u64 {
        return Err(NormErr::new(Reason::TooLarge, "decoded_body"));
    }
    if dlen > (src.len() as u64).saturating_mul(22) {
        return Err(bad());
    }
    src = &src[n..];
    let mut dst = vec![0u8; dlen as usize];
    let mut d = 0usize;
    while !src.is_empty() {
        let tag = src[0];
        src = &src[1..];
        let (length, offset) = match tag & 3 {
            0 => {
                let mut l = usize::from(tag >> 2);
                if l >= 60 {
                    let extra = l - 59;
                    if src.len() < extra {
                        return Err(bad());
                    }
                    l = 0;
                    for (i, &b) in src[..extra].iter().enumerate() {
                        l |= usize::from(b) << (8 * i);
                    }
                    src = &src[extra..];
                }
                let length = l + 1;
                if length > src.len() || length > dst.len() - d {
                    return Err(bad());
                }
                dst[d..d + length].copy_from_slice(&src[..length]);
                d += length;
                src = &src[length..];
                continue;
            }
            1 => {
                if src.is_empty() {
                    return Err(bad());
                }
                let length = 4 + (usize::from(tag >> 2) & 7);
                let offset = (usize::from(tag >> 5) << 8) | usize::from(src[0]);
                src = &src[1..];
                (length, offset)
            }
            2 => {
                if src.len() < 2 {
                    return Err(bad());
                }
                let length = 1 + usize::from(tag >> 2);
                let offset = usize::from(u16::from_le_bytes([src[0], src[1]]));
                src = &src[2..];
                (length, offset)
            }
            _ => {
                if src.len() < 4 {
                    return Err(bad());
                }
                let length = 1 + usize::from(tag >> 2);
                let o = u32::from_le_bytes(src[..4].try_into().unwrap());
                if o as usize > dst.len() {
                    return Err(bad());
                }
                src = &src[4..];
                (length, o as usize)
            }
        };
        if offset == 0 || offset > d || length > dst.len() - d {
            return Err(bad());
        }
        for i in 0..length {
            dst[d + i] = dst[d - offset + i];
        }
        d += length;
    }
    if d != dst.len() {
        return Err(bad());
    }
    Ok(dst)
}

fn gzip_encode(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(src)
        .map_err(|e| format!("gzip encode: {e}"))?;
    enc.finish().map_err(|e| format!("gzip finish: {e}"))
}

fn gzip_decode(src: &[u8], max_decoded: usize) -> Result<Vec<u8>, NormErr> {
    let dec = GzDecoder::new(src);
    let mut out = Vec::new();
    dec.take((max_decoded as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| NormErr::new(Reason::MalformedCompression, "gzip"))?;
    if out.len() > max_decoded {
        return Err(NormErr::new(Reason::TooLarge, "decoded_body"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Semantic corpus types & wire encoders (matching corpus.go)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CorpusDoc {
    cases: Vec<CorpusCase>,
}

#[derive(Deserialize)]
struct CorpusCase {
    id: String,
    format: String,
    #[serde(default)]
    fixture: String,
    #[serde(default)]
    inline: Option<Value>,
    #[serde(default)]
    encoding: String,
    #[serde(default)]
    profile: BTreeMap<String, Value>,
    expected: CorpusExpected,
    #[serde(default)]
    binding_scope: String,
}

#[derive(Deserialize)]
struct CorpusExpected {
    #[serde(default)]
    records: Vec<Value>,
    #[serde(default)]
    report: BTreeMap<String, u64>,
    #[serde(default)]
    error: Option<CorpusExpectedError>,
}

#[derive(Deserialize)]
struct CorpusExpectedError {
    reason: String,
}

#[derive(Deserialize)]
struct SemSample {
    bits: String,
    timestamp_ms: String,
    #[serde(default)]
    start_timestamp_ms: String,
}

#[derive(Deserialize)]
struct SemExemplar {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    value_bits: String,
    timestamp_ms: String,
}

#[derive(Deserialize)]
struct SemHist {
    count_int: Option<String>,
    count_float_bits: Option<String>,
    zero_count_int: Option<String>,
    zero_count_float_bits: Option<String>,
    sum_bits: String,
    #[serde(default)]
    zero_threshold_bits: String,
    #[serde(default)]
    schema: i64,
    #[serde(default)]
    positive_spans: Vec<[i64; 2]>,
    #[serde(default)]
    positive_deltas: Vec<String>,
    #[serde(default)]
    positive_counts_bits: Vec<String>,
    #[serde(default)]
    negative_spans: Vec<[i64; 2]>,
    #[serde(default)]
    negative_deltas: Vec<String>,
    #[serde(default)]
    negative_counts_bits: Vec<String>,
    #[serde(default)]
    custom_values_bits: Vec<String>,
    #[serde(default)]
    reset_hint: u64,
    timestamp_ms: String,
    #[serde(default)]
    start_timestamp_ms: String,
}

#[derive(Deserialize)]
struct SemSeriesMeta {
    #[serde(rename = "type", default)]
    typ: String,
    #[serde(default)]
    unit: String,
    #[serde(default)]
    help: String,
}

#[derive(Deserialize)]
struct SemSeries {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    label_pairs: Option<Vec<[String; 2]>>,
    #[serde(default)]
    metadata: Option<SemSeriesMeta>,
    #[serde(default)]
    samples: Vec<SemSample>,
    #[serde(default)]
    exemplars: Vec<SemExemplar>,
    #[serde(default)]
    histograms: Vec<SemHist>,
}

impl SemSeries {
    fn pairs(&self) -> Vec<(String, String)> {
        if let Some(ref lp) = self.label_pairs {
            lp.iter().map(|p| (p[0].clone(), p[1].clone())).collect()
        } else {
            self.labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }
    }
}

#[derive(Deserialize)]
struct SemV1Meta {
    #[serde(rename = "type", default)]
    typ: String,
    family: String,
    #[serde(default)]
    help: String,
    #[serde(default)]
    unit: String,
}

#[derive(Deserialize)]
struct SemRW {
    version: u8,
    #[serde(default)]
    metadata: Vec<SemV1Meta>,
    #[serde(default)]
    timeseries: Vec<SemSeries>,
}

#[derive(Deserialize)]
struct SemLoki {
    #[serde(default)]
    streams: Vec<SemLokiStream>,
}

#[derive(Deserialize)]
struct SemLokiStream {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    entries: Vec<SemLokiEntry>,
}

#[derive(Deserialize)]
struct SemLokiEntry {
    ts_ns: String,
    line: String,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
}

fn metric_type_code(s: &str) -> u64 {
    match s {
        "counter" => 1,
        "gauge" => 2,
        "histogram" => 3,
        "gauge_histogram" => 4,
        "summary" => 5,
        "info" => 6,
        "stateset" => 7,
        _ => 0,
    }
}

fn parse_u64_str(s: &str) -> Result<u64, String> {
    s.parse::<u64>().map_err(|e| format!("bad u64 {s:?}: {e}"))
}
fn parse_i64_str(s: &str) -> Result<i64, String> {
    if s.is_empty() {
        return Ok(0);
    }
    s.parse::<i64>().map_err(|e| format!("bad i64 {s:?}: {e}"))
}
fn parse_hex_u64(s: &str) -> Result<u64, String> {
    u64::from_str_radix(s, 16).map_err(|e| format!("bad hex bits {s:?}: {e}"))
}
fn parse_hex_list(list: &[String]) -> Result<Vec<u64>, String> {
    list.iter().map(|s| parse_hex_u64(s)).collect()
}

fn encode_sem_hist(h: &SemHist, v2: bool) -> Result<Vec<u8>, String> {
    let mut w = PbWriter::default();
    if let Some(ref ci) = h.count_int {
        w.varint(1, parse_u64_str(ci)?);
    }
    if let Some(ref cf) = h.count_float_bits {
        w.fixed64(2, parse_hex_u64(cf)?);
    }
    w.fixed64(3, parse_hex_u64(&h.sum_bits)?);
    w.varint(4, zigzag_enc(h.schema));
    if !h.zero_threshold_bits.is_empty() {
        w.fixed64(5, parse_hex_u64(&h.zero_threshold_bits)?);
    }
    if let Some(ref zi) = h.zero_count_int {
        w.varint(6, parse_u64_str(zi)?);
    }
    if let Some(ref zf) = h.zero_count_float_bits {
        w.fixed64(7, parse_hex_u64(zf)?);
    }
    for &[off, len] in &h.negative_spans {
        w.msg(8, |m| {
            m.varint(1, zigzag_enc(off));
            m.varint(2, len as u64);
        });
    }
    if !h.negative_deltas.is_empty() {
        let vals: Result<Vec<i64>, _> =
            h.negative_deltas.iter().map(|s| parse_i64_str(s)).collect();
        w.packed_sint(9, &vals?);
    }
    if !h.negative_counts_bits.is_empty() {
        w.packed_bits(10, &parse_hex_list(&h.negative_counts_bits)?);
    }
    for &[off, len] in &h.positive_spans {
        w.msg(11, |m| {
            m.varint(1, zigzag_enc(off));
            m.varint(2, len as u64);
        });
    }
    if !h.positive_deltas.is_empty() {
        let vals: Result<Vec<i64>, _> =
            h.positive_deltas.iter().map(|s| parse_i64_str(s)).collect();
        w.packed_sint(12, &vals?);
    }
    if !h.positive_counts_bits.is_empty() {
        w.packed_bits(13, &parse_hex_list(&h.positive_counts_bits)?);
    }
    if h.reset_hint != 0 {
        w.varint(14, h.reset_hint);
    }
    w.varint(15, parse_i64_str(&h.timestamp_ms)? as u64);
    if !h.custom_values_bits.is_empty() {
        w.packed_bits(16, &parse_hex_list(&h.custom_values_bits)?);
    }
    if v2 && !h.start_timestamp_ms.is_empty() {
        w.varint(17, parse_i64_str(&h.start_timestamp_ms)? as u64);
    }
    Ok(w.0)
}

fn encode_remote_write(in_rw: &SemRW) -> Result<Vec<u8>, String> {
    let mut w = PbWriter::default();
    if in_rw.version == 1 {
        for s in &in_rw.timeseries {
            let mut ts = PbWriter::default();
            for (k, v) in s.pairs() {
                ts.msg(1, |l| {
                    l.bytes(1, k.as_bytes());
                    l.bytes(2, v.as_bytes());
                });
            }
            for sm in &s.samples {
                let bits = parse_hex_u64(&sm.bits)?;
                let t = parse_i64_str(&sm.timestamp_ms)? as u64;
                ts.msg(2, |m| {
                    m.fixed64(1, bits);
                    m.varint(2, t);
                });
            }
            for x in &s.exemplars {
                let val = parse_hex_u64(&x.value_bits)?;
                let t = parse_i64_str(&x.timestamp_ms)? as u64;
                ts.msg(3, |m| {
                    for (k, v) in &x.labels {
                        m.msg(1, |l| {
                            l.bytes(1, k.as_bytes());
                            l.bytes(2, v.as_bytes());
                        });
                    }
                    m.fixed64(2, val);
                    m.varint(3, t);
                });
            }
            for h in &s.histograms {
                let hb = encode_sem_hist(h, false)?;
                ts.bytes(4, &hb);
            }
            w.bytes(1, &ts.0);
        }
        for md in &in_rw.metadata {
            w.msg(3, |m| {
                if !md.typ.is_empty() && md.typ != "unspecified" {
                    m.varint(1, metric_type_code(&md.typ));
                }
                m.bytes(2, md.family.as_bytes());
                if !md.help.is_empty() {
                    m.bytes(4, md.help.as_bytes());
                }
                if !md.unit.is_empty() {
                    m.bytes(5, md.unit.as_bytes());
                }
            });
        }
        return Ok(w.0);
    }

    let mut symbols = vec![String::new()];
    let mut index = BTreeMap::new();
    index.insert(String::new(), 0u64);
    let mut intern = |s: &str| -> u64 {
        if let Some(&i) = index.get(s) {
            return i;
        }
        let i = symbols.len() as u64;
        symbols.push(s.to_owned());
        index.insert(s.to_owned(), i);
        i
    };
    let mut series_blobs = Vec::with_capacity(in_rw.timeseries.len());
    for s in &in_rw.timeseries {
        let mut ts = PbWriter::default();
        let mut refs = Vec::new();
        for (k, v) in s.pairs() {
            refs.push(intern(&k));
            refs.push(intern(&v));
        }
        ts.packed_uint(1, &refs);
        for sm in &s.samples {
            let bits = parse_hex_u64(&sm.bits)?;
            let t = parse_i64_str(&sm.timestamp_ms)? as u64;
            let st = if sm.start_timestamp_ms.is_empty() {
                None
            } else {
                Some(parse_i64_str(&sm.start_timestamp_ms)? as u64)
            };
            ts.msg(2, |m| {
                m.fixed64(1, bits);
                m.varint(2, t);
                if let Some(st) = st {
                    m.varint(3, st);
                }
            });
        }
        for h in &s.histograms {
            let hb = encode_sem_hist(h, true)?;
            ts.bytes(3, &hb);
        }
        for x in &s.exemplars {
            let mut er = Vec::new();
            for (k, v) in &x.labels {
                er.push(intern(k));
                er.push(intern(v));
            }
            let val = parse_hex_u64(&x.value_bits)?;
            let t = parse_i64_str(&x.timestamp_ms)? as u64;
            ts.msg(4, |m| {
                m.packed_uint(1, &er);
                m.fixed64(2, val);
                m.varint(3, t);
            });
        }
        if let Some(ref md) = s.metadata {
            let h_ref = intern(&md.help);
            let u_ref = intern(&md.unit);
            ts.msg(5, |m| {
                if !md.typ.is_empty() && md.typ != "unspecified" {
                    m.varint(1, metric_type_code(&md.typ));
                }
                m.varint(3, h_ref);
                m.varint(4, u_ref);
            });
        }
        series_blobs.push(ts.0);
    }
    for sym in &symbols {
        w.bytes(4, sym.as_bytes());
    }
    for blob in &series_blobs {
        w.bytes(5, blob);
    }
    Ok(w.0)
}

fn encode_loki_json(in_loki: &SemLoki) -> Vec<u8> {
    let streams: Vec<Value> = in_loki
        .streams
        .iter()
        .map(|s| {
            let values: Vec<Value> = s
                .entries
                .iter()
                .map(|e| {
                    let mut arr = vec![
                        Value::String(e.ts_ns.clone()),
                        Value::String(e.line.clone()),
                    ];
                    if let Some(ref md) = e.metadata {
                        let mut obj = Map::new();
                        for (k, v) in md {
                            obj.insert(k.clone(), Value::String(v.clone()));
                        }
                        arr.push(Value::Object(obj));
                    }
                    Value::Array(arr)
                })
                .collect();
            let mut st_obj = Map::new();
            for (k, v) in &s.labels {
                st_obj.insert(k.clone(), Value::String(v.clone()));
            }
            let mut m = Map::new();
            m.insert("stream".to_owned(), Value::Object(st_obj));
            m.insert("values".to_owned(), Value::Array(values));
            Value::Object(m)
        })
        .collect();
    let mut root = Map::new();
    root.insert("streams".to_owned(), Value::Array(streams));
    serde_json::to_vec(&Value::Object(root)).unwrap_or_default()
}

fn encode_loki_proto(in_loki: &SemLoki) -> Result<Vec<u8>, String> {
    let mut w = PbWriter::default();
    for s in &in_loki.streams {
        let mut sm = PbWriter::default();
        let mut label = String::from("{");
        for (i, (k, v)) in s.labels.iter().enumerate() {
            if i > 0 {
                label.push_str(", ");
            }
            label.push_str(k);
            label.push('=');
            label.push_str(&serde_json::to_string(v).map_err(|e| e.to_string())?);
        }
        label.push('}');
        sm.bytes(1, label.as_bytes());
        for en in &s.entries {
            let ns = parse_i64_str(&en.ts_ns)?;
            sm.msg(2, |m| {
                m.msg(1, |ts| {
                    ts.varint(1, (ns / 1_000_000_000) as u64);
                    if ns % 1_000_000_000 != 0 {
                        ts.varint(2, (ns % 1_000_000_000) as u64);
                    }
                });
                m.bytes(2, en.line.as_bytes());
                if let Some(ref md) = en.metadata {
                    for (k, v) in md {
                        m.msg(3, |l| {
                            l.bytes(1, k.as_bytes());
                            l.bytes(2, v.as_bytes());
                        });
                    }
                }
            });
        }
        w.bytes(1, &sm.0);
    }
    Ok(w.0)
}

// ---------------------------------------------------------------------------
// Shared label / name / record normalization
// ---------------------------------------------------------------------------

fn safe_unit(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.:/<>-+ $".contains(c))
}

fn valid_metric_name(s: &str, utf8_mode: bool, max: usize) -> bool {
    if s.is_empty() || s.len() > max {
        return false;
    }
    if utf8_mode {
        return !s.contains(['\0', '\r', '\n']);
    }
    s.bytes().enumerate().all(|(i, b)| {
        b == b'_' || b == b':' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
    })
}

fn valid_label_name(s: &str, utf8_mode: bool, max: usize) -> bool {
    if s.is_empty() || s.len() > max {
        return false;
    }
    if utf8_mode {
        return !s.contains(['\0', '\r', '\n']);
    }
    s.bytes()
        .enumerate()
        .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn clean_labels(
    input: &[(String, String)],
    cfg: &ProfileCfg,
    rep: &mut ReportCounts,
) -> Result<Vec<(String, String)>, NormErr> {
    let mut out = Vec::with_capacity(input.len());
    let mut dropped = false;
    for (k, v) in input {
        if !valid_label_name(k, cfg.names_utf8, cfg.max_label_name_bytes) || k == "__name__" {
            return Err(NormErr::new(Reason::InvalidName, "label_name"));
        }
        if v.len() > cfg.max_label_value_bytes {
            return Err(NormErr::new(Reason::LimitExceeded, "label_value_bytes"));
        }
        if v.is_empty() {
            rep.add("empty_label_value_dropped", 1);
            dropped = true;
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    if out.len() > cfg.max_labels {
        return Err(NormErr::new(Reason::LimitExceeded, "label_count"));
    }
    if !out.windows(2).all(|w| w[0].0 <= w[1].0) {
        out.sort_by(|a, b| a.0.cmp(&b.0));
        rep.add("labels_sorted", 1);
    }
    for w in out.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(NormErr::new(Reason::DuplicateLabel, ""));
        }
    }
    if dropped {
        let mut seen = BTreeSet::new();
        for (k, _) in input {
            if !seen.insert(k.as_str()) {
                return Err(NormErr::new(Reason::DuplicateLabel, ""));
            }
        }
    }
    Ok(out)
}

fn series_key(name: &str, labels: &[(String, String)]) -> String {
    let mut out = String::new();
    let push_part = |dst: &mut String, s: &str| {
        for b in s.bytes() {
            match b {
                0 => dst.push_str("\x01\x02"),
                1 => dst.push_str("\x01\x01"),
                _ => dst.push(b as char),
            }
        }
    };
    push_part(&mut out, name);
    for (k, v) in labels {
        out.push('\0');
        push_part(&mut out, k);
        out.push('\0');
        push_part(&mut out, v);
    }
    out
}

fn ms_to_nano(ms: i64) -> Option<i64> {
    ms.checked_mul(1_000_000)
}

fn in_bounds(cfg: &ProfileCfg, ts: i64) -> bool {
    ts >= cfg.min_ts && ts <= cfg.max_ts
}

fn decode_hex_exact(s: &str, expected_bytes: usize) -> Option<String> {
    if s.len() != expected_bytes * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NormHist {
    is_float: bool,
    flavor: String,
    reset: String,
    schema: i32,
    count_u64: u64,
    count_bits: u64,
    zero_count_u64: u64,
    zero_count_bits: u64,
    sum_bits: u64,
    zero_threshold_bits: u64,
    pos_spans: Vec<(i32, u32)>,
    neg_spans: Vec<(i32, u32)>,
    pos_deltas: Vec<i64>,
    neg_deltas: Vec<i64>,
    pos_counts: Vec<u64>,
    neg_counts: Vec<u64>,
    custom: Vec<u64>,
}

impl NormHist {
    fn to_json(&self) -> Value {
        let spans_json = |sp: &[(i32, u32)]| -> Value {
            Value::Array(
                sp.iter()
                    .map(|&(o, l)| Value::Array(vec![Value::from(o), Value::from(l)]))
                    .collect(),
            )
        };
        let hex_u64 = |v: u64| Value::String(format!("{v:016x}"));
        let mut hp = Map::new();
        hp.insert("flavor".to_owned(), Value::String(self.flavor.clone()));
        hp.insert("reset".to_owned(), Value::String(self.reset.clone()));
        hp.insert("schema".to_owned(), Value::from(self.schema));
        hp.insert("sum".to_owned(), hex_u64(self.sum_bits));
        hp.insert(
            "zero_threshold".to_owned(),
            hex_u64(self.zero_threshold_bits),
        );
        if self.is_float {
            hp.insert("count".to_owned(), hex_u64(self.count_bits));
            hp.insert("zero_count".to_owned(), hex_u64(self.zero_count_bits));
            let mut pos = Map::new();
            pos.insert("spans".to_owned(), spans_json(&self.pos_spans));
            pos.insert(
                "counts".to_owned(),
                Value::Array(self.pos_counts.iter().map(|&v| hex_u64(v)).collect()),
            );
            let mut neg = Map::new();
            neg.insert("spans".to_owned(), spans_json(&self.neg_spans));
            neg.insert(
                "counts".to_owned(),
                Value::Array(self.neg_counts.iter().map(|&v| hex_u64(v)).collect()),
            );
            hp.insert("positive".to_owned(), Value::Object(pos));
            hp.insert("negative".to_owned(), Value::Object(neg));
        } else {
            hp.insert(
                "count".to_owned(),
                Value::String(self.count_u64.to_string()),
            );
            hp.insert(
                "zero_count".to_owned(),
                Value::String(self.zero_count_u64.to_string()),
            );
            let mut pos = Map::new();
            pos.insert("spans".to_owned(), spans_json(&self.pos_spans));
            pos.insert(
                "deltas".to_owned(),
                Value::Array(
                    self.pos_deltas
                        .iter()
                        .map(|&v| Value::String(v.to_string()))
                        .collect(),
                ),
            );
            let mut neg = Map::new();
            neg.insert("spans".to_owned(), spans_json(&self.neg_spans));
            neg.insert(
                "deltas".to_owned(),
                Value::Array(
                    self.neg_deltas
                        .iter()
                        .map(|&v| Value::String(v.to_string()))
                        .collect(),
                ),
            );
            hp.insert("positive".to_owned(), Value::Object(pos));
            hp.insert("negative".to_owned(), Value::Object(neg));
        }
        if !self.custom.is_empty() {
            hp.insert(
                "custom".to_owned(),
                Value::Array(self.custom.iter().map(|&v| hex_u64(v)).collect()),
            );
        }
        Value::Object(hp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NormMetric {
    ts: i64,
    name: String,
    labels: Vec<(String, String)>,
    sample_kind: String,
    bits: Option<u64>,
    hist: Option<NormHist>,
    unit: String,
    typ: String,
    start: Option<i64>,
    trace: Option<String>,
    span: Option<String>,
}

impl NormMetric {
    fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("kind".to_owned(), Value::String("metric".to_owned()));
        obj.insert("ts".to_owned(), Value::String(self.ts.to_string()));
        obj.insert("name".to_owned(), Value::String(self.name.clone()));
        let mut lbls = Map::new();
        for (k, v) in &self.labels {
            lbls.insert(k.clone(), Value::String(v.clone()));
        }
        obj.insert("labels".to_owned(), Value::Object(lbls));
        obj.insert("sample".to_owned(), Value::String(self.sample_kind.clone()));
        if let Some(b) = self.bits {
            obj.insert("bits".to_owned(), Value::String(format!("{b:016x}")));
        }
        obj.insert("unit".to_owned(), Value::String(self.unit.clone()));
        obj.insert("type".to_owned(), Value::String(self.typ.clone()));
        if let Some(st) = self.start {
            obj.insert("start".to_owned(), Value::String(st.to_string()));
        }
        if let Some(ref tr) = self.trace {
            obj.insert("trace".to_owned(), Value::String(tr.clone()));
        }
        if let Some(ref sp) = self.span {
            obj.insert("span".to_owned(), Value::String(sp.clone()));
        }
        if let Some(ref h) = self.hist {
            obj.insert("hist".to_owned(), h.to_json());
        }
        Value::Object(obj)
    }
}

#[derive(Clone, Debug)]
struct NormLog {
    ts: i64,
    stream: Vec<(String, String)>,
    template: String,
    fields: BTreeMap<String, String>,
    metadata: BTreeMap<String, String>,
}

impl NormLog {
    fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("kind".to_owned(), Value::String("log".to_owned()));
        obj.insert("ts".to_owned(), Value::String(self.ts.to_string()));
        let mut st = Map::new();
        for (k, v) in &self.stream {
            st.insert(k.clone(), Value::String(v.clone()));
        }
        obj.insert("stream".to_owned(), Value::Object(st));
        obj.insert("template".to_owned(), Value::String(self.template.clone()));
        let mut flds = Map::new();
        for (k, v) in &self.fields {
            flds.insert(k.clone(), Value::String(v.clone()));
        }
        obj.insert("fields".to_owned(), Value::Object(flds));
        let mut md = Map::new();
        for (k, v) in &self.metadata {
            md.insert(k.clone(), Value::String(v.clone()));
        }
        obj.insert("metadata".to_owned(), Value::Object(md));
        Value::Object(obj)
    }
}

fn finalize_metrics(
    metrics: Vec<NormMetric>,
    cfg: &ProfileCfg,
    rep: &mut ReportCounts,
) -> Result<Vec<Value>, NormErr> {
    let mut by_series: BTreeMap<String, Vec<NormMetric>> = BTreeMap::new();
    for m in metrics {
        let key = series_key(&m.name, &m.labels);
        by_series.entry(key).or_default().push(m);
    }
    let mut out = Vec::new();
    for (_, mut pts) in by_series {
        let mut ooo = false;
        for w in pts.windows(2) {
            if w[0].ts > w[1].ts {
                ooo = true;
                break;
            }
        }
        if ooo {
            if cfg.out_of_order_reject {
                return Err(NormErr::new(Reason::OutOfOrder, "series_out_of_order"));
            }
            pts.sort_by_key(|p| p.ts);
            rep.add("out_of_order_sorted", 1);
        }
        let mut deduped: Vec<NormMetric> = Vec::with_capacity(pts.len());
        for p in pts {
            if let Some(prev) = deduped.last()
                && prev.ts == p.ts
            {
                if prev == &p {
                    rep.add("exact_duplicate_collapsed", 1);
                    continue;
                }
                return Err(NormErr::new(
                    Reason::ConflictingDuplicate,
                    "equal_timestamp_conflict",
                ));
            }
            deduped.push(p);
        }
        for p in deduped {
            out.push(p.to_json());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// OpenMetrics decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct OmFamily {
    name: String,
    typ: String,
    unit: String,
    declared: bool,
    sampled: bool,
}

impl OmFamily {
    fn has(&self, n: &str) -> bool {
        match self.typ.as_str() {
            "counter" => {
                n == format!("{}_total", self.name) || n == format!("{}_created", self.name)
            }
            "histogram" => {
                n == format!("{}_bucket", self.name)
                    || n == format!("{}_count", self.name)
                    || n == format!("{}_sum", self.name)
                    || n == format!("{}_created", self.name)
            }
            "summary" => {
                n == self.name
                    || n == format!("{}_count", self.name)
                    || n == format!("{}_sum", self.name)
                    || n == format!("{}_created", self.name)
            }
            _ => n == self.name,
        }
    }
}

struct OmSample {
    fam_name: String,
    name: String,
    labels: Vec<(String, String)>,
    bits: u64,
    ts: i64,
    trace: Option<String>,
    span: Option<String>,
}

fn om_cut_space(s: &str) -> (&str, &str) {
    match s.find(' ') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    }
}

type ParsedOmLabels<'a> = (Vec<(String, String)>, &'a str);

fn om_parse_labels<'a>(mut s: &'a str, cfg: &ProfileCfg) -> Result<ParsedOmLabels<'a>, NormErr> {
    let mut out = Vec::new();
    if let Some(rest) = s.strip_prefix('}') {
        return Ok((out, rest));
    }
    loop {
        let Some(eq) = s.find('=') else {
            return Err(NormErr::new(Reason::Malformed, "label_syntax"));
        };
        if eq == 0 || !s[eq + 1..].starts_with('"') {
            return Err(NormErr::new(Reason::Malformed, "label_syntax"));
        }
        let name = &s[..eq];
        if name.starts_with('"') {
            return Err(NormErr::new(Reason::Unrepresentable, "quoted_name"));
        }
        let bytes = s.as_bytes();
        let mut j = eq + 2;
        let mut val = String::new();
        let mut closed = false;
        while j < bytes.len() {
            let c = bytes[j];
            if c == b'\\' {
                if j + 1 >= bytes.len() {
                    return Err(NormErr::new(Reason::Malformed, "label_escape"));
                }
                match bytes[j + 1] {
                    b'\\' => val.push('\\'),
                    b'"' => val.push('"'),
                    b'n' => val.push('\n'),
                    _ => return Err(NormErr::new(Reason::Malformed, "label_escape")),
                }
                j += 2;
                continue;
            }
            if c == b'"' {
                closed = true;
                j += 1;
                break;
            }
            let ch = s[j..].chars().next().unwrap();
            val.push(ch);
            if val.len() > cfg.max_label_value_bytes {
                return Err(NormErr::new(Reason::LimitExceeded, "label_value_bytes"));
            }
            j += ch.len_utf8();
        }
        if !closed || j >= bytes.len() {
            return Err(NormErr::new(Reason::Malformed, "label_unterminated"));
        }
        if out.len() > cfg.max_labels {
            return Err(NormErr::new(Reason::LimitExceeded, "label_count"));
        }
        out.push((name.to_owned(), val));
        match bytes[j] {
            b'}' => return Ok((out, &s[j + 1..])),
            b',' => s = &s[j + 1..],
            _ => return Err(NormErr::new(Reason::Malformed, "label_syntax")),
        }
    }
}

fn om_parse_value(tok: &str) -> Result<u64, NormErr> {
    match tok {
        "NaN" => return Ok(0x7ff8_0000_0000_0001u64),
        "+Inf" => return Ok(f64::INFINITY.to_bits()),
        "-Inf" => return Ok(f64::NEG_INFINITY.to_bits()),
        "" => return Err(NormErr::new(Reason::Malformed, "value")),
        _ => {}
    }
    let bytes = tok.as_bytes();
    let mut integer = true;
    for (i, &c) in bytes.iter().enumerate() {
        match c {
            b'0'..=b'9' => {}
            b'-' | b'+' if i == 0 || bytes[i - 1] == b'e' || bytes[i - 1] == b'E' => {
                if i > 0 {
                    integer = false;
                }
            }
            b'.' | b'e' | b'E' => integer = false,
            _ => return Err(NormErr::new(Reason::Malformed, "value")),
        }
    }
    let f = tok
        .parse::<f64>()
        .map_err(|_| NormErr::new(Reason::Malformed, "value"))?;
    if f.is_infinite() {
        return Err(NormErr::new(
            Reason::Unrepresentable,
            "value_out_of_float64_range",
        ));
    }
    if integer {
        let digits = tok.trim_start_matches(['+', '-']);
        let u = digits
            .parse::<u64>()
            .map_err(|_| NormErr::new(Reason::Unrepresentable, "integer_not_exact_float64"))?;
        if u > (1u64 << 53) {
            let g = u as f64;
            if g >= 18_446_744_073_709_551_616.0 || (g as u64) != u {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "integer_not_exact_float64",
                ));
            }
        }
    }
    Ok(f.to_bits())
}

fn om_parse_seconds(tok: &str) -> Result<i64, NormErr> {
    let (neg, s) = if let Some(rest) = tok.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = tok.strip_prefix('+') {
        (false, rest)
    } else {
        (false, tok)
    };
    let (whole, frac_raw) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty()
        || whole.len() > 19
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(NormErr::new(Reason::Malformed, "timestamp"));
    }
    let frac = frac_raw.trim_end_matches('0');
    if frac.len() > 9 {
        return Err(NormErr::new(
            Reason::Unrepresentable,
            "timestamp_sub_nanosecond",
        ));
    }
    let sec = whole
        .parse::<u64>()
        .map_err(|_| NormErr::new(Reason::TimestampOutOfRange, "timestamp"))?;
    if sec > (i64::MAX as u64) / 1_000_000_000 {
        return Err(NormErr::new(Reason::TimestampOutOfRange, "timestamp"));
    }
    let fr: u64 = if frac.is_empty() {
        0
    } else {
        let mut padded = frac.to_owned();
        while padded.len() < 9 {
            padded.push('0');
        }
        padded.parse::<u64>().unwrap_or(0)
    };
    let mag = sec * 1_000_000_000 + fr;
    if neg {
        if mag > (1u64 << 63) {
            return Err(NormErr::new(Reason::TimestampOutOfRange, "timestamp"));
        }
        Ok((mag.wrapping_neg()) as i64)
    } else {
        if mag > i64::MAX as u64 {
            return Err(NormErr::new(Reason::TimestampOutOfRange, "timestamp"));
        }
        Ok(mag as i64)
    }
}

fn without_bucket_labels(labels: &[(String, String)]) -> Vec<(String, String)> {
    labels
        .iter()
        .filter(|(k, _)| k != "le" && k != "quantile")
        .cloned()
        .collect()
}

fn decode_openmetrics(
    body: &[u8],
    cfg: &ProfileCfg,
) -> Result<(Vec<Value>, ReportCounts), NormErr> {
    if body.len() > cfg.max_decoded_bytes {
        return Err(NormErr::new(Reason::TooLarge, "body"));
    }
    let text = std::str::from_utf8(body).map_err(|_| NormErr::new(Reason::Malformed, "utf8"))?;
    let mut rep = ReportCounts::default();
    let mut fams: BTreeMap<String, OmFamily> = BTreeMap::new();
    let mut cur_fam: Option<String> = None;
    let mut samples: Vec<OmSample> = Vec::new();
    let mut created: BTreeMap<String, i64> = BTreeMap::new();
    let mut seen_series: BTreeSet<String> = BTreeSet::new();
    let mut eof = false;

    for raw_line in text.split('\n') {
        if eof {
            if raw_line.is_empty() {
                continue;
            }
            return Err(NormErr::new(Reason::Malformed, "content_after_eof"));
        }
        if raw_line.contains('\r') || raw_line.contains('\0') {
            return Err(NormErr::new(Reason::Malformed, "control_character"));
        }
        if raw_line.is_empty() {
            return Err(NormErr::new(Reason::Malformed, "blank_line"));
        }
        if raw_line == "# EOF" {
            eof = true;
            continue;
        }
        if raw_line.starts_with('#') {
            let parts: Vec<&str> = raw_line.splitn(4, ' ').collect();
            if parts.len() < 3 || parts[0] != "#" {
                return Err(NormErr::new(Reason::Malformed, "comment"));
            }
            let (kind, name) = (parts[1], parts[2]);
            if name.starts_with('"') {
                return Err(NormErr::new(Reason::Unrepresentable, "quoted_name"));
            }
            let rest = if parts.len() == 4 { parts[3] } else { "" };
            let ensure_desc = |fams: &mut BTreeMap<String, OmFamily>,
                               cur: &mut Option<String>,
                               name: &str|
             -> Result<Option<String>, NormErr> {
                if cur.as_deref() == Some(name) {
                    return Ok(Some(name.to_owned()));
                }
                if fams.contains_key(name) {
                    return Ok(None);
                }
                if fams.len() >= cfg.max_series {
                    return Err(NormErr::new(Reason::LimitExceeded, "families"));
                }
                fams.insert(
                    name.to_owned(),
                    OmFamily {
                        name: name.to_owned(),
                        typ: "unknown".to_owned(),
                        unit: String::new(),
                        declared: false,
                        sampled: false,
                    },
                );
                *cur = Some(name.to_owned());
                Ok(Some(name.to_owned()))
            };
            match kind {
                "TYPE" => {
                    if parts.len() != 4 || !valid_metric_name(name, cfg.names_utf8, 1024) {
                        return Err(NormErr::new(Reason::Malformed, "type_line"));
                    }
                    match rest {
                        "counter" | "gauge" | "histogram" | "summary" | "unknown" => {}
                        "gaugehistogram" | "info" | "stateset" => {
                            return Err(NormErr::new(
                                Reason::Unrepresentable,
                                format!("metric_type_{rest}"),
                            ));
                        }
                        _ => return Err(NormErr::new(Reason::Malformed, "metric_type")),
                    }
                    let Some(fname) = ensure_desc(&mut fams, &mut cur_fam, name)? else {
                        return Err(NormErr::new(Reason::Malformed, "family_redeclared"));
                    };
                    let f = fams.get_mut(&fname).unwrap();
                    if f.declared || f.sampled {
                        return Err(NormErr::new(Reason::Malformed, "family_redeclared"));
                    }
                    f.typ = rest.to_owned();
                    f.declared = true;
                }
                "UNIT" => {
                    let Some(fname) = ensure_desc(&mut fams, &mut cur_fam, name)? else {
                        return Err(NormErr::new(Reason::Malformed, "unit_line"));
                    };
                    if !rest.is_empty() && !safe_unit(rest) {
                        return Err(NormErr::new(Reason::Malformed, "unit"));
                    }
                    fams.get_mut(&fname).unwrap().unit = rest.to_owned();
                }
                "HELP" => {
                    if ensure_desc(&mut fams, &mut cur_fam, name)?.is_none() {
                        return Err(NormErr::new(Reason::Malformed, "help_line"));
                    }
                    if !cfg.help_discard {
                        return Err(NormErr::new(Reason::Unrepresentable, "help_text"));
                    }
                    rep.add("help_text_discarded", 1);
                }
                _ => return Err(NormErr::new(Reason::Malformed, "comment")),
            }
            continue;
        }

        // Sample line
        let mut i = 0;
        let bytes = raw_line.as_bytes();
        while i < bytes.len() && bytes[i] != b'{' && bytes[i] != b' ' {
            i += 1;
        }
        let name = &raw_line[..i];
        if name.starts_with('"') || (name.is_empty() && raw_line.starts_with("{\"")) {
            return Err(NormErr::new(Reason::Unrepresentable, "quoted_name"));
        }
        if !valid_metric_name(name, cfg.names_utf8, 1024) {
            return Err(NormErr::new(Reason::InvalidName, "metric_name"));
        }
        let mut rest = &raw_line[i..];
        let labels = if let Some(after_brace) = rest.strip_prefix('{') {
            let (ls, rem) = om_parse_labels(after_brace, cfg)?;
            rest = rem;
            ls
        } else {
            Vec::new()
        };
        let Some(after_sp) = rest.strip_prefix(' ') else {
            return Err(NormErr::new(Reason::Malformed, "missing_value"));
        };
        let (val_tok, mut rem) = om_cut_space(after_sp);
        let bits = om_parse_value(val_tok)?;
        let mut ts_tok = "";
        let mut ex_tok = None;
        if !rem.is_empty() {
            rem = &rem[1..];
            if let Some(ex) = rem.strip_prefix("# ") {
                ex_tok = Some(ex);
            } else {
                let (t, rem2) = om_cut_space(rem);
                ts_tok = t;
                if !rem2.is_empty() {
                    let rem3 = &rem2[1..];
                    let Some(ex) = rem3.strip_prefix("# ") else {
                        return Err(NormErr::new(Reason::Malformed, "trailing_content"));
                    };
                    ex_tok = Some(ex);
                }
            }
        }

        // Resolve family
        let fam_name = if let Some(ref cur) = cur_fam
            && fams[cur].has(name)
        {
            fams.get_mut(cur).unwrap().sampled = true;
            cur.clone()
        } else if fams.contains_key(name) {
            return Err(NormErr::new(Reason::Malformed, "interleaved_family"));
        } else {
            if fams.len() >= cfg.max_series {
                return Err(NormErr::new(Reason::LimitExceeded, "families"));
            }
            fams.insert(
                name.to_owned(),
                OmFamily {
                    name: name.to_owned(),
                    typ: "unknown".to_owned(),
                    unit: String::new(),
                    declared: false,
                    sampled: true,
                },
            );
            cur_fam = Some(name.to_owned());
            name.to_owned()
        };
        let fam_typ = fams[&fam_name].typ.clone();

        if fam_typ != "unknown" && fam_typ != "gauge" && name == format!("{fam_name}_created") {
            if ex_tok.is_some() {
                return Err(NormErr::new(Reason::Malformed, "exemplar_on_created"));
            }
            let sec = om_parse_seconds(val_tok)?;
            let clean = clean_labels(&without_bucket_labels(&labels), cfg, &mut rep)?;
            let key = format!("{fam_name}\0{}", series_key("", &clean));
            if created.contains_key(&key) {
                return Err(NormErr::new(Reason::Malformed, "duplicate_created"));
            }
            created.insert(key, sec);
            continue;
        }
        if f64::from_bits(bits).is_nan() && fam_typ == "counter" {
            return Err(NormErr::new(Reason::Malformed, "counter_nan"));
        }
        let ts = if ts_tok.is_empty() {
            if cfg.default_ts == 0 {
                return Err(NormErr::new(Reason::Malformed, "missing_timestamp"));
            }
            cfg.default_ts
        } else {
            om_parse_seconds(ts_tok)?
        };
        if !in_bounds(cfg, ts) {
            return Err(NormErr::new(Reason::TimestampOutOfRange, "sample"));
        }

        let mut trace = None;
        let mut span = None;
        if let Some(ex) = ex_tok {
            let allowed = (fam_typ == "counter" && name == format!("{fam_name}_total"))
                || (fam_typ == "histogram" && name == format!("{fam_name}_bucket"));
            if !allowed {
                return Err(NormErr::new(Reason::Malformed, "exemplar_placement"));
            }
            if !cfg.exemplars_trace_link {
                return Err(NormErr::new(Reason::Unrepresentable, "exemplar"));
            }
            let Some(after_b) = ex.strip_prefix('{') else {
                return Err(NormErr::new(Reason::Malformed, "exemplar_syntax"));
            };
            let (ex_labels, ex_rem) = om_parse_labels(after_b, cfg)?;
            let runes: usize = ex_labels
                .iter()
                .map(|(k, v)| k.chars().count() + v.chars().count())
                .sum();
            if runes > 128 {
                return Err(NormErr::new(Reason::Malformed, "exemplar_label_runes"));
            }
            let Some(after_ex_sp) = ex_rem.strip_prefix(' ') else {
                return Err(NormErr::new(Reason::Malformed, "exemplar_value"));
            };
            let (ev, ex_rem2) = om_cut_space(after_ex_sp);
            let _ = om_parse_value(ev)?;
            if !ex_rem2.is_empty() {
                let (et, more) = om_cut_space(&ex_rem2[1..]);
                if !more.is_empty() {
                    return Err(NormErr::new(Reason::Malformed, "exemplar_trailing"));
                }
                let _ = om_parse_seconds(et)?;
            }
            let mut tr = "";
            let mut sp = "";
            for (k, v) in &ex_labels {
                if k == "trace_id" {
                    tr = v;
                } else if k == "span_id" {
                    sp = v;
                }
            }
            if tr.is_empty() {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "exemplar_without_trace_id",
                ));
            }
            trace = Some(
                decode_hex_exact(tr, 16)
                    .ok_or_else(|| NormErr::new(Reason::Unrepresentable, "exemplar_trace_id"))?,
            );
            if !sp.is_empty() {
                span =
                    Some(decode_hex_exact(sp, 8).ok_or_else(|| {
                        NormErr::new(Reason::Unrepresentable, "exemplar_span_id")
                    })?);
            }
            rep.add("exemplar_value_timestamp_labels_discarded", 1);
        }

        if samples.len() >= cfg.max_samples {
            return Err(NormErr::new(Reason::LimitExceeded, "samples"));
        }
        let skey = series_key(name, &labels);
        if !seen_series.contains(&skey) {
            if seen_series.len() >= cfg.max_series {
                return Err(NormErr::new(Reason::LimitExceeded, "series"));
            }
            seen_series.insert(skey);
        }
        samples.push(OmSample {
            fam_name,
            name: name.to_owned(),
            labels,
            bits,
            ts,
            trace,
            span,
        });
    }

    if !eof {
        return Err(NormErr::new(Reason::Malformed, "missing_eof"));
    }
    if samples.is_empty() {
        return Err(NormErr::new(Reason::Malformed, "no_samples"));
    }

    let mut matched_created = BTreeSet::new();
    let mut mapped_summary = BTreeSet::new();
    let mut metrics = Vec::with_capacity(samples.len());
    for s in samples {
        let labels = clean_labels(&s.labels, cfg, &mut rep)?;
        let fam = &fams[&s.fam_name];
        let unit = if fam.unit.is_empty() {
            cfg.default_unit.clone()
        } else {
            fam.unit.clone()
        };
        let typ = if fam.typ == "summary" {
            if mapped_summary.insert(fam.name.clone()) {
                rep.add("type_mapped_to_unknown", 1);
            }
            "unknown".to_owned()
        } else {
            fam.typ.clone()
        };
        let mut start = None;
        if matches!(fam.typ.as_str(), "counter" | "histogram" | "summary") {
            let key = format!(
                "{}\0{}",
                fam.name,
                series_key("", &without_bucket_labels(&labels))
            );
            if let Some(&ns) = created.get(&key) {
                start = Some(ns);
                matched_created.insert(key);
            }
        }
        metrics.push(NormMetric {
            ts: s.ts,
            name: s.name,
            labels,
            sample_kind: "float".to_owned(),
            bits: Some(s.bits),
            hist: None,
            unit,
            typ,
            start,
            trace: s.trace,
            span: s.span,
        });
    }
    for key in created.keys() {
        if matched_created.contains(key) {
            rep.add("created_timestamp_applied", 1);
        } else {
            rep.add("created_timestamp_without_series", 1);
        }
    }
    let recs = finalize_metrics(metrics, cfg, &mut rep)?;
    Ok((recs, rep))
}

// ---------------------------------------------------------------------------
// RemoteWrite v1 & v2 decoder
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RwSample {
    bits: u64,
    ts: i64,
    start: i64,
}

#[derive(Default)]
struct RwExemplar {
    labels: Vec<(String, String)>,
    ts: i64,
}

#[derive(Default)]
struct RwHist {
    count_int: u64,
    count_float: u64,
    zero_int: u64,
    zero_float: u64,
    has_ci: bool,
    has_cf: bool,
    has_zi: bool,
    has_zf: bool,
    sum: u64,
    zero_threshold: u64,
    schema: i32,
    neg_spans: Vec<(i32, u32)>,
    pos_spans: Vec<(i32, u32)>,
    neg_deltas: Vec<i64>,
    pos_deltas: Vec<i64>,
    neg_counts: Vec<u64>,
    pos_counts: Vec<u64>,
    custom: Vec<u64>,
    reset: u64,
    ts: i64,
    start: i64,
}

#[derive(Default)]
struct RwSeries {
    labels: Vec<(String, String)>,
    samples: Vec<RwSample>,
    hists: Vec<RwHist>,
    exemplars: Vec<RwExemplar>,
    has_meta: bool,
    mtype: u64,
    help: String,
    unit: String,
}

fn pb_str(f: &PbField<'_>, max: usize, what: &str) -> Result<String, NormErr> {
    if f.wt != 2 {
        return Err(NormErr::new(Reason::Malformed, what));
    }
    if f.b.len() > max {
        return Err(NormErr::new(Reason::LimitExceeded, what));
    }
    std::str::from_utf8(f.b)
        .map(str::to_owned)
        .map_err(|_| NormErr::new(Reason::Malformed, format!("{what}_utf8")))
}

fn add_refs(refs: &mut Vec<u64>, f: &PbField<'_>, limit: usize, what: &str) -> Result<(), NormErr> {
    match f.wt {
        0 => {
            if refs.len() >= limit {
                return Err(NormErr::new(Reason::LimitExceeded, what));
            }
            refs.push(f.v);
        }
        2 => {
            let mut b = f.b;
            while !b.is_empty() {
                let Some((v, n)) = read_uvarint(b) else {
                    return Err(NormErr::new(Reason::Malformed, "symbol_ref"));
                };
                if refs.len() >= limit {
                    return Err(NormErr::new(Reason::LimitExceeded, what));
                }
                refs.push(v);
                b = &b[n..];
            }
        }
        _ => return Err(NormErr::new(Reason::Malformed, "symbol_ref")),
    }
    Ok(())
}

fn parse_rw_sample(b: &[u8], v2: bool) -> Result<RwSample, NormErr> {
    let mut s = RwSample::default();
    let (mut sv, mut st, mut ss) = (false, false, false);
    pb_walk(b, |f| {
        match (f.num, f.wt) {
            (1, 1) if !sv => {
                s.bits = f.v;
                sv = true;
            }
            (2, 0) if !st => {
                s.ts = f.v as i64;
                st = true;
            }
            (3, 0) if !ss && v2 => {
                s.start = f.v as i64;
                ss = true;
            }
            (1..=3, _) => return Err(NormErr::new(Reason::Malformed, "sample")),
            _ => return Err(NormErr::new(Reason::Unrepresentable, "sample_field")),
        }
        Ok(())
    })?;
    Ok(s)
}

fn parse_rw_span(b: &[u8]) -> Result<(i32, u32), NormErr> {
    let mut off = 0i32;
    let mut len = 0u32;
    pb_walk(b, |f| {
        match (f.num, f.wt) {
            (1, 0) => {
                let o = zigzag_dec(f.v);
                off =
                    i32::try_from(o).map_err(|_| NormErr::new(Reason::Malformed, "span_offset"))?;
            }
            (2, 0) => {
                len = u32::try_from(f.v)
                    .map_err(|_| NormErr::new(Reason::Malformed, "span_length"))?;
            }
            (1..=2, _) => return Err(NormErr::new(Reason::Malformed, "span")),
            _ => return Err(NormErr::new(Reason::Unrepresentable, "span_field")),
        }
        Ok(())
    })?;
    Ok((off, len))
}

fn parse_packed_sint(f: &PbField<'_>, dst: &mut Vec<i64>, max: usize) -> Result<(), NormErr> {
    match f.wt {
        0 => {
            if dst.len() >= max {
                return Err(NormErr::new(Reason::LimitExceeded, "histogram_buckets"));
            }
            dst.push(zigzag_dec(f.v));
        }
        2 => {
            let mut b = f.b;
            while !b.is_empty() {
                let Some((v, n)) = read_uvarint(b) else {
                    return Err(NormErr::new(Reason::Malformed, "packed_varint"));
                };
                if dst.len() >= max {
                    return Err(NormErr::new(Reason::LimitExceeded, "histogram_buckets"));
                }
                dst.push(zigzag_dec(v));
                b = &b[n..];
            }
        }
        _ => return Err(NormErr::new(Reason::Malformed, "packed_varint")),
    }
    Ok(())
}

fn parse_packed_double(f: &PbField<'_>, dst: &mut Vec<u64>, max: usize) -> Result<(), NormErr> {
    match f.wt {
        1 => {
            if dst.len() >= max {
                return Err(NormErr::new(Reason::LimitExceeded, "histogram_buckets"));
            }
            dst.push(f.v);
        }
        2 => {
            if !f.b.len().is_multiple_of(8) {
                return Err(NormErr::new(Reason::Malformed, "packed_double"));
            }
            if dst.len() + f.b.len() / 8 > max {
                return Err(NormErr::new(Reason::LimitExceeded, "histogram_buckets"));
            }
            for chunk in f.b.as_chunks::<8>().0 {
                dst.push(u64::from_le_bytes(*chunk));
            }
        }
        _ => return Err(NormErr::new(Reason::Malformed, "packed_double")),
    }
    Ok(())
}

fn parse_rw_hist(b: &[u8], v2: bool, cfg: &ProfileCfg) -> Result<RwHist, NormErr> {
    let mut h = RwHist::default();
    let mut seen = [false; 18];
    pb_walk(b, |f| {
        if (f.num as usize) < seen.len() {
            let idx = f.num as usize;
            if seen[idx] && !matches!(idx, 8 | 9 | 10 | 11 | 12 | 13 | 16) {
                return Err(NormErr::new(Reason::Malformed, "histogram_repeated_field"));
            }
            seen[idx] = true;
        }
        match (f.num, f.wt) {
            (1, 0) => {
                h.count_int = f.v;
                h.has_ci = true;
            }
            (2, 1) => {
                h.count_float = f.v;
                h.has_cf = true;
            }
            (3, 1) => h.sum = f.v,
            (4, 0) => {
                let s = zigzag_dec(f.v);
                h.schema =
                    i32::try_from(s).map_err(|_| NormErr::new(Reason::Malformed, "schema"))?;
            }
            (5, 1) => h.zero_threshold = f.v,
            (6, 0) => {
                h.zero_int = f.v;
                h.has_zi = true;
            }
            (7, 1) => {
                h.zero_float = f.v;
                h.has_zf = true;
            }
            (8, 2) => {
                if h.neg_spans.len() >= cfg.max_buckets {
                    return Err(NormErr::new(Reason::LimitExceeded, "histogram_spans"));
                }
                h.neg_spans.push(parse_rw_span(f.b)?);
            }
            (11, 2) => {
                if h.pos_spans.len() >= cfg.max_buckets {
                    return Err(NormErr::new(Reason::LimitExceeded, "histogram_spans"));
                }
                h.pos_spans.push(parse_rw_span(f.b)?);
            }
            (9, _) => parse_packed_sint(&f, &mut h.neg_deltas, cfg.max_buckets)?,
            (12, _) => parse_packed_sint(&f, &mut h.pos_deltas, cfg.max_buckets)?,
            (10, _) => parse_packed_double(&f, &mut h.neg_counts, cfg.max_buckets)?,
            (13, _) => parse_packed_double(&f, &mut h.pos_counts, cfg.max_buckets)?,
            (14, 0) => h.reset = f.v,
            (15, 0) => h.ts = f.v as i64,
            (16, _) => {
                if !v2 {
                    return Err(NormErr::new(
                        Reason::Unrepresentable,
                        "custom_buckets_in_v1",
                    ));
                }
                parse_packed_double(&f, &mut h.custom, cfg.max_buckets)?;
            }
            (17, 0) if v2 => h.start = f.v as i64,
            (1..=17, _) => return Err(NormErr::new(Reason::Malformed, "histogram")),
            _ => return Err(NormErr::new(Reason::Unrepresentable, "histogram_field")),
        }
        Ok(())
    })?;
    Ok(h)
}

fn split_metric_name(labels: &[(String, String)]) -> (String, Vec<(String, String)>) {
    let mut name = String::new();
    let mut rest = Vec::with_capacity(labels.len());
    for (k, v) in labels {
        if k == "__name__" {
            if !name.is_empty() || v.is_empty() {
                return (String::new(), Vec::new());
            }
            name = v.clone();
        } else {
            rest.push((k.clone(), v.clone()));
        }
    }
    (name, rest)
}

fn decode_remote_write(
    body: &[u8],
    v2: bool,
    cfg: &ProfileCfg,
) -> Result<(Vec<Value>, ReportCounts), NormErr> {
    if body.len() > cfg.max_compressed_bytes {
        return Err(NormErr::new(Reason::TooLarge, "body"));
    }
    let plain = snappy_decode(body, cfg.max_decoded_bytes)?;
    let mut rep = ReportCounts::default();
    let mut all_metrics = Vec::new();
    let mut parsed_series: Vec<RwSeries> = Vec::new();

    if !v2 {
        let mut raw_series = Vec::new();
        let mut raw_meta = Vec::new();
        pb_walk(&plain, |f| match (f.num, f.wt) {
            (1, 2) => {
                if raw_series.len() >= cfg.max_series {
                    return Err(NormErr::new(Reason::LimitExceeded, "series"));
                }
                raw_series.push(f.b);
                Ok(())
            }
            (3, 2) => {
                if raw_meta.len() >= cfg.max_series {
                    return Err(NormErr::new(Reason::LimitExceeded, "metadata"));
                }
                raw_meta.push(f.b);
                Ok(())
            }
            _ => Err(NormErr::new(Reason::Unrepresentable, "write_request_field")),
        })?;

        #[derive(Clone)]
        struct V1Meta {
            typ: u64,
            help: String,
            unit: String,
            used: bool,
        }
        let mut meta_map: BTreeMap<String, V1Meta> = BTreeMap::new();
        for rm in raw_meta {
            let mut m = V1Meta {
                typ: 0,
                help: String::new(),
                unit: String::new(),
                used: false,
            };
            let mut family = String::new();
            let (mut sf, mut sy) = (false, false);
            pb_walk(rm, |f| {
                match f.num {
                    1 if f.wt == 0 && !sy => {
                        m.typ = f.v;
                        sy = true;
                    }
                    2 if !sf => {
                        family = pb_str(&f, 1024, "metadata_family")?;
                        sf = true;
                    }
                    4 => m.help = pb_str(&f, 4096, "metadata_help")?,
                    5 => m.unit = pb_str(&f, 64, "metadata_unit")?,
                    _ => return Err(NormErr::new(Reason::Unrepresentable, "metadata_field")),
                }
                Ok(())
            })?;
            if family.is_empty() {
                return Err(NormErr::new(Reason::Malformed, "metadata_family"));
            }
            if let Some(prev) = meta_map.get(&family)
                && (prev.typ != m.typ || prev.help != m.help || prev.unit != m.unit)
            {
                return Err(NormErr::new(Reason::ConflictingDuplicate, "metadata"));
            }
            meta_map.insert(family, m);
        }

        let parse_v1_label = |b: &[u8]| -> Result<(String, String), NormErr> {
            let mut name = String::new();
            let mut val = String::new();
            let (mut sn, mut sv) = (false, false);
            pb_walk(b, |f| {
                match f.num {
                    1 if !sn => {
                        name = pb_str(&f, cfg.max_label_name_bytes, "label_name")?;
                        sn = true;
                    }
                    2 if !sv => {
                        val = pb_str(&f, cfg.max_label_value_bytes, "label_value")?;
                        sv = true;
                    }
                    1..=2 => return Err(NormErr::new(Reason::Malformed, "label")),
                    _ => return Err(NormErr::new(Reason::Unrepresentable, "label_field")),
                }
                Ok(())
            })?;
            Ok((name, val))
        };

        for rs in raw_series {
            let mut s = RwSeries::default();
            pb_walk(rs, |f| {
                if f.wt != 2 {
                    return Err(NormErr::new(Reason::Malformed, "timeseries"));
                }
                match f.num {
                    1 => {
                        if s.labels.len() > cfg.max_labels {
                            return Err(NormErr::new(Reason::LimitExceeded, "label_count"));
                        }
                        s.labels.push(parse_v1_label(f.b)?);
                    }
                    2 => s.samples.push(parse_rw_sample(f.b, false)?),
                    3 => {
                        let mut ex = RwExemplar::default();
                        pb_walk(f.b, |ef| {
                            match (ef.num, ef.wt) {
                                (1, 2) => ex.labels.push(parse_v1_label(ef.b)?),
                                (2, 1) => {}
                                (3, 0) => ex.ts = ef.v as i64,
                                (1..=3, _) => {
                                    return Err(NormErr::new(Reason::Malformed, "exemplar"));
                                }
                                _ => {
                                    return Err(NormErr::new(
                                        Reason::Unrepresentable,
                                        "exemplar_field",
                                    ));
                                }
                            }
                            Ok(())
                        })?;
                        s.exemplars.push(ex);
                    }
                    4 => s.hists.push(parse_rw_hist(f.b, false, cfg)?),
                    _ => return Err(NormErr::new(Reason::Unrepresentable, "timeseries_field")),
                }
                Ok(())
            })?;
            let (name, _) = split_metric_name(&s.labels);
            let mut found_key = None;
            if meta_map.contains_key(&name) {
                found_key = Some(name.clone());
            } else {
                for suf in ["_bucket", "_count", "_sum", "_total", "_created"] {
                    if let Some(base) = name.strip_suffix(suf)
                        && !base.is_empty()
                        && meta_map.contains_key(base)
                    {
                        found_key = Some(base.to_owned());
                        break;
                    }
                }
            }
            if let Some(k) = found_key {
                let m = meta_map.get_mut(&k).unwrap();
                s.has_meta = true;
                s.mtype = m.typ;
                s.help = m.help.clone();
                s.unit = m.unit.clone();
                m.used = true;
            }
            parsed_series.push(s);
        }
        for m in meta_map.values() {
            if !m.used {
                rep.add("metadata_without_series", 1);
            }
        }
    } else {
        let mut symbols: Vec<&[u8]> = Vec::new();
        let mut raw_series: Vec<&[u8]> = Vec::new();
        pb_walk(&plain, |f| match (f.num, f.wt) {
            (4, 2) => {
                symbols.push(f.b);
                Ok(())
            }
            (5, 2) => {
                if raw_series.len() >= cfg.max_series {
                    return Err(NormErr::new(Reason::LimitExceeded, "series"));
                }
                raw_series.push(f.b);
                Ok(())
            }
            _ => Err(NormErr::new(Reason::Unrepresentable, "request_field")),
        })?;
        if !raw_series.is_empty() && (symbols.is_empty() || !symbols[0].is_empty()) {
            return Err(NormErr::new(Reason::Malformed, "symbols_prefix"));
        }
        let get_sym = |r: u64, max: usize, what: &str| -> Result<String, NormErr> {
            let Some(&raw) = symbols.get(r as usize) else {
                return Err(NormErr::new(Reason::Malformed, "symbol_ref"));
            };
            if raw.len() > max {
                return Err(NormErr::new(Reason::LimitExceeded, what));
            }
            std::str::from_utf8(raw)
                .map(str::to_owned)
                .map_err(|_| NormErr::new(Reason::Malformed, format!("{what}_utf8")))
        };
        let refs_to_labels =
            |refs: &[u64], nw: &str, vw: &str| -> Result<Vec<(String, String)>, NormErr> {
                if !refs.len().is_multiple_of(2) {
                    return Err(NormErr::new(Reason::Malformed, "symbol_ref_pairs"));
                }
                let mut out = Vec::with_capacity(refs.len() / 2);
                for pair in refs.as_chunks::<2>().0 {
                    out.push((
                        get_sym(pair[0], cfg.max_label_name_bytes, nw)?,
                        get_sym(pair[1], cfg.max_label_value_bytes, vw)?,
                    ));
                }
                Ok(out)
            };

        for rs in raw_series {
            let mut s = RwSeries::default();
            let mut label_refs = Vec::new();
            let mut have_meta = false;
            pb_walk(rs, |f| {
                match f.num {
                    1 => add_refs(&mut label_refs, &f, 2 * cfg.max_labels + 2, "label_count")?,
                    2 if f.wt == 2 => s.samples.push(parse_rw_sample(f.b, true)?),
                    3 if f.wt == 2 => s.hists.push(parse_rw_hist(f.b, true, cfg)?),
                    4 if f.wt == 2 => {
                        let mut ex_refs = Vec::new();
                        let mut ex_ts = 0i64;
                        pb_walk(f.b, |ef| {
                            match ef.num {
                                1 => add_refs(
                                    &mut ex_refs,
                                    &ef,
                                    2 * cfg.max_labels,
                                    "exemplar_labels",
                                )?,
                                2 if ef.wt == 1 => {}
                                3 if ef.wt == 0 => ex_ts = ef.v as i64,
                                2 | 3 => {
                                    return Err(NormErr::new(Reason::Malformed, "exemplar"));
                                }
                                _ => {
                                    return Err(NormErr::new(
                                        Reason::Unrepresentable,
                                        "exemplar_field",
                                    ));
                                }
                            }
                            Ok(())
                        })?;
                        s.exemplars.push(RwExemplar {
                            labels: refs_to_labels(
                                &ex_refs,
                                "exemplar_label_name",
                                "exemplar_label_value",
                            )?,
                            ts: ex_ts,
                        });
                    }
                    5 if f.wt == 2 && !have_meta => {
                        have_meta = true;
                        s.has_meta = true;
                        pb_walk(f.b, |mf| {
                            match (mf.num, mf.wt) {
                                (1, 0) => s.mtype = mf.v,
                                (3, 0) => s.help = get_sym(mf.v, 4096, "metadata_help")?,
                                (4, 0) => s.unit = get_sym(mf.v, 64, "metadata_unit")?,
                                _ => {
                                    return Err(NormErr::new(
                                        Reason::Unrepresentable,
                                        "metadata_field",
                                    ));
                                }
                            }
                            Ok(())
                        })?;
                    }
                    2..=5 => return Err(NormErr::new(Reason::Malformed, "timeseries")),
                    _ => return Err(NormErr::new(Reason::Unrepresentable, "timeseries_field")),
                }
                Ok(())
            })?;
            s.labels = refs_to_labels(&label_refs, "label_name", "label_value")?;
            parsed_series.push(s);
        }
    }

    for s in parsed_series {
        let (name, rest) = split_metric_name(&s.labels);
        if name.is_empty() {
            return Err(NormErr::new(Reason::InvalidName, "metric_name"));
        }
        for (_, v) in &rest {
            if v.is_empty() {
                return Err(NormErr::new(Reason::Malformed, "empty_label_value"));
            }
        }
        if !s.samples.is_empty() && !s.hists.is_empty() {
            return Err(NormErr::new(Reason::Malformed, "samples_and_histograms"));
        }
        if s.samples.is_empty() && s.hists.is_empty() {
            if !s.exemplars.is_empty() {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "exemplar_only_series",
                ));
            }
            return Err(NormErr::new(Reason::Malformed, "empty_series"));
        }
        if !s.exemplars.is_empty() && !cfg.exemplars_trace_link {
            return Err(NormErr::new(Reason::Unrepresentable, "exemplar"));
        }
        if !s.hists.is_empty() && cfg.histograms_reject {
            return Err(NormErr::new(Reason::Unrepresentable, "native_histogram"));
        }
        let labels = clean_labels(&rest, cfg, &mut rep)?;
        if !valid_metric_name(&name, cfg.names_utf8, 1024) {
            return Err(NormErr::new(Reason::InvalidName, "metric_name"));
        }
        if !s.help.is_empty() {
            if !cfg.help_discard {
                return Err(NormErr::new(Reason::Unrepresentable, "help_text"));
            }
            rep.add("help_text_discarded", 1);
        }
        let unit = if s.unit.is_empty() {
            cfg.default_unit.clone()
        } else {
            if !safe_unit(&s.unit) {
                return Err(NormErr::new(Reason::Malformed, "unit"));
            }
            s.unit.clone()
        };
        let is_hist = !s.hists.is_empty();
        let typ = if !s.has_meta || s.mtype == 0 {
            if is_hist { "histogram" } else { "unknown" }.to_owned()
        } else {
            match s.mtype {
                1 => "counter".to_owned(),
                2 => "gauge".to_owned(),
                3 => "histogram".to_owned(),
                4 if is_hist => "histogram".to_owned(),
                4 => {
                    return Err(NormErr::new(
                        Reason::Unrepresentable,
                        "gauge_histogram_float_series",
                    ));
                }
                5 => {
                    rep.add("type_mapped_to_unknown", 1);
                    "unknown".to_owned()
                }
                _ => return Err(NormErr::new(Reason::Unrepresentable, "metric_type")),
            }
        };

        let mut pts: Vec<(i64, NormMetric)> = Vec::new();
        for sm in &s.samples {
            let start = if sm.start == 0 {
                None
            } else {
                let ns = ms_to_nano(sm.start)
                    .filter(|&t| in_bounds(cfg, t))
                    .ok_or_else(|| NormErr::new(Reason::TimestampOutOfRange, "start_timestamp"))?;
                Some(ns)
            };
            pts.push((
                sm.ts,
                NormMetric {
                    ts: 0,
                    name: name.clone(),
                    labels: labels.clone(),
                    sample_kind: if sm.bits == STALE_BITS {
                        "stale".to_owned()
                    } else {
                        "float".to_owned()
                    },
                    bits: Some(sm.bits),
                    hist: None,
                    unit: unit.clone(),
                    typ: typ.clone(),
                    start,
                    trace: None,
                    span: None,
                },
            ));
        }

        for h in &s.hists {
            if h.has_ci == h.has_cf {
                return Err(NormErr::new(Reason::Malformed, "histogram_count"));
            }
            if (h.has_ci && (h.has_zf || !h.pos_counts.is_empty() || !h.neg_counts.is_empty()))
                || (h.has_cf && (h.has_zi || !h.pos_deltas.is_empty() || !h.neg_deltas.is_empty()))
            {
                return Err(NormErr::new(Reason::Malformed, "histogram_representation"));
            }
            let (reset, flavor) = match h.reset {
                0 => ("unknown", "counter"),
                1 => ("reset", "counter"),
                2 => ("not_reset", "counter"),
                3 => ("gauge", "gauge"),
                _ => return Err(NormErr::new(Reason::Malformed, "reset_hint")),
            };
            if (h.schema < -4 && h.schema != -53) || h.schema > 8 {
                return Err(NormErr::new(Reason::Malformed, "schema"));
            }
            let start = if h.start == 0 {
                None
            } else {
                let ns = ms_to_nano(h.start)
                    .filter(|&t| in_bounds(cfg, t))
                    .ok_or_else(|| NormErr::new(Reason::TimestampOutOfRange, "start_timestamp"))?;
                Some(ns)
            };
            let empty = h.pos_spans.is_empty()
                && h.neg_spans.is_empty()
                && h.pos_deltas.is_empty()
                && h.neg_deltas.is_empty()
                && h.pos_counts.is_empty()
                && h.neg_counts.is_empty();
            let cnt_zero = if h.has_cf {
                h.count_float == 0
            } else {
                h.count_int == 0
            };
            if h.sum == STALE_BITS && empty && h.zero_threshold == 0 && h.schema == 0 && cnt_zero {
                rep.add("stale_histogram_marker_as_stale_sample", 1);
                pts.push((
                    h.ts,
                    NormMetric {
                        ts: 0,
                        name: name.clone(),
                        labels: labels.clone(),
                        sample_kind: "stale".to_owned(),
                        bits: Some(STALE_BITS),
                        hist: None,
                        unit: unit.clone(),
                        typ: typ.clone(),
                        start,
                        trace: None,
                        span: None,
                    },
                ));
            } else {
                let nh = NormHist {
                    is_float: h.has_cf,
                    flavor: flavor.to_owned(),
                    reset: reset.to_owned(),
                    schema: h.schema,
                    count_u64: h.count_int,
                    count_bits: h.count_float,
                    zero_count_u64: h.zero_int,
                    zero_count_bits: h.zero_float,
                    sum_bits: h.sum,
                    zero_threshold_bits: h.zero_threshold,
                    pos_spans: h.pos_spans.clone(),
                    neg_spans: h.neg_spans.clone(),
                    pos_deltas: h.pos_deltas.clone(),
                    neg_deltas: h.neg_deltas.clone(),
                    pos_counts: h.pos_counts.clone(),
                    neg_counts: h.neg_counts.clone(),
                    custom: h.custom.clone(),
                };
                pts.push((
                    h.ts,
                    NormMetric {
                        ts: 0,
                        name: name.clone(),
                        labels: labels.clone(),
                        sample_kind: if h.has_cf {
                            "float_histogram"
                        } else {
                            "integer_histogram"
                        }
                        .to_owned(),
                        bits: None,
                        hist: Some(nh),
                        unit: unit.clone(),
                        typ: typ.clone(),
                        start,
                        trace: None,
                        span: None,
                    },
                ));
            }
        }

        // Attach exemplars
        let mut assigned = vec![false; pts.len()];
        for ex in &s.exemplars {
            let mut tr = "";
            let mut sp = "";
            for (k, v) in &ex.labels {
                if k == "trace_id" {
                    tr = v;
                } else if k == "span_id" {
                    sp = v;
                }
            }
            if tr.is_empty() {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "exemplar_without_trace_id",
                ));
            }
            let trace = decode_hex_exact(tr, 16)
                .ok_or_else(|| NormErr::new(Reason::Unrepresentable, "exemplar_trace_id"))?;
            let span = if sp.is_empty() {
                None
            } else {
                Some(
                    decode_hex_exact(sp, 8)
                        .ok_or_else(|| NormErr::new(Reason::Unrepresentable, "exemplar_span_id"))?,
                )
            };
            let mut idx = None;
            for (i, (pms, _)) in pts.iter().enumerate() {
                if *pms == ex.ts {
                    if idx.is_some() {
                        return Err(NormErr::new(
                            Reason::Unrepresentable,
                            "exemplar_ambiguous_point",
                        ));
                    }
                    idx = Some(i);
                }
            }
            if idx.is_none() && v2 && pts.len() == 1 {
                idx = Some(0);
            }
            let Some(i) = idx else {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "exemplar_without_point",
                ));
            };
            if assigned[i] {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "multiple_exemplars_per_point",
                ));
            }
            assigned[i] = true;
            pts[i].1.trace = Some(trace);
            pts[i].1.span = span;
            rep.add("exemplar_value_timestamp_labels_discarded", 1);
        }

        for (ms, mut m) in pts {
            let ts = ms_to_nano(ms)
                .filter(|&t| in_bounds(cfg, t))
                .ok_or_else(|| NormErr::new(Reason::TimestampOutOfRange, "sample"))?;
            m.ts = ts;
            all_metrics.push(m);
        }
    }

    let recs = finalize_metrics(all_metrics, cfg, &mut rep)?;
    Ok((recs, rep))
}

// ---------------------------------------------------------------------------
// Loki push decoder (JSON, gzip-JSON, protobuf-snappy)
// ---------------------------------------------------------------------------

fn parse_loki_label_string(s: &str, cfg: &ProfileCfg) -> Result<Vec<(String, String)>, NormErr> {
    let trimmed = s.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|x| x.strip_suffix('}')) else {
        return Err(NormErr::new(Reason::Malformed, "stream_labels"));
    };
    let mut rem = inner.trim();
    if rem.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    loop {
        let Some(eq) = rem.find('=') else {
            return Err(NormErr::new(Reason::Malformed, "stream_labels"));
        };
        let name = rem[..eq].trim();
        let after = rem[eq + 1..].trim_start();
        if !after.starts_with('"') {
            return Err(NormErr::new(Reason::Malformed, "stream_labels"));
        }
        let bytes = after.as_bytes();
        let mut j = 1usize;
        let mut val = String::new();
        let mut closed = false;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                if j + 1 >= bytes.len() {
                    return Err(NormErr::new(Reason::Malformed, "stream_label_escape"));
                }
                match bytes[j + 1] {
                    b'\\' => val.push('\\'),
                    b'"' => val.push('"'),
                    b'n' => val.push('\n'),
                    b't' => val.push('\t'),
                    b'r' => val.push('\r'),
                    _ => return Err(NormErr::new(Reason::Malformed, "stream_label_escape")),
                }
                j += 2;
                continue;
            }
            if bytes[j] == b'"' {
                closed = true;
                j += 1;
                break;
            }
            let ch = after[j..].chars().next().unwrap();
            val.push(ch);
            if val.len() > cfg.max_label_value_bytes {
                return Err(NormErr::new(Reason::LimitExceeded, "label_value_bytes"));
            }
            j += ch.len_utf8();
        }
        if !closed {
            return Err(NormErr::new(Reason::Malformed, "stream_labels"));
        }
        out.push((name.to_owned(), val));
        rem = after[j..].trim_start();
        if rem.is_empty() {
            break;
        }
        let Some(next) = rem.strip_prefix(',') else {
            return Err(NormErr::new(Reason::Malformed, "stream_labels"));
        };
        rem = next.trim_start();
    }
    Ok(out)
}

fn decode_loki_push(body: &[u8], cfg: &ProfileCfg) -> Result<(Vec<Value>, ReportCounts), NormErr> {
    if body.len() > cfg.max_compressed_bytes {
        return Err(NormErr::new(Reason::TooLarge, "body"));
    }
    let plain = match cfg.loki_encoding.as_str() {
        "json" => {
            if body.len() > cfg.max_decoded_bytes {
                return Err(NormErr::new(Reason::TooLarge, "decoded_body"));
            }
            body.to_vec()
        }
        "json_gzip" => gzip_decode(body, cfg.max_decoded_bytes)?,
        "protobuf_snappy" => snappy_decode(body, cfg.max_decoded_bytes)?,
        _ => return Err(NormErr::new(Reason::InvalidProfile, "loki_encoding")),
    };

    let mut rep = ReportCounts::default();
    let mut logs: Vec<Value> = Vec::new();
    let template_str = format!("{}@{}", cfg.loki_template_id, cfg.loki_template_rev);

    let mut emit_entry = |stream: &[(String, String)],
                          ts: i64,
                          line: String,
                          md: Vec<(String, String)>|
     -> Result<(), NormErr> {
        if logs.len() >= cfg.max_samples {
            return Err(NormErr::new(Reason::LimitExceeded, "entries"));
        }
        if !in_bounds(cfg, ts) {
            return Err(NormErr::new(Reason::TimestampOutOfRange, "entry_timestamp"));
        }
        if line.len() > cfg.max_line_bytes {
            return Err(NormErr::new(Reason::TooLarge, "line_bytes"));
        }
        let mut fields = BTreeMap::new();
        fields.insert(cfg.loki_line_field.clone(), line);
        let mut metadata = BTreeMap::new();
        for (k, v) in md {
            if !cfg.loki_metadata_fields.contains(&k) {
                return Err(NormErr::new(
                    Reason::Unrepresentable,
                    "structured_metadata_key",
                ));
            }
            if v.len() > cfg.max_line_bytes {
                return Err(NormErr::new(Reason::TooLarge, "structured_metadata_bytes"));
            }
            fields.insert(k.clone(), v.clone());
            metadata.insert(k, v);
        }
        logs.push(
            NormLog {
                ts,
                stream: stream.to_vec(),
                template: template_str.clone(),
                fields,
                metadata,
            }
            .to_json(),
        );
        Ok(())
    };

    if cfg.loki_encoding == "protobuf_snappy" {
        let mut raw_streams = Vec::new();
        pb_walk(&plain, |f| match (f.num, f.wt) {
            (1, 2) => {
                if raw_streams.len() >= cfg.max_streams {
                    return Err(NormErr::new(Reason::LimitExceeded, "streams"));
                }
                raw_streams.push(f.b);
                Ok(())
            }
            _ => Err(NormErr::new(Reason::Unrepresentable, "push_request_field")),
        })?;
        for rs in raw_streams {
            let mut label_str = String::new();
            let mut have_labels = false;
            let mut raw_entries = Vec::new();
            pb_walk(rs, |f| {
                match (f.num, f.wt) {
                    (1, 2) if !have_labels => {
                        label_str = std::str::from_utf8(f.b)
                            .map(str::to_owned)
                            .map_err(|_| NormErr::new(Reason::Malformed, "stream_labels_utf8"))?;
                        have_labels = true;
                    }
                    (2, 2) => raw_entries.push(f.b),
                    (3, 0) => {}
                    _ => return Err(NormErr::new(Reason::Unrepresentable, "stream_field")),
                }
                Ok(())
            })?;
            let raw_lbls = parse_loki_label_string(&label_str, cfg)?;
            if raw_lbls.is_empty() {
                return Err(NormErr::new(Reason::Malformed, "stream_labels"));
            }
            for (_, v) in &raw_lbls {
                if v.is_empty() {
                    return Err(NormErr::new(Reason::Malformed, "empty_stream_label_value"));
                }
            }
            let stream_labels = clean_labels(&raw_lbls, cfg, &mut rep)?;
            for re in raw_entries {
                let mut ts = 0i64;
                let mut line = String::new();
                let mut md = Vec::new();
                let (mut have_ts, mut have_line) = (false, false);
                pb_walk(re, |f| {
                    match (f.num, f.wt) {
                        (1, 2) if !have_ts => {
                            have_ts = true;
                            let mut secs = 0i64;
                            let mut nanos = 0i64;
                            pb_walk(f.b, |tf| {
                                match (tf.num, tf.wt) {
                                    (1, 0) => secs = tf.v as i64,
                                    (2, 0) => nanos = tf.v as i64,
                                    _ => {
                                        return Err(NormErr::new(Reason::Malformed, "timestamp"));
                                    }
                                }
                                Ok(())
                            })?;
                            ts = secs
                                .checked_mul(1_000_000_000)
                                .and_then(|x| x.checked_add(nanos))
                                .ok_or_else(|| {
                                    NormErr::new(Reason::TimestampOutOfRange, "timestamp")
                                })?;
                        }
                        (2, 2) if !have_line => {
                            have_line = true;
                            if f.b.len() > cfg.max_line_bytes {
                                return Err(NormErr::new(Reason::TooLarge, "line_bytes"));
                            }
                            line = std::str::from_utf8(f.b)
                                .map(str::to_owned)
                                .map_err(|_| NormErr::new(Reason::Malformed, "line_utf8"))?;
                        }
                        (3, 2) => {
                            let mut k = String::new();
                            let mut v = String::new();
                            pb_walk(f.b, |mf| {
                                match (mf.num, mf.wt) {
                                    (1, 2) => k = pb_str(&mf, cfg.max_label_name_bytes, "md_key")?,
                                    (2, 2) => v = pb_str(&mf, cfg.max_line_bytes, "md_val")?,
                                    _ => return Err(NormErr::new(Reason::Malformed, "md")),
                                }
                                Ok(())
                            })?;
                            md.push((k, v));
                        }
                        _ => return Err(NormErr::new(Reason::Malformed, "entry")),
                    }
                    Ok(())
                })?;
                emit_entry(&stream_labels, ts, line, md)?;
            }
        }
    } else {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PushJson {
            #[serde(default)]
            streams: Vec<StreamJson>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StreamJson {
            #[serde(default)]
            stream: BTreeMap<String, String>,
            #[serde(default)]
            values: Vec<Vec<Value>>,
        }
        let parsed: PushJson = serde_json::from_slice(&plain)
            .map_err(|_| NormErr::new(Reason::Malformed, "json_shape"))?;
        if parsed.streams.len() > cfg.max_streams {
            return Err(NormErr::new(Reason::LimitExceeded, "streams"));
        }
        for s in parsed.streams {
            if s.stream.is_empty() {
                return Err(NormErr::new(Reason::Malformed, "stream_labels"));
            }
            let raw_lbls: Vec<(String, String)> = s.stream.into_iter().collect();
            for (_, v) in &raw_lbls {
                if v.is_empty() {
                    return Err(NormErr::new(Reason::Malformed, "empty_stream_label_value"));
                }
            }
            let stream_labels = clean_labels(&raw_lbls, cfg, &mut rep)?;
            for v in s.values {
                if v.len() < 2 || v.len() > 3 {
                    return Err(NormErr::new(Reason::Malformed, "entry_shape"));
                }
                let Some(ts_s) = v[0].as_str() else {
                    return Err(NormErr::new(Reason::Malformed, "entry_types"));
                };
                let Some(line) = v[1].as_str() else {
                    return Err(NormErr::new(Reason::Malformed, "entry_types"));
                };
                if ts_s.is_empty() || ts_s.len() > 19 || !ts_s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(NormErr::new(Reason::Malformed, "timestamp"));
                }
                let ts = ts_s
                    .parse::<i64>()
                    .map_err(|_| NormErr::new(Reason::TimestampOutOfRange, "timestamp"))?;
                let mut md = Vec::new();
                if v.len() == 3 {
                    let Some(obj) = v[2].as_object() else {
                        return Err(NormErr::new(Reason::Malformed, "structured_metadata"));
                    };
                    for (mk, mv) in obj {
                        let Some(ms) = mv.as_str() else {
                            return Err(NormErr::new(Reason::Malformed, "structured_metadata"));
                        };
                        md.push((mk.clone(), ms.to_owned()));
                    }
                }
                emit_entry(&stream_labels, ts, line.to_owned(), md)?;
            }
        }
    }

    Ok((logs, rep))
}

// ---------------------------------------------------------------------------
// Canonical projection & corpus runner
// ---------------------------------------------------------------------------

fn canonicalize_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), canonicalize_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn sorted_projection(records: &[Value]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(records.len());
    for r in records {
        let canon = canonicalize_value(r);
        out.push(serde_json::to_string(&canon).map_err(|e| e.to_string())?);
    }
    out.sort();
    Ok(out)
}

fn apply_profile_overrides(c: &CorpusCase) -> Result<ProfileCfg, String> {
    let mut cfg = ProfileCfg::default();
    for (k, v) in &c.profile {
        match k.as_str() {
            "exemplars" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("case {}: exemplars must be string", c.id))?;
                cfg.exemplars_trace_link = match s {
                    "trace_link" => true,
                    "reject" => false,
                    _ => return Err(format!("case {}: unknown exemplars mode {s}", c.id)),
                };
            }
            "help" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("case {}: help must be string", c.id))?;
                cfg.help_discard = match s {
                    "discard" => true,
                    "reject" => false,
                    _ => return Err(format!("case {}: unknown help mode {s}", c.id)),
                };
            }
            "histograms" => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("case {}: histograms must be string", c.id))?;
                cfg.histograms_reject = match s {
                    "reject" => true,
                    "preserve" => false,
                    _ => return Err(format!("case {}: unknown histograms mode {s}", c.id)),
                };
            }
            "max_line_bytes" => {
                let n = v
                    .as_u64()
                    .ok_or_else(|| format!("case {}: max_line_bytes must be number", c.id))?;
                cfg.max_line_bytes = n as usize;
            }
            other => {
                return Err(format!("case {}: unknown profile override {other}", c.id));
            }
        }
    }
    if !c.encoding.is_empty() {
        cfg.loki_encoding = c.encoding.clone();
    }
    Ok(cfg)
}

fn build_wire_bytes(
    c: &CorpusCase,
    fixtures_dir: &Path,
    cfg: &ProfileCfg,
) -> Result<Vec<u8>, String> {
    let sem_bytes = if !c.fixture.is_empty() {
        fs::read(fixtures_dir.join(&c.fixture))
            .map_err(|e| format!("case {}: read fixture {}: {e}", c.id, c.fixture))?
    } else if let Some(ref inl) = c.inline {
        serde_json::to_vec(inl).map_err(|e| format!("case {}: inline json: {e}", c.id))?
    } else {
        return Err(format!("case {}: missing fixture and inline", c.id));
    };

    match c.format.as_str() {
        "openmetrics" => {
            if !c.fixture.is_empty() {
                Ok(sem_bytes)
            } else {
                #[derive(Deserialize)]
                struct InlineText {
                    text: String,
                }
                let t: InlineText = serde_json::from_slice(&sem_bytes)
                    .map_err(|e| format!("case {}: inline openmetrics: {e}", c.id))?;
                Ok(t.text.into_bytes())
            }
        }
        "remote_write_v1" | "remote_write_v2" => {
            let sem: SemRW = serde_json::from_slice(&sem_bytes)
                .map_err(|e| format!("case {}: sem remote_write: {e}", c.id))?;
            let raw = encode_remote_write(&sem)?;
            Ok(snappy_encode(&raw))
        }
        "loki_push" => {
            let sem: SemLoki = serde_json::from_slice(&sem_bytes)
                .map_err(|e| format!("case {}: sem loki: {e}", c.id))?;
            match cfg.loki_encoding.as_str() {
                "json" => Ok(encode_loki_json(&sem)),
                "json_gzip" => gzip_encode(&encode_loki_json(&sem)),
                "protobuf_snappy" => Ok(snappy_encode(&encode_loki_proto(&sem)?)),
                other => Err(format!("case {}: unknown loki encoding {other}", c.id)),
            }
        }
        other => Err(format!("case {}: unknown format {other}", c.id)),
    }
}

/// Verifies the content-locked `cases/input-normalization.json` corpus against `SourceLock`
/// and genuinely executes EVERY row through the Rust input-normalization translators.
pub fn run_normalize(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
) -> Result<NormalizeReport, String> {
    validate_source_lock(lock)?;
    let raw = read_locked_bytes(lock, "cases/input-normalization.json", cases_path.as_ref())?;
    let doc: CorpusDoc =
        serde_json::from_slice(&raw).map_err(|e| format!("decode normalize corpus: {e}"))?;

    let query_dir = cases_path
        .as_ref()
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let fixtures_dir = query_dir.join("fixtures");
    if !fixtures_dir.is_dir() {
        return Err(format!(
            "corpus fixtures directory missing: {}",
            fixtures_dir.display()
        ));
    }

    let mut report = NormalizeReport {
        locked: true,
        executed: true,
        corpus_sha256: sha256_hex(&raw),
        rows: doc.cases.len(),
        validated_rows: 0,
        positive: 0,
        negative: 0,
        records: 0,
        passed: 0,
        failed: 0,
        details: Vec::with_capacity(doc.cases.len()),
        errors: Vec::new(),
    };

    let mut seen_ids = BTreeSet::new();
    for c in &doc.cases {
        if c.id.is_empty() || !seen_ids.insert(c.id.clone()) {
            let msg = format!("duplicate or empty case id {:?}", c.id);
            report.errors.push(msg.clone());
            report.failed += 1;
            continue;
        }
        if !c
            .binding_scope
            .contains("authored from the format specifications")
        {
            let msg = format!("{}: missing honest binding_scope", c.id);
            report.errors.push(msg);
            report.failed += 1;
            continue;
        }
        report.validated_rows += 1;

        let is_negative = c.expected.error.is_some();
        if is_negative {
            report.negative += 1;
        } else {
            report.positive += 1;
        }

        let cfg = match apply_profile_overrides(c) {
            Ok(cfg) => cfg,
            Err(e) => {
                report.errors.push(e.clone());
                report.failed += 1;
                report.details.push(NormalizeRow {
                    id: c.id.clone(),
                    format: c.format.clone(),
                    outcome: if is_negative { "error" } else { "records" }.to_owned(),
                    records: 0,
                    reason: String::new(),
                    report_counts: BTreeMap::new(),
                    matched: false,
                    mismatch: e,
                });
                continue;
            }
        };

        let wire = match build_wire_bytes(c, &fixtures_dir, &cfg) {
            Ok(w) => w,
            Err(e) => {
                report.errors.push(e.clone());
                report.failed += 1;
                report.details.push(NormalizeRow {
                    id: c.id.clone(),
                    format: c.format.clone(),
                    outcome: if is_negative { "error" } else { "records" }.to_owned(),
                    records: 0,
                    reason: String::new(),
                    report_counts: BTreeMap::new(),
                    matched: false,
                    mismatch: e,
                });
                continue;
            }
        };

        let decoded = match c.format.as_str() {
            "openmetrics" => decode_openmetrics(&wire, &cfg),
            "remote_write_v1" => decode_remote_write(&wire, false, &cfg),
            "remote_write_v2" => decode_remote_write(&wire, true, &cfg),
            "loki_push" => decode_loki_push(&wire, &cfg),
            other => Err(NormErr::new(Reason::InvalidProfile, other)),
        };

        let mut row = NormalizeRow {
            id: c.id.clone(),
            format: c.format.clone(),
            outcome: if is_negative { "error" } else { "records" }.to_owned(),
            records: 0,
            reason: String::new(),
            report_counts: BTreeMap::new(),
            matched: false,
            mismatch: String::new(),
        };

        match (&c.expected.error, decoded) {
            (Some(want_err), Err(got_err)) => {
                row.reason = got_err.reason.as_str().to_owned();
                if got_err.reason.as_str() == want_err.reason {
                    row.matched = true;
                    report.passed += 1;
                } else {
                    row.mismatch = format!(
                        "reason {:?} want {:?} ({})",
                        got_err.reason.as_str(),
                        want_err.reason,
                        got_err.detail
                    );
                    report.errors.push(format!("{}: {}", c.id, row.mismatch));
                    report.failed += 1;
                }
            }
            (Some(want_err), Ok((recs, _))) => {
                row.records = recs.len();
                row.mismatch = format!(
                    "accepted {} records for input that must be rejected as {}",
                    recs.len(),
                    want_err.reason
                );
                report.errors.push(format!("{}: {}", c.id, row.mismatch));
                report.failed += 1;
            }
            (None, Err(got_err)) => {
                row.reason = got_err.reason.as_str().to_owned();
                row.mismatch = format!(
                    "unexpected rejection: {} ({})",
                    got_err.reason.as_str(),
                    got_err.detail
                );
                report.errors.push(format!("{}: {}", c.id, row.mismatch));
                report.failed += 1;
            }
            (None, Ok((recs, counts))) => {
                row.records = recs.len();
                report.records += recs.len();
                row.report_counts = counts.0.clone();
                let want_proj = sorted_projection(&c.expected.records)?;
                let got_proj = sorted_projection(&recs)?;
                if want_proj != got_proj {
                    row.mismatch = format!(
                        "record projection mismatch: want {} records, got {}",
                        want_proj.len(),
                        got_proj.len()
                    );
                    report.errors.push(format!("{}: {}", c.id, row.mismatch));
                    report.failed += 1;
                } else if counts.0 != c.expected.report {
                    row.mismatch =
                        format!("report counts {:?} want {:?}", counts.0, c.expected.report);
                    report.errors.push(format!("{}: {}", c.id, row.mismatch));
                    report.failed += 1;
                } else {
                    row.matched = true;
                    report.passed += 1;
                }
            }
        }
        report.details.push(row);
    }

    if report.rows < CORPUS_MIN_ROWS
        || report.positive < CORPUS_MIN_POSITIVE
        || report.negative < CORPUS_MIN_NEGATIVE
    {
        let msg = format!(
            "corpus floor violated: rows={} positive={} negative={}",
            report.rows, report.positive, report.negative
        );
        report.errors.push(msg);
        report.failed += 1;
    }

    Ok(report)
}
