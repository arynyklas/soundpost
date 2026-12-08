// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! LogQL line filters, IP filters, pattern filters, label predicates, and `unwrap` extraction
//! (`D8-4`, `R00-3`). Uses `core::net` value parsing (pure sans-IO).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::collections::{HashMap, HashSet};

use sp_gofmt::parse_duration;
use sp_goregex::{Edition, ExecuteScope, is_digit, is_space, to_lower};

use crate::logql::ast::{LabelPredicate, Matcher, PipelineEntry, Stage, is_valid_label_name};
use crate::logql::labels::{entry_label, match_scoped, regex_err_to_query};
use crate::logql::plan::CompiledLine;
use crate::syntax::QueryError;

#[derive(Clone, Debug)]
pub(crate) enum IpSet {
    Prefix { addr: IpAddr, prefix_len: u8 },
    Range { first: IpAddr, last: IpAddr },
}

fn unmap_ip(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn ip_to_u128(a: IpAddr) -> (u8, u128) {
    match a {
        IpAddr::V4(v4) => (32, u32::from(v4) as u128),
        IpAddr::V6(v6) => (128, u128::from(v6)),
    }
}

fn parse_ip_addr(s: &str) -> Option<IpAddr> {
    // Reject leading/trailing whitespace; parse IPv4 or IPv6 (with optional %zone stripped like Go netip? Go netip accepts zone on IPv6).
    if let Ok(a) = s.parse::<IpAddr>() {
        return Some(a);
    }
    if let Some((addr_part, zone)) = s.split_once('%')
        && !zone.is_empty()
        && let Ok(v6) = addr_part.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

fn parse_ip_prefix(s: &str) -> Option<(IpAddr, u8)> {
    let (addr_s, bits_s) = s.split_once('/')?;
    if addr_s.contains('%') {
        return None;
    }
    let addr: IpAddr = addr_s.parse().ok()?;
    // Go netip rejects leading '+' or leading zeros like "/08".
    if bits_s.is_empty() || (bits_s.len() > 1 && bits_s.starts_with('0')) {
        return None;
    }
    let bits: u8 = bits_s.parse().ok()?;
    let max_bits = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if bits > max_bits {
        return None;
    }
    let masked = mask_ip(addr, bits);
    Some((masked, bits))
}

fn mask_ip(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let mask = if bits == 0 {
                0u32
            } else {
                !0u32 << (32 - bits)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if bits == 0 {
                0u128
            } else {
                !0u128 << (128 - bits)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

pub(crate) fn parse_ip_set(s: &str) -> Result<IpSet, &'static str> {
    if let Some((addr, prefix_len)) = parse_ip_prefix(s) {
        return Ok(IpSet::Prefix { addr, prefix_len });
    }
    if let Some(a) = parse_ip_addr(s) {
        let u = unmap_ip(a);
        return Ok(IpSet::Range { first: u, last: u });
    }
    let Some((a, b)) = s.split_once('-') else {
        return Err("invalid IP pattern");
    };
    let lo = unmap_ip(parse_ip_addr(a).ok_or("invalid IP range")?);
    let hi = unmap_ip(parse_ip_addr(b).ok_or("invalid IP range")?);
    let (lb, lv) = ip_to_u128(lo);
    let (hb, hv) = ip_to_u128(hi);
    if lb != hb || lv > hv {
        return Err("invalid IP range");
    }
    Ok(IpSet::Range {
        first: lo,
        last: hi,
    })
}

impl IpSet {
    pub(crate) fn contains(&self, a: IpAddr) -> bool {
        match *self {
            IpSet::Prefix { addr, prefix_len } => {
                let check_one = |cand: IpAddr| -> bool {
                    match (addr, cand) {
                        (IpAddr::V4(p), IpAddr::V4(c)) => {
                            let mask = if prefix_len == 0 {
                                0u32
                            } else {
                                !0u32 << (32 - prefix_len)
                            };
                            (u32::from(c) & mask) == u32::from(p)
                        }
                        (IpAddr::V6(p), IpAddr::V6(c)) => {
                            let mask = if prefix_len == 0 {
                                0u128
                            } else {
                                !0u128 << (128 - prefix_len)
                            };
                            (u128::from(c) & mask) == u128::from(p)
                        }
                        _ => false,
                    }
                };
                check_one(a) || check_one(unmap_ip(a))
            }
            IpSet::Range { first, last } => {
                let u = unmap_ip(a);
                let (ab, av) = ip_to_u128(u);
                let (fb, fv) = ip_to_u128(first);
                let (_, lv) = ip_to_u128(last);
                ab == fb && av >= fv && av <= lv
            }
        }
    }

    pub(crate) fn search(&self, line: &str) -> bool {
        let bytes = line.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            if !is_ip_byte(bytes[pos]) {
                pos += 1;
                continue;
            }
            let start = pos;
            while pos < bytes.len() && is_ip_byte(bytes[pos]) {
                pos += 1;
            }
            let raw = &line[start..pos];
            if let Some(a) = parse_ip_addr(raw)
                && self.contains(a)
            {
                return true;
            }
            if let Ok(sa) = raw.parse::<SocketAddr>()
                && self.contains(sa.ip())
            {
                return true;
            }
            if raw.starts_with(':')
                && let Some(a) = parse_ip_addr(raw.trim_start_matches(':'))
                && self.contains(a)
            {
                return true;
            }
        }
        false
    }
}

fn is_ip_byte(c: u8) -> bool {
    c.is_ascii_hexdigit() || c == b'.' || c == b':' || c == b'%'
}

#[derive(Clone, Debug)]
pub(crate) struct PatternPart {
    pub literal: String,
    pub name: String,
    pub capture: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct LinePattern {
    pub parts: Vec<PatternPart>,
}

pub(crate) fn parse_pattern(mut s: &str, named: bool) -> Result<LinePattern, &'static str> {
    if s.is_empty() {
        return Err("empty pattern");
    }
    let mut parts: Vec<PatternPart> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut captures = 0usize;
    let mut literals = 0usize;
    while !s.is_empty() {
        match s.find('<') {
            None => {
                parts.push(PatternPart {
                    literal: s.to_string(),
                    name: String::new(),
                    capture: false,
                });
                literals += 1;
                break;
            }
            Some(i) => {
                if i > 0 {
                    parts.push(PatternPart {
                        literal: s[..i].to_string(),
                        name: String::new(),
                        capture: false,
                    });
                    literals += 1;
                }
                s = &s[i + 1..];
                let Some(j) = s.find('>') else {
                    return Err("unterminated pattern capture");
                };
                let n = &s[..j];
                s = &s[j + 1..];
                if !is_valid_label_name(n) {
                    return Err("invalid pattern capture");
                }
                if !named && n != "_" {
                    return Err("line patterns allow only wildcard captures");
                }
                if parts.last().is_some_and(|p| p.capture) {
                    return Err("adjacent pattern captures");
                }
                if n != "_" {
                    if !seen.insert(n.to_string()) {
                        return Err("duplicate pattern capture");
                    }
                    captures += 1;
                }
                parts.push(PatternPart {
                    literal: String::new(),
                    name: n.to_string(),
                    capture: true,
                });
            }
        }
    }
    if named && captures == 0 {
        return Err("parser pattern requires named capture");
    }
    if !named && literals == 0 {
        return Err("filter pattern requires literal");
    }
    Ok(LinePattern { parts })
}

impl LinePattern {
    pub(crate) fn match_line(&self, line: &str) -> (HashMap<String, String>, bool) {
        let mut pos = 0usize;
        let mut values = HashMap::new();
        if line.is_empty() {
            return (values, false);
        }
        for (i, part) in self.parts.iter().enumerate() {
            if !part.capture {
                if !line[pos..].starts_with(&part.literal) {
                    return (values, false);
                }
                pos += part.literal.len();
                continue;
            }
            let end = if i + 1 < self.parts.len() {
                match line[pos..].find(&self.parts[i + 1].literal) {
                    None => {
                        if part.name != "_" {
                            values.insert(part.name.clone(), line[pos..].to_string());
                        }
                        return (values, false);
                    }
                    Some(at) => pos + at,
                }
            } else {
                line.len()
            };
            if part.name != "_" {
                values.insert(part.name.clone(), line[pos..end].to_string());
            }
            pos = end;
        }
        (values, pos == line.len())
    }
}

pub(crate) fn line_matches(
    c: &CompiledLine,
    line: &str,
    scope: &mut ExecuteScope,
) -> Result<bool, QueryError> {
    let mut ok = if let Some(ip) = &c.ip {
        ip.search(line)
    } else if let Some(re) = &c.regex {
        scope.is_match(re, line, None).map_err(regex_err_to_query)?
    } else if let Some(pat) = &c.pattern {
        pat.match_line(line).1
    } else {
        line.contains(&c.filter.value)
    };
    if matches!(c.filter.op.as_str(), "!=" | "!~" | "!>") {
        ok = !ok;
    }
    Ok(ok)
}

/// Parses a humanize-style byte quantity matching Go124 Unicode digit/space handling and uint64 truncation.
pub(crate) fn parse_byte_quantity(s: &str) -> Result<f64, String> {
    let mut last_digit = 0usize;
    let mut has_comma = false;
    for (idx, ch) in s.char_indices() {
        if !(is_digit(Edition::Go124, ch as u32) || ch == '.' || ch == ',') {
            break;
        }
        if ch == ',' {
            has_comma = true;
        }
        last_digit = idx + ch.len_utf8();
    }
    let num_slice = &s[..last_digit];
    let cleaned;
    let num = if has_comma {
        cleaned = num_slice.replace(',', "");
        cleaned.as_str()
    } else {
        num_slice
    };
    let mut f = sp_gofmt::parse_float(num).map_err(|e| e.to_string())?;
    let extra = to_lower(
        Edition::Go124,
        s[last_digit..].trim_matches(|c: char| is_space(Edition::Go124, c as u32)),
    );
    let mult: u64 = match extra.as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "t" | "tb" => 1_000_000_000_000,
        "p" | "pb" => 1_000_000_000_000_000,
        "e" | "eb" => 1_000_000_000_000_000_000,
        "ki" | "kib" => 1u64 << 10,
        "mi" | "mib" => 1u64 << 20,
        "gi" | "gib" => 1u64 << 30,
        "ti" | "tib" => 1u64 << 40,
        "pi" | "pib" => 1u64 << 50,
        "ei" | "eib" => 1u64 << 60,
        _ => return Err(format!("unhandled size name: {extra}")),
    };
    f *= mult as f64;
    if f >= (u64::MAX as f64) || f < 0.0 || f.is_nan() {
        return Err(format!("too large: {s}"));
    }
    Ok((f as u64) as f64)
}

fn numeric_compare(op: &str, a: f64, b: f64) -> bool {
    match op {
        "=" | "==" => a == b,
        "!=" => a != b,
        ">" => a > b,
        "<" => a < b,
        ">=" => a >= b,
        "<=" => a <= b,
        _ => false,
    }
}

pub(crate) fn eval_predicate(
    f: &LabelPredicate,
    e: &mut PipelineEntry,
    scope: &mut ExecuteScope,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<bool, QueryError> {
    check()?;
    if let (Some(left_node), Some(right_node)) = (&f.left, &f.right) {
        let left = eval_predicate(left_node, e, scope, check)?;
        if f.op == "or" && left {
            return Ok(true);
        }
        let right = eval_predicate(right_node, e, scope, check)?;
        return Ok(if f.op == "and" {
            left && right
        } else {
            left || right
        });
    }
    let val_opt = entry_label(e, &f.name).map(str::to_string);
    if f.value_type == "string" {
        let v = if f.name == "__error__" {
            e.language_error.clone()
        } else {
            val_opt.unwrap_or_default()
        };
        let m = Matcher {
            name: f.name.clone(),
            op: f.op.clone(),
            value: f.text.clone(),
        };
        return match_scoped(scope, &m, &v);
    }
    let Some(v) = val_opt else {
        return Ok(false);
    };
    if f.value_type == "ip" {
        let set = parse_ip_set(&f.text).map_err(|_| {
            QueryError::Fault(sp_model::Fault::from(sp_model::Cause::Invalid(
                sp_model::InvalidReason::Batch,
            )))
        })?;
        let mut ok = parse_ip_addr(&v).is_some_and(|a| set.contains(a));
        if f.op == "!=" {
            ok = !ok;
        }
        return Ok(ok);
    }
    let parsed: Result<f64, String> = match f.value_type.as_str() {
        "number" => sp_gofmt::parse_float(&v)
            .map(|f| {
                if f.is_nan() {
                    crate::value::go_nan()
                } else {
                    f
                }
            })
            .map_err(|err| err.to_string()),
        "duration" => parse_duration(&v)
            .map(|d| d as f64)
            .map_err(|err| err.to_string()),
        "bytes" => parse_byte_quantity(&v),
        _ => Err("invalid filter type".to_string()),
    };
    match parsed {
        Ok(n) => Ok(numeric_compare(&f.op, n, f.number)),
        Err(msg) => {
            if e.language_error.is_empty() {
                e.set_error("LabelFilterErr", &msg);
            }
            Ok(true)
        }
    }
}

/// Extracts an unwrapped numeric value from `e`.
/// Absent/empty label drops the entry (`None`). Conversion failure keeps the entry with
/// `SampleExtractionErr` and value `0.0`.
pub(crate) fn unwrap_value(s: &Stage, e: &mut PipelineEntry) -> Option<f64> {
    let v = entry_label(e, &s.unwrap_label)?.to_string();
    if v.is_empty() {
        return None;
    }
    let parsed: Result<f64, String> = match s.conversion.as_str() {
        "bytes" => parse_byte_quantity(&v),
        "duration" | "duration_seconds" => parse_duration(&v)
            .map(|d| (d as f64) / 1e9)
            .map_err(|err| err.to_string()),
        _ => sp_gofmt::parse_float(&v)
            .map(|f| {
                if f.is_nan() {
                    crate::value::go_nan()
                } else {
                    f
                }
            })
            .map_err(|err| err.to_string()),
    };
    match parsed {
        Ok(f) => {
            if e.language_error.is_empty() {
                e.delete_ordinary(&s.unwrap_label);
            }
            Some(f)
        }
        Err(msg) => {
            e.set_error("SampleExtractionErr", &msg);
            Some(0.0)
        }
    }
}

pub(crate) fn filter_detail_bytes(f: Option<&LabelPredicate>, e: &PipelineEntry) -> i64 {
    let Some(f) = f else {
        return 0;
    };
    if let (Some(l), Some(r)) = (&f.left, &f.right) {
        return filter_detail_bytes(Some(l), e) + filter_detail_bytes(Some(r), e);
    }
    if f.value_type == "string" {
        return 0;
    }
    let v = entry_label(e, &f.name).unwrap_or("");
    (v.len() as i64) * 4 + 512
}
