// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! LogQL pipeline parser stages: `json` (via `sp-gojson`), `logfmt`, `regexp` (via `sp-goregex`),
//! `pattern`, `unpack`, and `decolorize` (`D8-2`, `D8-4`, `R00-3`).

use std::collections::{HashMap, HashSet};

use sp_gojson::{
    JsonError, Limits as JsonLimits, ObjectEachError, ValueType as JsonValueType,
    each_key_with_limits, object_each_with_limits, unescape,
};
use sp_goregex::ExecuteScope;

use crate::logql::ast::{PipelineEntry, Stage, is_valid_label_name};
use crate::logql::labels::{StageLabels, regex_err_to_query, sanitize_label};
use crate::logql::plan::CompiledStage;
use crate::syntax::QueryError;

#[derive(Clone, Debug)]
pub(crate) struct PathStep {
    pub key: String,
    pub index: usize,
    pub array: bool,
}

/// Parses a LogQL `| json name="path"` extraction path.
pub(crate) fn json_path(mut s: &str) -> Result<Vec<PathStep>, &'static str> {
    let mut out = Vec::new();
    let skip = |s: &mut &str| {
        *s = s.trim_start_matches([' ', '\t', '\n', '\r']);
    };
    let mut after_dot = false;
    let mut need_sep = false;
    loop {
        skip(&mut s);
        if s.is_empty() {
            break;
        }
        let b = s.as_bytes();
        if b[0] == b'[' && !after_dot {
            s = &s[1..];
            skip(&mut s);
            if s.is_empty() {
                return Err("unclosed JSON path");
            }
            if s.starts_with('"') {
                let Some(end) = s[1..].find('"') else {
                    return Err("invalid JSON path key");
                };
                let key = &s[1..1 + end];
                if key.contains('\\') || key.contains(']') {
                    return Err("invalid JSON path key");
                }
                out.push(PathStep {
                    key: key.to_string(),
                    index: 0,
                    array: false,
                });
                s = &s[end + 2..];
            } else {
                let mut end = 0;
                while end < s.len() && s.as_bytes()[end].is_ascii_digit() {
                    end += 1;
                }
                if end == 0 {
                    return Err("invalid JSON index");
                }
                let index: usize = s[..end].parse().map_err(|_| "invalid JSON index")?;
                out.push(PathStep {
                    key: String::new(),
                    index,
                    array: true,
                });
                s = &s[end..];
            }
            skip(&mut s);
            if !s.starts_with(']') {
                return Err("unclosed JSON path");
            }
            s = &s[1..];
            need_sep = true;
        } else if b[0] == b'.' && need_sep {
            s = &s[1..];
            after_dot = true;
            need_sep = false;
        } else if need_sep {
            return Err("invalid JSON path separator");
        } else {
            let mut end = 0;
            while end < s.len() {
                let c = s.as_bytes()[end];
                if matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'.' | b'[') {
                    break;
                }
                end += 1;
            }
            let key = &s[..end];
            if !is_valid_label_name(key) {
                return Err("invalid JSON path key");
            }
            out.push(PathStep {
                key: key.to_string(),
                index: 0,
                array: false,
            });
            s = &s[end..];
            after_dot = false;
            need_sep = true;
        }
    }
    if after_dot {
        return Err("invalid JSON path separator");
    }
    if out.is_empty() {
        return Err("empty JSON path");
    }
    Ok(out)
}

fn json_value_text(raw: &[u8], kind: JsonValueType) -> String {
    match kind {
        JsonValueType::Null | JsonValueType::NotExist | JsonValueType::Unknown => String::new(),
        JsonValueType::String | JsonValueType::Number => match unescape(raw) {
            Ok(u) => String::from_utf8_lossy(&u).into_owned(),
            Err(_) => String::new(),
        },
        JsonValueType::Boolean | JsonValueType::Object | JsonValueType::Array => {
            String::from_utf8_lossy(raw).into_owned()
        }
    }
}

const JSON_MAX_DEPTH: usize = 10_000;

pub(crate) fn parse_json_stage(
    s: &Stage,
    e: &mut PipelineEntry,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
    charge: &mut dyn FnMut(i64) -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    if !s.extractions.is_empty() {
        return parse_json_expressions(s, e, check);
    }
    let line = e.line.clone();
    let max_depth = JSON_MAX_DEPTH.min(line.len() / 4 + 1);
    let mut lb = StageLabels::new(e);
    let mut key_buf = Vec::new();
    let mut origin_buf = Vec::new();
    let mut origins: HashMap<String, Vec<u8>> = HashMap::new();
    let res = walk_json_object(
        line.as_bytes(),
        0,
        max_depth,
        &mut lb,
        &mut key_buf,
        &mut origin_buf,
        &mut origins,
        check,
        charge,
    );
    lb.flush(e);
    match res {
        Ok(()) => Ok(()),
        Err(JsonWalkErr::Stop(q)) => Err(q),
        Err(JsonWalkErr::Json(msg)) => {
            e.set_error("JSONParserErr", &msg);
            Ok(())
        }
    }
}

enum JsonWalkErr {
    Stop(QueryError),
    Json(String),
}

#[allow(clippy::too_many_arguments)]
fn walk_json_object(
    obj: &[u8],
    depth: usize,
    max_depth: usize,
    lb: &mut StageLabels,
    key_buf: &mut Vec<u8>,
    origin_buf: &mut Vec<u8>,
    origins: &mut HashMap<String, Vec<u8>>,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
    charge: &mut dyn FnMut(i64) -> Result<(), QueryError>,
) -> Result<(), JsonWalkErr> {
    if depth > max_depth {
        return Err(JsonWalkErr::Json("Malformed JSON error".to_string()));
    }
    let limits = JsonLimits {
        max_depth: max_depth.saturating_add(4),
        max_bytes: usize::MAX,
    };
    let r = object_each_with_limits(obj, &[], limits, |k, v, kind, _| {
        check().map_err(JsonWalkErr::Stop)?;
        let name = json_value_text(k, JsonValueType::String);
        let key_mark = key_buf.len();
        let origin_mark = origin_buf.len();
        if key_mark > 0 {
            key_buf.push(b'_');
        }
        let sanitized = sanitize_label(name.trim());
        key_buf.extend_from_slice(sanitized.as_bytes());
        origin_buf.extend_from_slice(name.len().to_string().as_bytes());
        origin_buf.push(b':');
        origin_buf.extend_from_slice(name.as_bytes());

        let step_res = match kind {
            JsonValueType::Object => walk_json_object(
                v,
                depth + 1,
                max_depth,
                lb,
                key_buf,
                origin_buf,
                origins,
                check,
                charge,
            ),
            JsonValueType::String | JsonValueType::Number | JsonValueType::Boolean => {
                let label = String::from_utf8_lossy(key_buf).into_owned();
                let exists = origins.get(&label);
                if let Some(prev) = exists
                    && prev.as_slice() != origin_buf.as_slice()
                {
                    Ok(())
                } else {
                    let text = json_value_text(v, kind);
                    let mut cost = (key_buf.len() as i64) + (text.len() as i64) + 96;
                    if exists.is_none() {
                        cost += (origin_buf.len() as i64) + 64;
                    }
                    charge(cost).map_err(JsonWalkErr::Stop)?;
                    if exists.is_none() {
                        origins.insert(label.clone(), origin_buf.clone());
                    }
                    lb.put_extracted(&label, text);
                    Ok(())
                }
            }
            _ => Ok(()),
        };
        key_buf.truncate(key_mark);
        origin_buf.truncate(origin_mark);
        step_res
    });
    match r {
        Ok(()) => Ok(()),
        Err(ObjectEachError::Callback(e)) => Err(e),
        Err(ObjectEachError::Json(e)) => Err(JsonWalkErr::Json(e.to_string())),
    }
}

fn parse_json_expressions(
    s: &Stage,
    e: &mut PipelineEntry,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    let data = e.line.as_bytes().to_vec();
    if data.is_empty() {
        return Ok(());
    }
    if data[0] != b'{' && data[0] != b'[' {
        e.set_error("JSONParserErr", "");
        return Ok(());
    }
    check()?;
    let mut names: Vec<String> = Vec::new();
    let mut paths: Vec<Vec<String>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for x in &s.extractions {
        if !seen.insert(x.name.clone()) {
            continue;
        }
        let Ok(steps) = json_path(&x.path) else {
            continue;
        };
        let keys: Vec<String> = steps
            .into_iter()
            .map(|st| {
                if st.array {
                    format!("[{}]", st.index)
                } else {
                    st.key
                }
            })
            .collect();
        names.push(x.name.clone());
        paths.push(keys);
    }
    let mut lb = StageLabels::new(e);
    let mut set = vec![false; names.len()];
    let mut err_detail: Option<String> = None;

    let path_refs_owned: Vec<Vec<&str>> = paths
        .iter()
        .map(|p| p.iter().map(String::as_str).collect())
        .collect();
    let path_slices: Vec<&[&str]> = path_refs_owned.iter().map(Vec::as_slice).collect();
    let limits = JsonLimits {
        max_depth: JSON_MAX_DEPTH,
        max_bytes: usize::MAX,
    };
    each_key_with_limits(&data, &path_slices, limits, |idx, raw, kind, err| {
        if idx < 0 {
            if let Some(je) = err {
                err_detail = Some(je.to_string());
            }
            return;
        }
        let i = idx as usize;
        match err {
            None => {
                let target = lb.extracted_name(&names[i]);
                lb.put_requested(target, json_value_text(raw, kind));
                set[i] = true;
            }
            Some(JsonError::KeyPathNotFound) => {}
            Some(je) => {
                err_detail = Some(je.to_string());
            }
        }
    });
    check()?;
    for (i, name) in names.iter().enumerate() {
        if !set[i] && !lb.has(name) {
            lb.put_requested(name.clone(), String::new());
        }
    }
    lb.flush(e);
    if let Some(detail) = err_detail {
        e.set_error("JSONParserErr", &detail);
    }
    Ok(())
}

struct LogfmtField {
    key: String,
    value: String,
    lone: bool,
}

struct LogfmtSyntaxErr {
    position: usize,
    reason: String,
}

impl LogfmtSyntaxErr {
    fn message(&self) -> String {
        format!(
            "logfmt syntax error at pos {} : {}",
            self.position, self.reason
        )
    }
}

fn scan_logfmt_pair(line: &str, mut pos: usize) -> (LogfmtField, usize, Option<LogfmtSyntaxErr>) {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let start = pos;
    while pos < n && bytes[pos] > b' ' && bytes[pos] != b'=' && bytes[pos] != b'"' {
        pos += 1;
    }
    if pos < n && bytes[pos] == b'"' {
        return (
            LogfmtField {
                key: String::new(),
                value: String::new(),
                lone: false,
            },
            pos,
            Some(LogfmtSyntaxErr {
                position: pos + 1,
                reason: "unexpected '\"'".to_string(),
            }),
        );
    }
    if pos < n && bytes[pos] == b'=' && pos == start {
        return (
            LogfmtField {
                key: String::new(),
                value: String::new(),
                lone: false,
            },
            pos,
            Some(LogfmtSyntaxErr {
                position: pos + 1,
                reason: "unexpected '='".to_string(),
            }),
        );
    }
    let key = line[start..pos].to_string();
    if pos >= n || bytes[pos] != b'=' {
        return (
            LogfmtField {
                key,
                value: String::new(),
                lone: false,
            },
            pos,
            None,
        );
    }
    pos += 1;
    if pos >= n || bytes[pos] <= b' ' {
        return (
            LogfmtField {
                key,
                value: String::new(),
                lone: false,
            },
            pos,
            None,
        );
    }
    if bytes[pos] == b'=' {
        return (
            LogfmtField {
                key: String::new(),
                value: String::new(),
                lone: false,
            },
            pos,
            Some(LogfmtSyntaxErr {
                position: pos + 1,
                reason: "unexpected '='".to_string(),
            }),
        );
    }
    if bytes[pos] == b'"' {
        let mut i = pos + 1;
        while i < n && bytes[i] != b'"' {
            if bytes[i] == b'\\' {
                i += 1;
            }
            i += 1;
        }
        if i >= n {
            return (
                LogfmtField {
                    key: String::new(),
                    value: String::new(),
                    lone: false,
                },
                n,
                Some(LogfmtSyntaxErr {
                    position: n + 1,
                    reason: "unterminated quoted value".to_string(),
                }),
            );
        }
        let Some((value, lone)) = unquote_logfmt(&line[pos + 1..i]) else {
            return (
                LogfmtField {
                    key: String::new(),
                    value: String::new(),
                    lone: false,
                },
                i + 1,
                Some(LogfmtSyntaxErr {
                    position: i + 2,
                    reason: "invalid quoted value".to_string(),
                }),
            );
        };
        return (LogfmtField { key, value, lone }, i + 1, None);
    }
    let vstart = pos;
    while pos < n && bytes[pos] > b' ' {
        if bytes[pos] == b'=' || bytes[pos] == b'"' {
            return (
                LogfmtField {
                    key: String::new(),
                    value: String::new(),
                    lone: false,
                },
                pos,
                Some(LogfmtSyntaxErr {
                    position: pos + 1,
                    reason: format!("unexpected '{}'", &line[pos..pos + 1]),
                }),
            );
        }
        pos += 1;
    }
    (
        LogfmtField {
            key,
            value: line[vstart..pos].to_string(),
            lone: false,
        },
        pos,
        None,
    )
}

fn unquote_logfmt(s: &str) -> Option<(String, bool)> {
    if !s.contains('\\') {
        return Some((s.to_string(), false));
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut lone = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return None;
        }
        match bytes[i] {
            b'"' => {
                out.push('"');
                i += 1;
            }
            b'\\' => {
                out.push('\\');
                i += 1;
            }
            b'/' => {
                out.push('/');
                i += 1;
            }
            b'b' => {
                out.push('\u{0008}');
                i += 1;
            }
            b'f' => {
                out.push('\u{000c}');
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'u' => {
                let r = hex4(s.get(i + 1..i + 5)?)?;
                i += 5;
                if (0xd800..0xe000).contains(&r) {
                    let mut combined = None;
                    if r < 0xdc00
                        && s.get(i..i + 2) == Some("\\u")
                        && let Some(low) = s.get(i + 2..i + 6).and_then(hex4)
                        && (0xdc00..0xe000).contains(&low)
                    {
                        let cp = 0x10000 + ((r - 0xd800) << 10) + (low - 0xdc00);
                        combined = char::from_u32(cp);
                        i += 6;
                    }
                    if let Some(ch) = combined {
                        out.push(ch);
                    } else {
                        out.push(' ');
                        lone = true;
                    }
                } else {
                    out.push(char::from_u32(r)?);
                }
            }
            _ => return None,
        }
    }
    Some((out, lone))
}

fn hex4(s: &str) -> Option<u32> {
    if s.len() < 4 {
        return None;
    }
    let mut r = 0u32;
    for b in s.bytes().take(4) {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        r = (r << 4) | d;
    }
    Some(r)
}

fn decode_logfmt(
    line: &str,
    strict: bool,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(Vec<LogfmtField>, Option<LogfmtSyntaxErr>), QueryError> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        check()?;
        while pos < bytes.len() && bytes[pos] <= b' ' {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Ok((out, None));
        }
        let (f, mut next, serr) = scan_logfmt_pair(line, pos);
        if let Some(err) = serr {
            if strict {
                return Ok((out, Some(err)));
            }
            while next < bytes.len() && bytes[next] > b' ' {
                next += 1;
            }
        } else {
            out.push(f);
        }
        pos = next;
    }
}

pub(crate) fn parse_logfmt_stage(
    s: &Stage,
    e: &mut PipelineEntry,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    let line = e.line.clone();
    let (fields, mut serr) = decode_logfmt(&line, s.strict, check)?;
    if !s.extractions.is_empty() {
        let stopped = parse_logfmt_requests(s, e, &fields, check)?;
        if stopped {
            serr = None;
        }
    } else {
        let mut lb = StageLabels::new(e);
        let mut origins: HashMap<String, String> = HashMap::new();
        for f in &fields {
            check()?;
            if f.value.is_empty() && !s.keep_empty {
                continue;
            }
            let n = sanitize_label(&f.key);
            if n.is_empty() {
                continue;
            }
            let ok = match origins.get(&n) {
                None => true,
                Some(prev) => prev == &f.key,
            };
            if ok {
                lb.put_extracted(&n, f.value.clone());
                origins.entry(n).or_insert_with(|| f.key.clone());
            }
        }
        lb.flush(e);
    }
    if let Some(err) = serr {
        e.set_error("LogfmtParserErr", &err.message());
    }
    Ok(())
}

fn parse_logfmt_requests(
    s: &Stage,
    e: &mut PipelineEntry,
    fields: &[LogfmtField],
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<bool, QueryError> {
    let mut lb = StageLabels::new(e);
    let mut target: HashMap<String, String> = HashMap::with_capacity(s.extractions.len() * 2);
    for x in &s.extractions {
        target
            .entry(x.path.clone())
            .or_insert_with(|| x.name.clone());
    }
    for x in &s.extractions {
        target
            .entry(x.name.clone())
            .or_insert_with(|| x.name.clone());
        let k = lb.extracted_name(&x.name);
        if k != x.name {
            target.entry(k).or_insert_with(|| x.name.clone());
        }
    }
    let requested: HashSet<String> = s.extractions.iter().map(|x| x.name.clone()).collect();
    let keys: Vec<String> = fields
        .iter()
        .map(|f| lb.shadowed_key(&f.key, &requested))
        .collect();
    let mut reached: HashSet<String> = HashSet::new();
    let mut stopped = false;
    for (i, f) in fields.iter().enumerate() {
        check()?;
        let Some(name) = target.get(&keys[i]) else {
            continue;
        };
        let final_name = lb.extracted_name(name);
        if final_name != *name && lb.has_parsed(&final_name) {
            stopped = true;
            break;
        }
        let value = if f.lone {
            String::new()
        } else {
            f.value.clone()
        };
        lb.put_requested(final_name, value);
        reached.insert(name.clone());
    }
    for x in &s.extractions {
        if !reached.contains(&x.name) && !lb.stream_has(&x.name) {
            lb.put_requested(x.name.clone(), String::new());
        }
    }
    lb.flush(e);
    Ok(stopped)
}

pub(crate) fn parse_regexp_stage(
    c: &CompiledStage,
    e: &mut PipelineEntry,
    scope: &mut ExecuteScope,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    let Some(re) = &c.regex else {
        return Ok(());
    };
    let line = e.line.clone();
    let Some(indices) = scope
        .find_submatch_index(re, &line, None)
        .map_err(regex_err_to_query)?
    else {
        return Ok(());
    };
    let mut w = StageLabels::new(e);
    for (i, n) in re.subexp_names().iter().enumerate() {
        if i & 255 == 0 {
            check()?;
        }
        if i == 0 || n.is_empty() || 2 * i + 1 >= indices.len() {
            continue;
        }
        let val = if indices[2 * i] >= 0 && indices[2 * i + 1] >= indices[2 * i] {
            let lo = indices[2 * i] as usize;
            let hi = indices[2 * i + 1] as usize;
            line.get(lo..hi).unwrap_or("").to_string()
        } else {
            String::new()
        };
        w.capture(n, val);
    }
    w.flush(e);
    Ok(())
}

pub(crate) fn parse_pattern_stage(
    c: &CompiledStage,
    e: &mut PipelineEntry,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    let Some(pat) = &c.pattern else {
        return Ok(());
    };
    let (values, _) = pat.match_line(&e.line);
    let mut w = StageLabels::new(e);
    for (i, part) in pat.parts.iter().enumerate() {
        if i & 255 == 0 {
            check()?;
        }
        if part.capture
            && part.name != "_"
            && let Some(text) = values.get(&part.name)
        {
            w.capture(&part.name, text.clone());
        }
    }
    w.flush(e);
    Ok(())
}

const ERR_UNPACK_NOT_OBJECT: &str = "expecting json object(6), but it is not";

pub(crate) fn parse_unpack_stage(
    e: &mut PipelineEntry,
    check: &mut dyn FnMut() -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    if e.line.is_empty() {
        return Ok(());
    }
    if !e.line.starts_with('{') {
        e.set_error("JSONParserErr", ERR_UNPACK_NOT_OBJECT);
        return Ok(());
    }
    let raw_line = e.line.clone();
    let mut members: Vec<(String, String)> = Vec::new();
    let mut new_line = String::new();
    let mut packed = false;
    let limits = JsonLimits {
        max_depth: JSON_MAX_DEPTH,
        max_bytes: usize::MAX,
    };
    let res = object_each_with_limits(raw_line.as_bytes(), &[], limits, |k, v, kind, _| {
        check()?;
        if kind != JsonValueType::String {
            return Ok(());
        }
        let text = json_value_text(v, kind);
        let key_s = String::from_utf8_lossy(k).into_owned();
        if key_s == "_entry" {
            new_line = text;
            packed = true;
            return Ok(());
        }
        members.push((key_s, text));
        Ok(())
    });
    match res {
        Ok(()) => {}
        Err(ObjectEachError::Callback(q)) => return Err(q),
        Err(ObjectEachError::Json(je)) => {
            e.set_error("JSONParserErr", &je.to_string());
            return Ok(());
        }
    }
    if !packed {
        return Ok(());
    }
    let mut w = StageLabels::new(e);
    for (i, (name, value)) in members.into_iter().enumerate() {
        if i & 255 == 0 {
            check()?;
        }
        w.capture(&name, value);
    }
    w.flush(e);
    e.line = new_line;
    Ok(())
}

/// Strips ANSI CSI/OSC/ESC escape sequences from a log line.
pub(crate) fn decolorize(line: &str) -> String {
    if !line.contains('\x1b') {
        return line.to_string();
    }
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != 0x1b {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        if i >= bytes.len() {
            out.extend_from_slice(&bytes[start..]);
            break;
        }
        match bytes[i] {
            b'[' => {
                i += 1;
                while i < bytes.len() && (0x30..=0x3f).contains(&bytes[i]) {
                    i += 1;
                }
                while i < bytes.len() && (0x20..=0x2f).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                } else {
                    out.extend_from_slice(&bytes[start..i]);
                }
            }
            b']' => {
                i += 1;
                while i < bytes.len()
                    && bytes[i] != 7
                    && !(bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\')
                {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == 7 {
                    i += 1;
                } else if i + 1 < bytes.len() {
                    i += 2;
                } else {
                    out.extend_from_slice(&bytes[start..i]);
                }
            }
            c if (0x40..=0x5f).contains(&c) => {
                i += 1;
            }
            _ => {
                out.push(bytes[start]);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
