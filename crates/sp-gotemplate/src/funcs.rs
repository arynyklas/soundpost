// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Whitelisted Go `text/template` builtins, LogQL 3.5.2 functions, humanize helpers,
//! and `time.Time` / `time.Duration` methods.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use sp_gofmt::{
    FmtValue, days_from_civil, format_duration, format_float, format_time_go_string,
    format_time_layout, parse_duration, parse_float, parse_int, parse_time_layout, pow10, sprint,
    sprintf, sprintln, zoned_from_unix,
};
use sp_gojson::parse_json_value;
use sp_goregex::{
    Edition, ExecuteScope, Mode, is_digit, is_letter, is_print, is_space, to_lower, to_title_rune,
    to_upper,
};
use sp_model::timezone::Zone;

use crate::value::{CompareOutcome, TemplateTime, Value};

/// Selects the active function whitelist for template compilation and execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FuncSet {
    /// Strict pinned `logql-loki-3.5.2` whitelist matching `internal/query/logql/templatefuncs.go`.
    Logql352,
    /// Full Soundpost template whitelist (all `logql-loki-3.5.2` functions + `humanize*`,
    /// `toLower`/`toUpper`, `split`/`splitList`/`join`, `toString`, `dict`/`list`,
    /// `empty`/`coalesce`/`ternary`, `unixEpochSeconds`).
    #[default]
    Full,
}

const BUILTINS: &[&str] = &[
    "and", "call", "eq", "ge", "gt", "html", "index", "js", "le", "len", "lt", "ne", "not", "or",
    "print", "printf", "println", "slice", "urlquery",
];

const LOGQL_352_FUNCS: &[&str] = &[
    "Replace",
    "ToLower",
    "ToUpper",
    "Trim",
    "TrimLeft",
    "TrimPrefix",
    "TrimRight",
    "TrimSpace",
    "TrimSuffix",
    "__line__",
    "__timestamp__",
    "add",
    "addf",
    "alignLeft",
    "alignRight",
    "b64dec",
    "b64enc",
    "bytes",
    "ceil",
    "contains",
    "count",
    "date",
    "default",
    "div",
    "divf",
    "duration",
    "duration_seconds",
    "float64",
    "floor",
    "fromJson",
    "hasPrefix",
    "hasSuffix",
    "indent",
    "int",
    "lower",
    "max",
    "maxf",
    "min",
    "minf",
    "mod",
    "mul",
    "mulf",
    "nindent",
    "now",
    "regexReplaceAll",
    "regexReplaceAllLiteral",
    "repeat",
    "replace",
    "round",
    "sub",
    "subf",
    "substr",
    "title",
    "toDate",
    "toDateInZone",
    "trim",
    "trimAll",
    "trimPrefix",
    "trimSuffix",
    "trunc",
    "unixEpoch",
    "unixEpochMillis",
    "unixEpochNanos",
    "unixToTime",
    "upper",
    "urldecode",
    "urlencode",
];

const EXTRA_FULL_FUNCS: &[&str] = &[
    "coalesce",
    "dict",
    "empty",
    "humanize",
    "humanize1024",
    "humanizeDuration",
    "humanizePercentage",
    "humanizeTimestamp",
    "join",
    "list",
    "split",
    "splitList",
    "ternary",
    "toLower",
    "toString",
    "toUpper",
    "unixEpochSeconds",
];

impl FuncSet {
    /// Reports whether `name` is permitted in this function whitelist.
    pub fn contains(self, name: &str) -> bool {
        if BUILTINS.binary_search(&name).is_ok() {
            return true;
        }
        if LOGQL_352_FUNCS.binary_search(&name).is_ok() {
            return true;
        }
        if self == Self::Full && EXTRA_FULL_FUNCS.binary_search(&name).is_ok() {
            return true;
        }
        false
    }
}

/// Execution context passed into function dispatchers.
pub struct CallEnv<'a> {
    pub func_set: FuncSet,
    pub line: &'a str,
    pub timestamp_nanos: i64,
    pub now_nanos: i64,
    pub location: &'a str,
    pub max_output_bytes: usize,
    pub regex_scope: &'a mut ExecuteScope,
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

/// Failure from a function/method call, mapped by the executor to `TemplateError`.
pub enum CallFail {
    Reason(String),
    Limit(&'static str),
    Cancelled,
}

impl CallFail {
    pub fn helper(func: &str, msg: impl std::fmt::Display) -> Self {
        Self::Reason(format!("error calling {func}: {msg}"))
    }
}

fn expect_arity(name: &str, args: &[Value], exact: usize) -> Result<(), CallFail> {
    if args.len() != exact {
        return Err(CallFail::Reason(format!(
            "wrong number of args for {name}: want {exact} got {}",
            args.len()
        )));
    }
    Ok(())
}

fn expect_min_arity(name: &str, args: &[Value], min: usize) -> Result<(), CallFail> {
    if args.len() < min {
        return Err(CallFail::Reason(format!(
            "wrong number of args for {name}: want at least {min} got {}",
            args.len()
        )));
    }
    Ok(())
}

fn expect_str(v: &Value) -> Result<&str, CallFail> {
    match v {
        Value::String(s) => Ok(s.as_str()),
        Value::Nil => Err(CallFail::Reason(
            "invalid value; expected string".to_string(),
        )),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected string; got {}",
            other.type_name()
        ))),
    }
}

fn expect_int(v: &Value) -> Result<i64, CallFail> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Nil => Err(CallFail::Reason("invalid value; expected int".to_string())),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected int; got {}",
            other.type_name()
        ))),
    }
}

fn expect_f64(v: &Value) -> Result<f64, CallFail> {
    match v {
        Value::Float(f) => Ok(*f),
        Value::Int(i) => Ok(*i as f64),
        Value::Nil => Err(CallFail::Reason(
            "invalid value; expected float64".to_string(),
        )),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected float64; got {}",
            other.type_name()
        ))),
    }
}

fn expect_time(v: &Value) -> Result<&TemplateTime, CallFail> {
    match v {
        Value::Time(t) => Ok(t),
        Value::Nil => Err(CallFail::Reason(
            "invalid value; expected time.Time".to_string(),
        )),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected time.Time; got {}",
            other.type_name()
        ))),
    }
}

fn expect_duration(v: &Value) -> Result<i64, CallFail> {
    match v {
        Value::Duration(d) => Ok(*d),
        Value::Int(i) => Ok(*i),
        Value::Nil => Err(CallFail::Reason(
            "invalid value; expected time.Duration".to_string(),
        )),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected time.Duration; got {}",
            other.type_name()
        ))),
    }
}

fn check_out_size(len: usize, max_bytes: usize) -> Result<(), CallFail> {
    if len > max_bytes {
        return Err(CallFail::Limit("output"));
    }
    Ok(())
}

/// Invokes a whitelisted template function (other than short-circuiting `and`/`or`).
pub fn invoke_function(
    name: &str,
    args: Vec<Value>,
    env: &mut CallEnv<'_>,
) -> Result<Value, CallFail> {
    if !env.func_set.contains(name) {
        return Err(CallFail::Reason(format!(
            "{name:?} is not a defined function"
        )));
    }

    match name {
        // ---- Go builtins ----
        "not" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Bool(!args[0].is_truthy()))
        }
        "len" => {
            expect_arity(name, &args, 1)?;
            let n = match &args[0] {
                Value::String(s) => s.len(),
                Value::Bytes(b) => b.len(),
                Value::Slice(s) => s.len(),
                Value::Map(m) | Value::RootMap(m) => m.len(),
                Value::StringMap(m) => m.len(),
                other => {
                    return Err(CallFail::helper(
                        name,
                        format!("len of type {}", other.type_name()),
                    ));
                }
            };
            Ok(Value::Int(n as i64))
        }
        "eq" | "ne" | "lt" | "le" | "gt" | "ge" => {
            if name == "eq" {
                expect_min_arity(name, &args, 2)?;
            } else {
                expect_arity(name, &args, 2)?;
            }
            for b in &args[1..] {
                let cmp = args[0]
                    .go_compare(b)
                    .map_err(|e| CallFail::helper(name, e))?;
                match name {
                    "eq" => {
                        let is_eq = matches!(
                            cmp,
                            CompareOutcome::Ordered(Ordering::Equal) | CompareOutcome::EqOnly(true)
                        );
                        if is_eq {
                            return Ok(Value::Bool(true));
                        }
                    }
                    "ne" => {
                        let is_eq = matches!(
                            cmp,
                            CompareOutcome::Ordered(Ordering::Equal) | CompareOutcome::EqOnly(true)
                        );
                        return Ok(Value::Bool(!is_eq));
                    }
                    "lt" => match cmp {
                        CompareOutcome::Ordered(o) => return Ok(Value::Bool(o == Ordering::Less)),
                        CompareOutcome::UnorderedFloat => return Ok(Value::Bool(false)),
                        CompareOutcome::EqOnly(_) => {
                            return Err(CallFail::helper(
                                name,
                                "incompatible types for comparison",
                            ));
                        }
                    },
                    "le" => match cmp {
                        CompareOutcome::Ordered(o) => {
                            return Ok(Value::Bool(o != Ordering::Greater));
                        }
                        CompareOutcome::UnorderedFloat => return Ok(Value::Bool(false)),
                        CompareOutcome::EqOnly(_) => {
                            return Err(CallFail::helper(
                                name,
                                "incompatible types for comparison",
                            ));
                        }
                    },
                    "gt" => match cmp {
                        CompareOutcome::Ordered(o) => {
                            return Ok(Value::Bool(o == Ordering::Greater));
                        }
                        // Go `text/template/funcs.go` defines `gt(a, b) = !le(a, b)` -> `true` on NaN.
                        CompareOutcome::UnorderedFloat => return Ok(Value::Bool(true)),
                        CompareOutcome::EqOnly(_) => {
                            return Err(CallFail::helper(
                                name,
                                "incompatible types for comparison",
                            ));
                        }
                    },
                    "ge" => match cmp {
                        CompareOutcome::Ordered(o) => return Ok(Value::Bool(o != Ordering::Less)),
                        // Go `text/template/funcs.go` defines `ge(a, b) = !lt(a, b)` -> `true` on NaN.
                        CompareOutcome::UnorderedFloat => return Ok(Value::Bool(true)),
                        CompareOutcome::EqOnly(_) => {
                            return Err(CallFail::helper(
                                name,
                                "incompatible types for comparison",
                            ));
                        }
                    },
                    _ => unreachable!(),
                }
            }
            Ok(Value::Bool(false))
        }
        "index" => {
            expect_min_arity(name, &args, 1)?;
            let mut cur = args[0].clone();
            if matches!(cur, Value::Nil) {
                return Err(CallFail::helper(name, "index of untyped nil"));
            }
            for key in &args[1..] {
                cur = match cur {
                    Value::RootMap(m) => {
                        let k = expect_str(key)?;
                        m.get(k)
                            .cloned()
                            .unwrap_or_else(|| Value::String(String::new()))
                    }
                    Value::StringMap(m) => {
                        let k = expect_str(key)?;
                        Value::String(m.get(k).cloned().unwrap_or_default())
                    }
                    Value::Map(m) => {
                        let k = expect_str(key)?;
                        m.get(k).cloned().unwrap_or(Value::Nil)
                    }
                    Value::Slice(s) => {
                        let idx = parse_nonneg_index(key, name)?;
                        if idx >= s.len() {
                            return Err(CallFail::helper(
                                name,
                                format!("index out of range: {idx}"),
                            ));
                        }
                        s[idx].clone()
                    }
                    Value::Bytes(b) => {
                        let idx = parse_nonneg_index(key, name)?;
                        if idx >= b.len() {
                            return Err(CallFail::helper(
                                name,
                                format!("index out of range: {idx}"),
                            ));
                        }
                        Value::Uint8(b[idx])
                    }
                    Value::String(s) => {
                        let idx = parse_nonneg_index(key, name)?;
                        if idx >= s.len() {
                            return Err(CallFail::helper(
                                name,
                                format!("index out of range: {idx}"),
                            ));
                        }
                        Value::Uint8(s.as_bytes()[idx])
                    }
                    other => {
                        return Err(CallFail::helper(
                            name,
                            format!("can't index item of type {}", other.type_name()),
                        ));
                    }
                };
            }
            Ok(cur)
        }
        "slice" => {
            expect_min_arity(name, &args, 1)?;
            if args.len() > 4 {
                return Err(CallFail::helper(name, "too many slice indexes"));
            }
            let length = match &args[0] {
                Value::String(s) => {
                    if args.len() == 4 {
                        return Err(CallFail::helper(name, "cannot 3-index slice a string"));
                    }
                    s.len()
                }
                Value::Slice(s) => s.len(),
                Value::Bytes(b) => b.len(),
                other => {
                    return Err(CallFail::helper(
                        name,
                        format!("can't slice item of type {}", other.type_name()),
                    ));
                }
            };
            let lo = if args.len() >= 2 {
                parse_nonneg_index(&args[1], name)?
            } else {
                0
            };
            let hi = if args.len() >= 3 {
                parse_nonneg_index(&args[2], name)?
            } else {
                length
            };
            let cap_lim = if args.len() == 4 {
                parse_nonneg_index(&args[3], name)?
            } else {
                length
            };
            if lo > hi || hi > cap_lim || cap_lim > length {
                return Err(CallFail::helper(name, "slice bounds out of range"));
            }
            match &args[0] {
                Value::String(s) => {
                    if !s.is_char_boundary(lo) || !s.is_char_boundary(hi) {
                        Ok(Value::String(
                            String::from_utf8_lossy(&s.as_bytes()[lo..hi]).into_owned(),
                        ))
                    } else {
                        Ok(Value::String(s[lo..hi].to_string()))
                    }
                }
                Value::Slice(s) => Ok(Value::Slice(s[lo..hi].to_vec())),
                Value::Bytes(b) => Ok(Value::Bytes(b[lo..hi].to_vec())),
                _ => unreachable!(),
            }
        }
        "call" => Err(CallFail::helper(
            name,
            "call is not permitted in closed value domain",
        )),
        "print" => {
            let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
            let s = sprint(&fvals);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }
        "println" => {
            let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
            let s = sprintln(&fvals);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }
        "printf" => {
            expect_min_arity(name, &args, 1)?;
            let fmt_str = expect_str(&args[0])?;
            let s = format_printf_go124(fmt_str, &args[1..]);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }
        "html" => {
            let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
            let raw = sprint(&fvals);
            let s = html_escape(&raw);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }
        "js" => {
            let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
            let raw = sprint(&fvals);
            let s = js_escape(&raw);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }
        "urlquery" => {
            let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
            let raw = sprint(&fvals);
            let s = url_query_escape(&raw);
            check_out_size(s.len(), env.max_output_bytes)?;
            Ok(Value::String(s))
        }

        // ---- LogQL runtime context functions ----
        "__line__" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::String(env.line.to_string()))
        }
        "__timestamp__" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Time(TemplateTime::in_zone(
                env.timestamp_nanos,
                env.location,
            )))
        }
        "now" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Time(TemplateTime::in_zone(
                env.now_nanos,
                env.location,
            )))
        }

        // ---- String functions ----
        "upper" | "ToUpper" | "toUpper" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            Ok(Value::String(to_upper(Edition::Go124, s)))
        }
        "lower" | "ToLower" | "toLower" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            Ok(Value::String(to_lower(Edition::Go124, s)))
        }
        "title" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let mut prev = ' ';
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if is_title_word_boundary(prev) {
                    let mapped = to_title_rune(Edition::Go124, ch as u32);
                    out.push(char::from_u32(mapped).unwrap_or(ch));
                } else {
                    out.push(ch);
                }
                prev = ch;
            }
            Ok(Value::String(out))
        }
        "trim" | "TrimSpace" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let trimmed = s.trim_matches(|c: char| is_space(Edition::Go124, c as u32));
            Ok(Value::String(trimmed.to_string()))
        }
        "Trim" => {
            expect_arity(name, &args, 2)?;
            let src = expect_str(&args[0])?;
            let cut = expect_str(&args[1])?;
            Ok(Value::String(trim_cutset(src, cut, true, true)))
        }
        "TrimLeft" => {
            expect_arity(name, &args, 2)?;
            let src = expect_str(&args[0])?;
            let cut = expect_str(&args[1])?;
            Ok(Value::String(trim_cutset(src, cut, true, false)))
        }
        "TrimRight" => {
            expect_arity(name, &args, 2)?;
            let src = expect_str(&args[0])?;
            let cut = expect_str(&args[1])?;
            Ok(Value::String(trim_cutset(src, cut, false, true)))
        }
        "trimAll" => {
            expect_arity(name, &args, 2)?;
            let cut = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::String(trim_cutset(src, cut, true, true)))
        }
        "TrimPrefix" => {
            expect_arity(name, &args, 2)?;
            let src = expect_str(&args[0])?;
            let pfx = expect_str(&args[1])?;
            Ok(Value::String(
                src.strip_prefix(pfx).unwrap_or(src).to_string(),
            ))
        }
        "TrimSuffix" => {
            expect_arity(name, &args, 2)?;
            let src = expect_str(&args[0])?;
            let sfx = expect_str(&args[1])?;
            Ok(Value::String(
                src.strip_suffix(sfx).unwrap_or(src).to_string(),
            ))
        }
        "trimPrefix" => {
            expect_arity(name, &args, 2)?;
            let pfx = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::String(
                src.strip_prefix(pfx).unwrap_or(src).to_string(),
            ))
        }
        "trimSuffix" => {
            expect_arity(name, &args, 2)?;
            let sfx = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::String(
                src.strip_suffix(sfx).unwrap_or(src).to_string(),
            ))
        }
        "contains" => {
            expect_arity(name, &args, 2)?;
            let sub = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::Bool(src.contains(sub)))
        }
        "hasPrefix" => {
            expect_arity(name, &args, 2)?;
            let pfx = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::Bool(src.starts_with(pfx)))
        }
        "hasSuffix" => {
            expect_arity(name, &args, 2)?;
            let sfx = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            Ok(Value::Bool(src.ends_with(sfx)))
        }
        "replace" => {
            expect_arity(name, &args, 3)?;
            let old = expect_str(&args[0])?;
            let new = expect_str(&args[1])?;
            let src = expect_str(&args[2])?;
            let out = go_strings_replace(src, old, new, -1, env.max_output_bytes)?;
            Ok(Value::String(out))
        }
        "Replace" => {
            expect_arity(name, &args, 4)?;
            let src = expect_str(&args[0])?;
            let old = expect_str(&args[1])?;
            let new = expect_str(&args[2])?;
            let n = expect_int(&args[3])?;
            let out = go_strings_replace(src, old, new, n, env.max_output_bytes)?;
            Ok(Value::String(out))
        }
        "repeat" => {
            expect_arity(name, &args, 2)?;
            let n = expect_int(&args[0])?;
            let src = expect_str(&args[1])?;
            if n < 0 {
                return Err(CallFail::helper(name, "strings: negative Repeat count"));
            }
            if n == 0 || src.is_empty() {
                return Ok(Value::String(String::new()));
            }
            let total = (n as usize)
                .checked_mul(src.len())
                .ok_or(CallFail::Limit("output"))?;
            check_out_size(total, env.max_output_bytes)?;
            Ok(Value::String(src.repeat(n as usize)))
        }
        "indent" | "nindent" => {
            expect_arity(name, &args, 2)?;
            let width = expect_int(&args[0])?;
            let src = expect_str(&args[1])?;
            if width < 0 {
                return Err(CallFail::helper(name, "strings: negative Repeat count"));
            }
            let w = width as usize;
            let lines = src.matches('\n').count() + 1;
            let total = src
                .len()
                .saturating_add(w.saturating_mul(lines))
                .saturating_add(1);
            check_out_size(total, env.max_output_bytes)?;
            let pad = " ".repeat(w);
            let mut res = String::with_capacity(total);
            if name == "nindent" {
                res.push('\n');
            }
            res.push_str(&pad);
            res.push_str(&src.replace('\n', &format!("\n{pad}")));
            Ok(Value::String(res))
        }
        "trunc" => {
            expect_arity(name, &args, 2)?;
            let n = expect_int(&args[0])?;
            let src = expect_str(&args[1])?;
            let len = src.len() as i64;
            let out = if n >= 0 {
                if n < len {
                    slice_utf8_bytes(src, 0, n as usize)
                } else {
                    src.to_string()
                }
            } else if n >= -len {
                slice_utf8_bytes(src, (len + n) as usize, src.len())
            } else {
                src.to_string()
            };
            Ok(Value::String(out))
        }
        "substr" => {
            expect_arity(name, &args, 3)?;
            let start = expect_int(&args[0])?;
            let mut end = expect_int(&args[1])?;
            let src = expect_str(&args[2])?;
            let len = src.len() as i64;
            if start < 0 {
                if end < 0 {
                    return Err(CallFail::helper(
                        name,
                        format!("runtime error: slice bounds out of range [:{end}]"),
                    ));
                }
                if end > len {
                    return Err(CallFail::helper(
                        name,
                        format!(
                            "runtime error: slice bounds out of range [:{end}] with length {len}"
                        ),
                    ));
                }
                return Ok(Value::String(slice_utf8_bytes(src, 0, end as usize)));
            }
            if end < 0 || end > len {
                end = len;
            }
            if start > end || start > len {
                return Err(CallFail::helper(
                    name,
                    format!("runtime error: slice bounds out of range [{start}:{end}]"),
                ));
            }
            Ok(Value::String(slice_utf8_bytes(
                src,
                start as usize,
                end as usize,
            )))
        }
        "alignLeft" | "alignRight" => {
            expect_arity(name, &args, 2)?;
            let width = expect_int(&args[0])?;
            let src = expect_str(&args[1])?;
            if width < 0 {
                return Ok(Value::String(src.to_string()));
            }
            let w = width as usize;
            check_out_size(w.max(src.len()), env.max_output_bytes)?;
            let count = src.chars().count();
            if w >= count {
                let pad = " ".repeat(w - count);
                if name == "alignLeft" {
                    Ok(Value::String(format!("{src}{pad}")))
                } else {
                    Ok(Value::String(format!("{pad}{src}")))
                }
            } else {
                let chars: Vec<char> = src.chars().collect();
                if name == "alignRight" {
                    Ok(Value::String(chars[count - w..].iter().collect()))
                } else {
                    Ok(Value::String(chars[..w].iter().collect()))
                }
            }
        }
        "split" => {
            expect_arity(name, &args, 2)?;
            let sep = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            let mut map = BTreeMap::new();
            for (i, part) in split_go(src, sep).into_iter().enumerate() {
                map.insert(format!("_{i}"), Value::String(part));
            }
            Ok(Value::Map(map))
        }
        "splitList" => {
            expect_arity(name, &args, 2)?;
            let sep = expect_str(&args[0])?;
            let src = expect_str(&args[1])?;
            let items = split_go(src, sep).into_iter().map(Value::String).collect();
            Ok(Value::Slice(items))
        }
        "join" => {
            expect_arity(name, &args, 2)?;
            let sep = expect_str(&args[0])?;
            let parts: Vec<String> = match &args[1] {
                Value::Slice(items) => items.iter().map(|v| sprint(&[v.to_fmt_value()])).collect(),
                other => {
                    return Err(CallFail::Reason(format!(
                        "wrong type for value; expected []interface {{}}; got {}",
                        other.type_name()
                    )));
                }
            };
            let out = parts.join(sep);
            check_out_size(out.len(), env.max_output_bytes)?;
            Ok(Value::String(out))
        }
        "toString" => {
            expect_arity(name, &args, 1)?;
            let s = match &args[0] {
                Value::String(s) => s.clone(),
                Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                other => sprint(&[other.to_fmt_value()]),
            };
            Ok(Value::String(s))
        }

        // ---- Regex functions (via sp-goregex ExecuteScope) ----
        "count" | "regexReplaceAll" | "regexReplaceAllLiteral" => {
            let expected = if name == "count" { 2 } else { 3 };
            expect_arity(name, &args, expected)?;
            let pattern = expect_str(&args[0])?;
            let source = expect_str(&args[1])?;
            let re = env
                .regex_scope
                .compile(pattern, Mode::Search, env.cancel)
                .map_err(|e| map_regex_err(name, e))?;
            if name == "count" {
                let matches = env
                    .regex_scope
                    .find_all_submatch_index(&re, source, -1, env.cancel)
                    .map_err(|e| map_regex_err(name, e))?;
                return Ok(Value::Int(matches.len() as i64));
            }
            let repl = expect_str(&args[2])?;
            let out = if name == "regexReplaceAllLiteral" {
                env.regex_scope
                    .replace_all_literal(&re, source, repl, env.cancel)
                    .map_err(|e| map_regex_err(name, e))?
            } else {
                env.regex_scope
                    .replace_all(&re, source, repl, env.cancel)
                    .map_err(|e| map_regex_err(name, e))?
            };
            check_out_size(out.len(), env.max_output_bytes)?;
            Ok(Value::String(out))
        }

        // ---- Math functions ----
        "int" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Int(args[0].to_int64_coerce()))
        }
        "float64" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Float(args[0].to_f64_coerce()))
        }
        "add" => {
            let mut sum: i64 = 0;
            for a in &args {
                sum = sum.wrapping_add(a.to_int64_coerce());
            }
            Ok(Value::Int(sum))
        }
        "sub" => {
            expect_arity(name, &args, 2)?;
            Ok(Value::Int(
                args[0]
                    .to_int64_coerce()
                    .wrapping_sub(args[1].to_int64_coerce()),
            ))
        }
        "div" | "mod" => {
            expect_arity(name, &args, 2)?;
            let a = args[0].to_int64_coerce();
            let b = args[1].to_int64_coerce();
            if b == 0 {
                return Err(CallFail::helper(
                    name,
                    "runtime error: integer divide by zero",
                ));
            }
            if name == "div" {
                Ok(Value::Int(a.wrapping_div(b)))
            } else {
                Ok(Value::Int(a.wrapping_rem(b)))
            }
        }
        "mul" | "min" | "max" => {
            expect_min_arity(name, &args, 1)?;
            let mut acc = args[0].to_int64_coerce();
            for a in &args[1..] {
                let x = a.to_int64_coerce();
                match name {
                    "mul" => acc = acc.wrapping_mul(x),
                    "min" => {
                        if x < acc {
                            acc = x;
                        }
                    }
                    "max" => {
                        if x > acc {
                            acc = x;
                        }
                    }
                    _ => unreachable!(),
                }
            }
            Ok(Value::Int(acc))
        }
        "addf" | "subf" | "mulf" | "divf" => {
            if name != "addf" {
                expect_min_arity(name, &args, 1)?;
            }
            eval_decimal_op(name, &args)
        }
        "minf" | "maxf" => {
            expect_min_arity(name, &args, 1)?;
            let mut acc = args[0].to_f64_coerce();
            for a in &args[1..] {
                let x = a.to_f64_coerce();
                acc = if name == "minf" {
                    sp_gofmt::min_f64(acc, x)
                } else {
                    sp_gofmt::max_f64(acc, x)
                };
            }
            Ok(Value::Float(acc))
        }
        "floor" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Float(sp_gofmt::floor(args[0].to_f64_coerce())))
        }
        "ceil" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Float(sp_gofmt::ceil(args[0].to_f64_coerce())))
        }
        "round" => {
            expect_min_arity(name, &args, 2)?;
            if args.len() > 3 {
                return Err(CallFail::Reason(format!(
                    "wrong number of args for round: want 2 or 3 got {}",
                    args.len()
                )));
            }
            let val = args[0].to_f64_coerce();
            let prec = expect_int(&args[1])?.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            let threshold = if args.len() == 3 {
                expect_f64(&args[2])?
            } else {
                0.5
            };
            let factor = pow10(prec);
            let scaled = val * factor;
            let (_, frac) = sp_gofmt::modf(scaled);
            let rounded = if frac >= threshold {
                sp_gofmt::ceil(scaled)
            } else {
                sp_gofmt::floor(scaled)
            };
            Ok(Value::Float(rounded / factor))
        }

        // ---- Collections & logic ----
        "dict" => {
            let mut map = BTreeMap::new();
            let mut i = 0;
            while i < args.len() {
                let k = sprint(&[args[i].to_fmt_value()]);
                let v = if i + 1 < args.len() {
                    args[i + 1].clone()
                } else {
                    Value::String(String::new())
                };
                map.insert(k, v);
                i += 2;
            }
            Ok(Value::Map(map))
        }
        "list" => Ok(Value::Slice(args)),
        "default" => {
            expect_min_arity(name, &args, 1)?;
            if args.len() > 1 && args[1].is_truthy() {
                Ok(args[1].clone())
            } else {
                Ok(args[0].clone())
            }
        }
        "empty" => {
            expect_arity(name, &args, 1)?;
            Ok(Value::Bool(!args[0].is_truthy()))
        }
        "coalesce" => {
            for a in args {
                if a.is_truthy() {
                    return Ok(a);
                }
            }
            Ok(Value::Nil)
        }
        "ternary" => {
            expect_arity(name, &args, 3)?;
            if args[2].is_truthy() {
                Ok(args[0].clone())
            } else {
                Ok(args[1].clone())
            }
        }

        // ---- Encoding & JSON ----
        "fromJson" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            match parse_json_value(s.as_bytes(), 128) {
                Ok(jv) => Ok(Value::from_json(jv)),
                Err(_) => Ok(Value::Nil),
            }
        }
        "b64enc" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            check_out_size(s.len().div_ceil(3) * 4, env.max_output_bytes)?;
            Ok(Value::String(base64_encode(s.as_bytes())))
        }
        "b64dec" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            match base64_decode(s) {
                Ok(bytes) => Ok(Value::String(String::from_utf8_lossy(&bytes).into_owned())),
                Err(msg) => Ok(Value::String(msg)),
            }
        }
        "urlencode" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let out = url_query_escape(s);
            check_out_size(out.len(), env.max_output_bytes)?;
            Ok(Value::String(out))
        }
        "urldecode" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let out = url_query_unescape(s).map_err(|e| CallFail::helper(name, e))?;
            Ok(Value::String(out))
        }
        "bytes" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let n = parse_bytes_humanize(s).map_err(|e| CallFail::helper(name, e))?;
            Ok(Value::Float(n as f64))
        }

        // ---- Humanize functions ----
        "humanize" => {
            expect_arity(name, &args, 1)?;
            let v = args[0].to_f64_coerce();
            Ok(Value::String(humanize_si(v)))
        }
        "humanize1024" => {
            expect_arity(name, &args, 1)?;
            let v = args[0].to_f64_coerce();
            Ok(Value::String(humanize_iec(v)))
        }
        "humanizeDuration" => {
            expect_arity(name, &args, 1)?;
            let v = args[0].to_f64_coerce();
            Ok(Value::String(humanize_duration(v)))
        }
        "humanizePercentage" => {
            expect_arity(name, &args, 1)?;
            let v = args[0].to_f64_coerce();
            let pct = sprintf("%.4g", &[FmtValue::Float(v * 100.0)]);
            Ok(Value::String(format!("{pct}%")))
        }
        "humanizeTimestamp" => {
            expect_arity(name, &args, 1)?;
            let v = args[0].to_f64_coerce();
            if v.is_nan() || v.is_infinite() {
                return Ok(Value::String(format_float(v, b'g', -1, 64)));
            }
            let secs = sp_gofmt::floor(v) as i64;
            let nsec = (((v - secs as f64) * 1e9).round() as i64).clamp(0, 999_999_999) as u32;
            let zt = zoned_from_unix(secs, nsec, 0, "UTC");
            Ok(Value::String(format_time_go_string(&zt)))
        }

        // ---- Time & duration functions ----
        "duration" | "duration_seconds" => {
            expect_arity(name, &args, 1)?;
            let s = expect_str(&args[0])?;
            let ns = parse_duration(s).map_err(|e| CallFail::helper(name, e))?;
            Ok(Value::Float((ns as f64) / 1e9))
        }
        "unixEpoch" | "unixEpochSeconds" => {
            expect_arity(name, &args, 1)?;
            let t = expect_time(&args[0])?;
            Ok(Value::String(t.unix_secs().to_string()))
        }
        "unixEpochMillis" => {
            expect_arity(name, &args, 1)?;
            let t = expect_time(&args[0])?;
            Ok(Value::String(t.unix_millis().to_string()))
        }
        "unixEpochNanos" => {
            expect_arity(name, &args, 1)?;
            let t = expect_time(&args[0])?;
            Ok(Value::String(t.unix_nanos_wrapping().to_string()))
        }
        "unixToTime" => {
            expect_arity(name, &args, 1)?;
            let text = expect_str(&args[0])?;
            let n = parse_int(text, 10, 64).map_err(|e| {
                CallFail::helper(name, format!("unable to parse time '{text}': {e}"))
            })?;
            let (secs, nsec) = match text.len() {
                5 => (n.saturating_mul(86_400), 0u32),
                10 => (n, 0u32),
                13 => (
                    n.div_euclid(1_000),
                    (n.rem_euclid(1_000) * 1_000_000) as u32,
                ),
                16 => (
                    n.div_euclid(1_000_000),
                    (n.rem_euclid(1_000_000) * 1_000) as u32,
                ),
                19 => (
                    n.div_euclid(1_000_000_000),
                    n.rem_euclid(1_000_000_000) as u32,
                ),
                _ => {
                    return Err(CallFail::helper(
                        name,
                        format!("unable to parse time '{text}': %!w(<nil>)"),
                    ));
                }
            };
            Ok(Value::Time(TemplateTime::from_unix(
                secs,
                nsec,
                env.location,
            )))
        }
        "date" => {
            expect_arity(name, &args, 2)?;
            let layout = expect_str(&args[0])?;
            let t = match &args[1] {
                Value::Time(t) => TemplateTime::from_unix(t.unix_secs, t.nsec, env.location),
                Value::Int(sec) => TemplateTime::from_unix(*sec, 0, env.location),
                _ => TemplateTime::in_zone(env.now_nanos, env.location),
            };
            let (zt, _) = t.zoned();
            let out = format_time_layout(&zt, layout);
            check_out_size(out.len(), env.max_output_bytes)?;
            Ok(Value::String(out))
        }
        "toDate" => {
            expect_arity(name, &args, 2)?;
            let layout = expect_str(&args[0])?;
            let val = expect_str(&args[1])?;
            Ok(Value::Time(parse_time_in_zone(layout, val, env.location)))
        }
        "toDateInZone" => {
            expect_arity(name, &args, 3)?;
            let layout = expect_str(&args[0])?;
            let zone_name = expect_str(&args[1])?;
            let val = expect_str(&args[2])?;
            let effective_zone = if zone_name == "Local" {
                env.location
            } else if Zone::load(zone_name).is_ok() {
                zone_name
            } else {
                "UTC"
            };
            Ok(Value::Time(parse_time_in_zone(layout, val, effective_zone)))
        }

        _ => Err(CallFail::Reason(format!(
            "{name:?} is not a defined function"
        ))),
    }
}

/// Invokes a method on `receiver` (`time.Time`, `time.Duration`, `time.Month`, `time.Weekday`, `*time.Location`).
pub fn invoke_method(receiver: &Value, name: &str, args: Vec<Value>) -> Result<Value, CallFail> {
    match receiver {
        Value::Time(t) => invoke_time_method(t, name, args),
        Value::Duration(d) => invoke_duration_method(*d, name, args),
        Value::Month(_) | Value::Weekday(_) | Value::Location(_) => {
            if name == "String" {
                expect_arity(name, &args, 0)?;
                Ok(Value::String(sprint(&[receiver.to_fmt_value()])))
            } else {
                Err(CallFail::Reason(format!(
                    "can't evaluate field {name} in type {}",
                    receiver.type_name()
                )))
            }
        }
        other => Err(CallFail::Reason(format!(
            "can't evaluate field {name} in type {}",
            other.type_name()
        ))),
    }
}

fn invoke_time_method(t: &TemplateTime, name: &str, args: Vec<Value>) -> Result<Value, CallFail> {
    match name {
        "wall" | "ext" | "loc" => Err(CallFail::Reason(format!(
            "{name} is an unexported field of struct type time.Time"
        ))),
        "Clock" | "Date" => Err(CallFail::Reason(format!(
            "function {name} has 3 return values; should be 1 or 2"
        ))),
        "ISOWeek" | "Zone" => Err(CallFail::Reason(format!(
            "invalid function signature for {name}: second return value should be error; is int"
        ))),
        "ZoneBounds" => Err(CallFail::Reason(format!(
            "invalid function signature for {name}: second return value should be error; is time.Time"
        ))),
        "Format" => {
            expect_arity(name, &args, 1)?;
            let layout = expect_str(&args[0])?;
            let (zt, _) = t.zoned();
            Ok(Value::String(format_time_layout(&zt, layout)))
        }
        "AppendFormat" => {
            expect_arity(name, &args, 2)?;
            let mut buf = expect_bytes_or_nil(&args[0])?;
            let layout = expect_str(&args[1])?;
            let (zt, _) = t.zoned();
            buf.extend_from_slice(format_time_layout(&zt, layout).as_bytes());
            Ok(Value::Bytes(buf))
        }
        "AppendText" => {
            expect_arity(name, &args, 1)?;
            let mut buf = expect_bytes_or_nil(&args[0])?;
            let (zt, _) = t.zoned();
            if zt.year < 0 || zt.year >= 10_000 {
                return Err(CallFail::helper(
                    name,
                    "Time.MarshalText: year outside of range [0,9999]",
                ));
            }
            buf.extend_from_slice(
                format_time_layout(&zt, "2006-01-02T15:04:05.999999999Z07:00").as_bytes(),
            );
            Ok(Value::Bytes(buf))
        }
        "MarshalText" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            if zt.year < 0 || zt.year >= 10_000 {
                return Err(CallFail::helper(
                    name,
                    "Time.MarshalText: year outside of range [0,9999]",
                ));
            }
            Ok(Value::Bytes(
                format_time_layout(&zt, "2006-01-02T15:04:05.999999999Z07:00").into_bytes(),
            ))
        }
        "UTC" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Time(TemplateTime::from_unix(
                t.unix_secs,
                t.nsec,
                "UTC",
            )))
        }
        "In" => {
            expect_arity(name, &args, 1)?;
            let loc = match &args[0] {
                Value::Location(l) => l.as_str(),
                Value::Nil => {
                    return Err(CallFail::helper(
                        name,
                        "time: missing Location in call to Time.In",
                    ));
                }
                other => {
                    return Err(CallFail::Reason(format!(
                        "wrong type for value; expected *time.Location; got {}",
                        other.type_name()
                    )));
                }
            };
            Ok(Value::Time(TemplateTime::from_unix(
                t.unix_secs,
                t.nsec,
                loc,
            )))
        }
        "Location" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Location(t.zone_name.clone()))
        }
        "Add" => {
            expect_arity(name, &args, 1)?;
            let d = expect_duration(&args[0])?;
            Ok(Value::Time(t.add_duration(d)))
        }
        "Sub" => {
            expect_arity(name, &args, 1)?;
            let u = expect_time(&args[0])?;
            Ok(Value::Duration(t.sub_time(u)))
        }
        "After" => {
            expect_arity(name, &args, 1)?;
            let u = expect_time(&args[0])?;
            Ok(Value::Bool(t.cmp_instant(u) == Ordering::Greater))
        }
        "Before" => {
            expect_arity(name, &args, 1)?;
            let u = expect_time(&args[0])?;
            Ok(Value::Bool(t.cmp_instant(u) == Ordering::Less))
        }
        "Equal" => {
            expect_arity(name, &args, 1)?;
            let u = expect_time(&args[0])?;
            Ok(Value::Bool(t.cmp_instant(u) == Ordering::Equal))
        }
        "Compare" => {
            expect_arity(name, &args, 1)?;
            let u = expect_time(&args[0])?;
            let c = match t.cmp_instant(u) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            };
            Ok(Value::Int(c))
        }
        "Unix" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(t.unix_secs()))
        }
        "UnixMilli" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(t.unix_millis()))
        }
        "UnixMicro" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(t.unix_micros()))
        }
        "UnixNano" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(t.unix_nanos_wrapping()))
        }
        "Year" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.year)))
        }
        "Month" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Month(zt.month))
        }
        "Day" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.day)))
        }
        "Hour" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.hour)))
        }
        "Minute" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.minute)))
        }
        "Second" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.second)))
        }
        "Nanosecond" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(i64::from(t.subsec_nanos())))
        }
        "Weekday" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Weekday(zt.weekday))
        }
        "YearDay" => {
            expect_arity(name, &args, 0)?;
            let (zt, _) = t.zoned();
            Ok(Value::Int(i64::from(zt.year_day)))
        }
        "IsDST" => {
            expect_arity(name, &args, 0)?;
            let (_, dst) = t.zoned();
            Ok(Value::Bool(dst))
        }
        "IsZero" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Bool(t.is_zero()))
        }
        "String" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::String(t.go_string()))
        }
        "Truncate" => {
            expect_arity(name, &args, 1)?;
            let d = expect_duration(&args[0])?;
            if d <= 0 {
                return Ok(Value::Time(t.clone()));
            }
            let total = t.total_nanos_i128();
            let rem = total.rem_euclid(i128::from(d));
            let res = total - rem;
            let mut nt = t.clone();
            nt.unix_secs = res.div_euclid(1_000_000_000) as i64;
            nt.nsec = res.rem_euclid(1_000_000_000) as u32;
            Ok(Value::Time(nt))
        }
        "Round" => {
            expect_arity(name, &args, 1)?;
            let d = expect_duration(&args[0])?;
            if d <= 0 {
                return Ok(Value::Time(t.clone()));
            }
            let total = t.total_nanos_i128();
            let d128 = i128::from(d);
            let rem = total.rem_euclid(d128);
            let res = if rem * 2 >= d128 {
                total + (d128 - rem)
            } else {
                total - rem
            };
            let mut nt = t.clone();
            nt.unix_secs = res.div_euclid(1_000_000_000) as i64;
            nt.nsec = res.rem_euclid(1_000_000_000) as u32;
            Ok(Value::Time(nt))
        }
        _ => Err(CallFail::Reason(format!(
            "can't evaluate field {name} in type time.Time"
        ))),
    }
}

fn invoke_duration_method(d: i64, name: &str, args: Vec<Value>) -> Result<Value, CallFail> {
    match name {
        "Abs" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Duration(d.saturating_abs()))
        }
        "Hours" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Float((d as f64) / 3_600_000_000_000.0))
        }
        "Minutes" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Float((d as f64) / 60_000_000_000.0))
        }
        "Seconds" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Float((d as f64) / 1_000_000_000.0))
        }
        "Milliseconds" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(d / 1_000_000))
        }
        "Microseconds" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(d / 1_000))
        }
        "Nanoseconds" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::Int(d))
        }
        "String" => {
            expect_arity(name, &args, 0)?;
            Ok(Value::String(format_duration(d)))
        }
        "Truncate" => {
            expect_arity(name, &args, 1)?;
            let m = expect_duration(&args[0])?;
            if m <= 0 {
                return Ok(Value::Duration(d));
            }
            Ok(Value::Duration(d - d % m))
        }
        "Round" => {
            expect_arity(name, &args, 1)?;
            let m = expect_duration(&args[0])?;
            if m <= 0 {
                return Ok(Value::Duration(d));
            }
            let d128 = i128::from(d);
            let m128 = i128::from(m);
            let r = d128 % m128;
            let res = if d128 < 0 {
                if (-r) * 2 >= m128 {
                    d128 - (m128 + r)
                } else {
                    d128 - r
                }
            } else if r * 2 >= m128 {
                d128 + (m128 - r)
            } else {
                d128 - r
            };
            let clamped = res.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            Ok(Value::Duration(clamped))
        }
        _ => Err(CallFail::Reason(format!(
            "can't evaluate field {name} in type time.Duration"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn parse_nonneg_index(v: &Value, func: &str) -> Result<usize, CallFail> {
    match v {
        Value::Int(i) if *i >= 0 => Ok(*i as usize),
        Value::Uint(u) => {
            usize::try_from(*u).map_err(|_| CallFail::helper(func, "index out of range"))
        }
        Value::Uint8(u) => Ok(usize::from(*u)),
        _ => Err(CallFail::helper(
            func,
            "cannot index with non-integer or negative index",
        )),
    }
}

fn is_title_word_boundary(r: char) -> bool {
    let cp = r as u32;
    if cp < 128 {
        return !(r.is_ascii_alphanumeric() || r == '_');
    }
    if is_letter(Edition::Go124, cp) || is_digit(Edition::Go124, cp) {
        return false;
    }
    is_space(Edition::Go124, cp)
}

fn trim_cutset(src: &str, cutset: &str, left: bool, right: bool) -> String {
    let mut s = src;
    if left {
        s = s.trim_start_matches(|c| cutset.contains(c));
    }
    if right {
        s = s.trim_end_matches(|c| cutset.contains(c));
    }
    s.to_string()
}

fn go_strings_replace(
    src: &str,
    old: &str,
    new: &str,
    count: i64,
    max_bytes: usize,
) -> Result<String, CallFail> {
    if count == 0 || old == new {
        return Ok(src.to_string());
    }
    if old.is_empty() {
        let mut out = String::new();
        let mut remaining = if count < 0 {
            usize::MAX
        } else {
            count as usize
        };
        if remaining > 0 {
            out.push_str(new);
            remaining -= 1;
        }
        for ch in src.chars() {
            out.push(ch);
            if remaining > 0 {
                out.push_str(new);
                remaining -= 1;
            }
            check_out_size(out.len(), max_bytes)?;
        }
        return Ok(out);
    }
    let out = if count < 0 {
        let occ = src.matches(old).count();
        let est = src
            .len()
            .saturating_sub(occ * old.len())
            .saturating_add(occ.saturating_mul(new.len()));
        check_out_size(est, max_bytes)?;
        src.replace(old, new)
    } else {
        let n = (count as usize).min(src.matches(old).count());
        let est = src
            .len()
            .saturating_sub(n * old.len())
            .saturating_add(n.saturating_mul(new.len()));
        check_out_size(est, max_bytes)?;
        src.replacen(old, new, n)
    };
    Ok(out)
}

fn slice_utf8_bytes(s: &str, lo: usize, hi: usize) -> String {
    if s.is_char_boundary(lo) && s.is_char_boundary(hi) {
        s[lo..hi].to_string()
    } else {
        String::from_utf8_lossy(&s.as_bytes()[lo..hi]).into_owned()
    }
}

fn split_go(src: &str, sep: &str) -> Vec<String> {
    if sep.is_empty() {
        src.chars().map(|c| c.to_string()).collect()
    } else {
        src.split(sep).map(ToString::to_string).collect()
    }
}

fn map_regex_err(func: &str, e: sp_goregex::RegexError) -> CallFail {
    match e {
        sp_goregex::RegexError::BudgetExceeded => CallFail::Limit("regex"),
        sp_goregex::RegexError::Cancelled => CallFail::Cancelled,
        other => CallFail::helper(func, other),
    }
}

const DEC_BASE: u64 = 1_000_000_000;
const MAX_DEC_LIMBS: usize = 2000;

#[derive(Clone, Debug)]
struct BigDec {
    neg: bool,
    /// Little-endian base-10^9 digits; empty means zero.
    limbs: Vec<u32>,
    /// Power of 10 multiplier: value = (-1)^neg * limbs * 10^exp.
    exp: i32,
}

impl BigDec {
    fn zero() -> Self {
        Self {
            neg: false,
            limbs: Vec::new(),
            exp: 0,
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        if self.limbs.is_empty() {
            self.neg = false;
            self.exp = 0;
        }
    }

    fn from_f64(f: f64) -> Option<Self> {
        if !f.is_finite() {
            return None;
        }
        if f == 0.0 {
            return Some(Self::zero());
        }
        let s = format_float(f, b'f', -1, 64);
        let (neg, rest) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s.as_str()),
        };
        let (int_part, frac_part) = match rest.split_once('.') {
            Some((i, fr)) => (i, fr),
            None => (rest, ""),
        };
        let mut digits = String::with_capacity(int_part.len() + frac_part.len());
        digits.push_str(int_part);
        digits.push_str(frac_part);
        let trimmed = digits.trim_start_matches('0');
        if trimmed.is_empty() {
            return Some(Self::zero());
        }
        let exp = -(frac_part.len() as i32);
        let mut limbs = Vec::new();
        let bytes = trimmed.as_bytes();
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(9);
            let mut chunk = 0u32;
            for &b in &bytes[start..end] {
                chunk = chunk * 10 + u32::from(b - b'0');
            }
            limbs.push(chunk);
            end = start;
        }
        let mut d = Self { neg, limbs, exp };
        d.normalize();
        Some(d)
    }

    fn mul_pow10(&self, k: usize) -> Result<Vec<u32>, CallFail> {
        if self.limbs.is_empty() || k == 0 {
            return Ok(self.limbs.clone());
        }
        let limb_shift = k / 9;
        let rem = (k % 9) as u32;
        if self
            .limbs
            .len()
            .saturating_add(limb_shift)
            .saturating_add(2)
            > MAX_DEC_LIMBS
        {
            return Err(CallFail::Limit("work"));
        }
        let mut out = vec![0u32; limb_shift];
        let mult = 10u64.pow(rem);
        let mut carry = 0u64;
        for &l in &self.limbs {
            let prod = u64::from(l) * mult + carry;
            out.push((prod % DEC_BASE) as u32);
            carry = prod / DEC_BASE;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        Ok(out)
    }

    fn add(&self, other: &Self) -> Result<Self, CallFail> {
        if self.is_zero() {
            return Ok(other.clone());
        }
        if other.is_zero() {
            return Ok(self.clone());
        }
        let min_exp = self.exp.min(other.exp);
        let a_shift = (self.exp - min_exp) as usize;
        let b_shift = (other.exp - min_exp) as usize;
        let a = self.mul_pow10(a_shift)?;
        let b = other.mul_pow10(b_shift)?;
        let (neg, limbs) = if self.neg == other.neg {
            (self.neg, limbs_add(&a, &b))
        } else {
            match limbs_cmp(&a, &b) {
                Ordering::Equal => return Ok(Self::zero()),
                Ordering::Greater => (self.neg, limbs_sub(&a, &b)),
                Ordering::Less => (other.neg, limbs_sub(&b, &a)),
            }
        };
        let mut res = Self {
            neg,
            limbs,
            exp: min_exp,
        };
        res.normalize();
        Ok(res)
    }

    fn sub(&self, other: &Self) -> Result<Self, CallFail> {
        let mut neg_other = other.clone();
        if !neg_other.is_zero() {
            neg_other.neg = !neg_other.neg;
        }
        self.add(&neg_other)
    }

    fn mul(&self, other: &Self) -> Result<Self, CallFail> {
        if self.is_zero() || other.is_zero() {
            return Ok(Self::zero());
        }
        let out_len = self.limbs.len().saturating_add(other.limbs.len());
        if out_len > MAX_DEC_LIMBS {
            return Err(CallFail::Limit("work"));
        }
        let mut out = vec![0u64; out_len];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u64::from(a) * u64::from(b) + out[i + j] + carry;
                out[i + j] = prod % DEC_BASE;
                carry = prod / DEC_BASE;
            }
            if carry > 0 {
                out[i + other.limbs.len()] += carry;
            }
        }
        let mut carry = 0u64;
        let mut limbs = Vec::with_capacity(out_len);
        for v in out {
            let s = v + carry;
            limbs.push((s % DEC_BASE) as u32);
            carry = s / DEC_BASE;
        }
        while carry > 0 {
            limbs.push((carry % DEC_BASE) as u32);
            carry /= DEC_BASE;
        }
        let exp = self
            .exp
            .checked_add(other.exp)
            .ok_or(CallFail::Limit("work"))?;
        let mut res = Self {
            neg: self.neg ^ other.neg,
            limbs,
            exp,
        };
        res.normalize();
        Ok(res)
    }

    /// Divides `self / other` and rounds to 16 decimal places, half away from zero
    /// (matching `internal/query/logql/templatefuncs.go` `decimal` `divf`).
    fn div_round16(&self, other: &Self) -> Result<Self, CallFail> {
        if other.is_zero() {
            return Err(CallFail::helper("divf", "decimal division by 0"));
        }
        if self.is_zero() {
            return Ok(Self::zero());
        }
        let shift = i64::from(self.exp) - i64::from(other.exp) + 16;
        let (num, den) = if shift >= 0 {
            let s = usize::try_from(shift).map_err(|_| CallFail::Limit("work"))?;
            (self.mul_pow10(s)?, other.limbs.clone())
        } else {
            let s = usize::try_from(-shift).map_err(|_| CallFail::Limit("work"))?;
            (self.limbs.clone(), other.mul_pow10(s)?)
        };
        let (mut q, rem) = limbs_div_rem(&num, &den);
        let twice_rem = limbs_add(&rem, &rem);
        if limbs_cmp(&twice_rem, &den) != Ordering::Less {
            q = limbs_add(&q, &[1]);
        }
        let mut res = Self {
            neg: self.neg ^ other.neg,
            limbs: q,
            exp: -16,
        };
        res.normalize();
        Ok(res)
    }

    fn to_f64(&self) -> f64 {
        if self.is_zero() {
            return 0.0;
        }
        // Build decimal digit string from limbs (most-significant first)
        let mut digits = String::with_capacity(self.limbs.len() * 9);
        if let Some(&top) = self.limbs.last() {
            digits.push_str(&top.to_string());
        }
        for &l in self.limbs[..self.limbs.len() - 1].iter().rev() {
            use std::fmt::Write as _;
            let _ = write!(digits, "{l:09}");
        }
        let mut exp = i64::from(self.exp);
        if digits.len() > 770 {
            let extra = digits.len() - 770;
            let has_nonzero_tail = digits[770..].bytes().any(|b| b != b'0');
            digits.truncate(770);
            if has_nonzero_tail {
                digits.push('1');
                exp += (extra as i64) - 1;
            } else {
                exp += extra as i64;
            }
        }
        let sign = if self.neg { "-" } else { "" };
        let sci = format!("{sign}{digits}e{exp}");
        match parse_float(&sci) {
            Ok(f) => f,
            Err(_) => {
                if exp > 0 {
                    if self.neg {
                        f64::NEG_INFINITY
                    } else {
                        f64::INFINITY
                    }
                } else {
                    0.0
                }
            }
        }
    }
}

fn limbs_cmp(a: &[u32], b: &[u32]) -> Ordering {
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    for (&x, &y) in a.iter().rev().zip(b.iter().rev()) {
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

fn limbs_add(a: &[u32], b: &[u32]) -> Vec<u32> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = 0u64;
    for i in 0..n {
        let s = u64::from(*a.get(i).unwrap_or(&0)) + u64::from(*b.get(i).unwrap_or(&0)) + carry;
        if s >= DEC_BASE {
            out.push((s - DEC_BASE) as u32);
            carry = 1;
        } else {
            out.push(s as u32);
            carry = 0;
        }
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    out
}

fn limbs_sub(a: &[u32], b: &[u32]) -> Vec<u32> {
    // Assumes a >= b
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i64;
    for (i, &ai) in a.iter().enumerate() {
        let diff = i64::from(ai) - i64::from(*b.get(i).unwrap_or(&0)) - borrow;
        if diff < 0 {
            out.push((diff + DEC_BASE as i64) as u32);
            borrow = 1;
        } else {
            out.push(diff as u32);
            borrow = 0;
        }
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn limbs_mul_u32(a: &[u32], m: u32) -> Vec<u32> {
    if a.is_empty() || m == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0u64;
    let m64 = u64::from(m);
    for &x in a {
        let prod = u64::from(x) * m64 + carry;
        out.push((prod % DEC_BASE) as u32);
        carry = prod / DEC_BASE;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    out
}

fn limbs_div_rem(num: &[u32], den: &[u32]) -> (Vec<u32>, Vec<u32>) {
    if limbs_cmp(num, den) == Ordering::Less {
        return (Vec::new(), num.to_vec());
    }
    if den.len() == 1 {
        let d = u64::from(den[0]);
        let mut q = vec![0u32; num.len()];
        let mut rem = 0u64;
        for i in (0..num.len()).rev() {
            let cur = rem * DEC_BASE + u64::from(num[i]);
            q[i] = (cur / d) as u32;
            rem = cur % d;
        }
        while q.last() == Some(&0) {
            q.pop();
        }
        let r = if rem == 0 {
            Vec::new()
        } else {
            vec![rem as u32]
        };
        return (q, r);
    }
    // Long division in base 10^9 using binary search per quotient limb (<=30 steps per limb)
    let mut q = vec![0u32; num.len()];
    let mut rem: Vec<u32> = Vec::new();
    for i in (0..num.len()).rev() {
        if !rem.is_empty() || num[i] != 0 {
            rem.insert(0, num[i]);
        }
        if limbs_cmp(&rem, den) == Ordering::Less {
            continue;
        }
        let mut lo = 1u32;
        let mut hi = (DEC_BASE - 1) as u32;
        let mut best = 0u32;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let prod = limbs_mul_u32(den, mid);
            match limbs_cmp(&prod, &rem) {
                Ordering::Less => {
                    best = mid;
                    lo = mid + 1;
                }
                Ordering::Equal => {
                    best = mid;
                    break;
                }
                Ordering::Greater => {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }
        q[i] = best;
        if best > 0 {
            let prod = limbs_mul_u32(den, best);
            rem = limbs_sub(&rem, &prod);
        }
    }
    while q.last() == Some(&0) {
        q.pop();
    }
    (q, rem)
}

fn eval_decimal_op(name: &str, args: &[Value]) -> Result<Value, CallFail> {
    for a in args {
        let f = a.to_f64_coerce();
        if f.is_nan() || f.is_infinite() {
            return Err(CallFail::helper(
                name,
                format!(
                    "Cannot create a Decimal from {}",
                    format_float(f, b'g', -1, 64)
                ),
            ));
        }
    }
    if args.is_empty() {
        return Ok(Value::Float(0.0));
    }

    let mut acc = if name == "addf" {
        BigDec::zero()
    } else {
        BigDec::from_f64(args[0].to_f64_coerce())
            .ok_or_else(|| CallFail::helper(name, "invalid decimal operand"))?
    };
    let start = if name == "addf" { 0 } else { 1 };
    for a in &args[start..] {
        let rhs = BigDec::from_f64(a.to_f64_coerce())
            .ok_or_else(|| CallFail::helper(name, "invalid decimal operand"))?;
        acc = match name {
            "addf" => acc.add(&rhs)?,
            "subf" => acc.sub(&rhs)?,
            "mulf" => acc.mul(&rhs)?,
            "divf" => acc.div_round16(&rhs)?,
            _ => unreachable!(),
        };
    }
    Ok(Value::Float(acc.to_f64()))
}

fn parse_time_in_zone(layout: &str, val: &str, zone_name: &str) -> TemplateTime {
    let Ok(pt) = parse_time_layout(layout, val) else {
        // Go Sprig toDate swallows parse errors and returns zero time (0001-01-01 00:00:00 +0000 UTC)
        return TemplateTime::zero();
    };
    if let Some(off) = pt.offset_secs {
        let days = days_from_civil(pt.year, pt.month, pt.day);
        let local_secs = days * 86_400
            + i64::from(pt.hour) * 3600
            + i64::from(pt.minute) * 60
            + i64::from(pt.second);
        let unix_secs = local_secs - i64::from(off);
        let abbr = pt.zone_abbr.unwrap_or_else(|| {
            if off == 0 {
                "UTC".to_string()
            } else {
                zone_name.to_string()
            }
        });
        return TemplateTime::with_fixed_offset(unix_secs, pt.nanosecond, off, abbr);
    }
    let zone = if zone_name.is_empty() || zone_name == "UTC" {
        Zone::utc()
    } else {
        Zone::load(zone_name).unwrap_or_else(|_| Zone::utc())
    };
    let days = days_from_civil(pt.year, pt.month, pt.day);
    let mut unix_secs = days * 86_400
        + i64::from(pt.hour) * 3600
        + i64::from(pt.minute) * 60
        + i64::from(pt.second);
    // Match Go `time.Date` (called by `time.ParseInLocation`): look up offset at wall-clock
    // seconds treated as UTC; if non-zero, subtract that offset and re-lookup at the candidate
    // UTC instant so DST spring gaps and autumn overlaps match Go across all UTC offset signs.
    let (offset, _, _) = zone.offset_at(unix_secs);
    if offset != 0 {
        let utc = unix_secs - i64::from(offset);
        let (final_offset, _, _) = zone.offset_at(utc);
        unix_secs -= i64::from(final_offset);
    }
    TemplateTime::from_unix(unix_secs, pt.nanosecond, zone.name())
}

fn humanize_si(mut v: f64) -> String {
    if v == 0.0 || v.is_nan() || v.is_infinite() {
        return sprintf("%.4g", &[FmtValue::Float(v)]);
    }
    const PREFIXES: &[&str] = &[
        "y", "z", "a", "f", "p", "n", "µ", "m", "", "k", "M", "G", "T", "P", "E", "Z", "Y",
    ];
    let mut idx: isize = 8;
    let abs = v.abs();
    if abs >= 1000.0 {
        while v.abs() >= 1000.0 && (idx as usize) + 1 < PREFIXES.len() {
            v /= 1000.0;
            idx += 1;
        }
    } else if abs < 1.0 {
        while v.abs() < 1.0 && idx > 0 {
            v *= 1000.0;
            idx -= 1;
        }
    }
    let num = sprintf("%.4g", &[FmtValue::Float(v)]);
    format!("{num}{}", PREFIXES[idx as usize])
}

fn humanize_iec(mut v: f64) -> String {
    if v == 0.0 || v.is_nan() || v.is_infinite() {
        return sprintf("%.4g", &[FmtValue::Float(v)]);
    }
    const PREFIXES: &[&str] = &["", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "Zi", "Yi"];
    let mut idx = 0usize;
    while v.abs() >= 1024.0 && idx + 1 < PREFIXES.len() {
        v /= 1024.0;
        idx += 1;
    }
    let num = sprintf("%.4g", &[FmtValue::Float(v)]);
    format!("{num}{}", PREFIXES[idx])
}

fn humanize_duration(v: f64) -> String {
    if v.is_nan() || v.is_infinite() {
        return sprintf("%.4g", &[FmtValue::Float(v)]);
    }
    if v == 0.0 {
        return "0s".to_string();
    }
    let sign = if v < 0.0 { "-" } else { "" };
    let v = v.abs();
    if v < 1.0 {
        if v < 1e-6 {
            return format!("{sign}{}ns", sprintf("%.4g", &[FmtValue::Float(v * 1e9)]));
        }
        if v < 1e-3 {
            return format!("{sign}{}µs", sprintf("%.4g", &[FmtValue::Float(v * 1e6)]));
        }
        return format!("{sign}{}ms", sprintf("%.4g", &[FmtValue::Float(v * 1e3)]));
    }
    if v < 60.0 {
        return format!("{sign}{}s", sprintf("%.4g", &[FmtValue::Float(v)]));
    }
    let total = v as u64;
    let secs = total % 60;
    let mins = (total / 60) % 60;
    let hours = (total / 3600) % 24;
    let days = total / 86400;
    if days > 0 {
        format!("{sign}{days}d {hours}h {mins}m {secs}s")
    } else if hours > 0 {
        format!("{sign}{hours}h {mins}m {secs}s")
    } else {
        format!("{sign}{mins}m {secs}s")
    }
}

/// Exact port of `third_party/templateprimitives/humanize/bytes.go` `ParseBytes`.
fn parse_bytes_humanize(s: &str) -> Result<u64, String> {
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
    let mut f = parse_float(num).map_err(|e| e.to_string())?;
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
    Ok(f as u64)
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\0' => out.push('\u{FFFD}'),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn js_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '&' => out.push_str("\\u0026"),
            '=' => out.push_str("\\u003D"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if !is_print(Edition::Go124, c as u32) => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn expect_bytes_or_nil(v: &Value) -> Result<Vec<u8>, CallFail> {
    match v {
        Value::Nil => Ok(Vec::new()),
        Value::Bytes(b) => Ok(b.clone()),
        other => Err(CallFail::Reason(format!(
            "wrong type for value; expected []uint8; got {}",
            other.type_name()
        ))),
    }
}

fn quote_go124(s: &str, ascii_only: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c => {
                let cp = c as u32;
                let printable = if ascii_only {
                    (0x20..=0x7E).contains(&cp)
                } else {
                    is_print(Edition::Go124, cp)
                };
                if printable {
                    out.push(c);
                } else if cp < 0x10000 {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let _ = write!(out, "\\U{cp:08x}");
                }
            }
        }
    }
    out.push('"');
    out
}

fn can_backquote_go(s: &str) -> bool {
    for ch in s.chars() {
        let cp = ch as u32;
        if cp < 0x20 || ch == '`' || cp == 0x7f || cp == 0xFEFF {
            return false;
        }
    }
    true
}

fn truncate_runes(s: &str, max_runes: usize) -> &str {
    match s.char_indices().nth(max_runes) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn value_to_fmt_uint8_custom(v: &Value) -> FmtValue {
    match v {
        Value::Uint8(b) => FmtValue::Custom {
            type_name: "uint8".to_string(),
            string_val: b.to_string(),
            go_string_val: format!("0x{b:02x}"),
        },
        other => other.to_fmt_value(),
    }
}

fn value_as_star_int(v: &Value) -> Option<isize> {
    match v {
        Value::Int(i) => isize::try_from(*i).ok(),
        Value::Uint(u) => isize::try_from(*u).ok(),
        Value::Uint8(u) => Some(isize::from(*u)),
        _ => None,
    }
}

fn format_printf_go124(fmt_str: &str, args: &[Value]) -> String {
    let has_uint8 = args.iter().any(|v| matches!(v, Value::Uint8(_)));
    let has_go124_q_diff = fmt_str.contains('q')
        && args.iter().any(|v| match v {
            Value::String(s) => s
                .chars()
                .any(|c| is_print(Edition::Go124, c as u32) != sp_gofmt::is_print(c)),
            _ => false,
        });
    if !has_uint8 && !has_go124_q_diff {
        let fvals: Vec<FmtValue> = args.iter().map(Value::to_fmt_value).collect();
        return sprintf(fmt_str, &fvals);
    }

    // Scan verbs following Go `fmt/print.go` `doPrintf`, delegating each single verb to
    // `sp_gofmt::sprintf` while applying Go 1.24 adjustments for `%T`/`EXTRA` on `uint8`
    // and `%q` on strings containing post-Unicode-15.0 runes.
    let bytes = fmt_str.as_bytes();
    let mut out = String::with_capacity(fmt_str.len() + 16);
    let mut i = 0usize;
    let mut arg_num = 0usize;
    let mut reordered = false;

    let parse_bracket_idx = |pos: &mut usize| -> Option<Result<usize, ()>> {
        if *pos < bytes.len() && bytes[*pos] == b'[' {
            let mut j = *pos + 1;
            let mut num = 0usize;
            let mut any = false;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                any = true;
                num = num
                    .saturating_mul(10)
                    .saturating_add((bytes[j] - b'0') as usize);
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b']' {
                *pos = j + 1;
                if any && num >= 1 && num <= args.len() {
                    return Some(Ok(num));
                }
                return Some(Err(()));
            }
            // Malformed `[` without closing `]`
            *pos = j;
            return Some(Err(()));
        }
        None
    };

    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] != b'%' {
            i += 1;
        }
        out.push_str(&fmt_str[start..i]);
        if i >= bytes.len() {
            break;
        }
        let pct_start = i;
        i += 1;
        if i >= bytes.len() {
            out.push_str("%!(NOVERB)");
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }

        // Flags
        let mut sharp = false;
        let mut plus = false;
        let mut clean_flags = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'#' => {
                    sharp = true;
                    clean_flags.push('#');
                    i += 1;
                }
                b'+' => {
                    plus = true;
                    clean_flags.push('+');
                    i += 1;
                }
                b'0' | b'-' | b' ' => {
                    clean_flags.push(bytes[i] as char);
                    i += 1;
                }
                _ => break,
            }
        }

        // Optional [n] before width
        let mut bad_arg_num = false;
        let mut after_index = false;
        let mut pending_idx: Option<usize> = None;
        if let Some(res) = parse_bracket_idx(&mut i) {
            reordered = true;
            after_index = true;
            match res {
                Ok(n) => {
                    pending_idx = Some(n - 1);
                    arg_num = n - 1;
                }
                Err(()) => bad_arg_num = true,
            }
        }

        // Width: `*` or digits
        let mut width_arg: Option<FmtValue> = None;
        let mut width_is_star = false;
        let mut width_digits = String::new();
        let mut width_bad_star = false;
        if i < bytes.len() && bytes[i] == b'*' {
            i += 1;
            width_is_star = true;
            after_index = false;
            if bad_arg_num {
                out.push_str("%!(BADWIDTH)");
                width_bad_star = true;
            } else {
                let w_idx = pending_idx.take().unwrap_or(arg_num);
                arg_num = w_idx + 1;
                match args.get(w_idx) {
                    Some(v) => width_arg = Some(v.to_fmt_value()),
                    None => {
                        out.push_str("%!(BADWIDTH)");
                        width_bad_star = true;
                    }
                }
            }
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                width_digits.push(bytes[i] as char);
                i += 1;
            }
            if !width_digits.is_empty() && after_index {
                bad_arg_num = true;
            }
        }

        // Optional `.prec`
        let mut has_prec = false;
        let mut prec_is_star = false;
        let mut prec_digits = String::new();
        let mut prec_arg: Option<FmtValue> = None;
        let mut prec_int: Option<usize> = None;
        let mut prec_bad_star = false;
        if i < bytes.len() && bytes[i] == b'.' {
            has_prec = true;
            i += 1;
            if after_index {
                bad_arg_num = true;
            }
            let mut prec_idx: Option<usize> = None;
            let mut prec_bad_idx = false;
            if let Some(res) = parse_bracket_idx(&mut i) {
                reordered = true;
                after_index = true;
                match res {
                    Ok(n) => {
                        prec_idx = Some(n - 1);
                        arg_num = n - 1;
                    }
                    Err(()) => {
                        prec_bad_idx = true;
                        bad_arg_num = true;
                    }
                }
            }
            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
                prec_is_star = true;
                after_index = false;
                if prec_bad_idx {
                    out.push_str("%!(BADPREC)");
                    prec_bad_star = true;
                } else {
                    let p_idx = prec_idx.take().unwrap_or(arg_num);
                    arg_num = p_idx + 1;
                    match args.get(p_idx) {
                        Some(v) => {
                            prec_int = value_as_star_int(v).and_then(|n| usize::try_from(n).ok());
                            prec_arg = Some(v.to_fmt_value());
                        }
                        None => {
                            out.push_str("%!(BADPREC)");
                            prec_bad_star = true;
                        }
                    }
                }
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    prec_digits.push(bytes[i] as char);
                    i += 1;
                }
                if !prec_digits.is_empty() && after_index {
                    bad_arg_num = true;
                }
                prec_int = Some(prec_digits.parse::<usize>().unwrap_or(0));
            }
        }

        // Optional [n] before verb
        if !after_index && let Some(res) = parse_bracket_idx(&mut i) {
            reordered = true;
            match res {
                Ok(n) => {
                    pending_idx = Some(n - 1);
                    arg_num = n - 1;
                }
                Err(()) => bad_arg_num = true,
            }
        }

        if i >= bytes.len() {
            out.push_str("%!(NOVERB)");
            break;
        }
        let ch = fmt_str[i..].chars().next().unwrap_or('?');
        let verb_end = i + ch.len_utf8();
        let verb_slice = &fmt_str[pct_start..verb_end];
        i = verb_end;

        if ch == '%' {
            out.push('%');
            continue;
        }

        if bad_arg_num {
            out.push_str(&format!("%!{ch}(BADINDEX)"));
            continue;
        }

        let idx = match pending_idx.take() {
            Some(n) => {
                arg_num = n + 1;
                n
            }
            None => {
                let cur = arg_num;
                arg_num += 1;
                cur
            }
        };

        let Some(val) = args.get(idx) else {
            out.push_str(&format!("%!{ch}(MISSING)"));
            continue;
        };

        // Reconstruct a single-verb format string without `[n]` (and dropping any `*` whose
        // width/prec already errored with BADWIDTH/BADPREC) plus its matching `verb_args`.
        let build_clean_verb = |drop_sharp_plus: bool, drop_prec: bool, verb_ch: char| -> String {
            let mut s = String::from("%");
            for fc in clean_flags.chars() {
                if drop_sharp_plus && (fc == '#' || fc == '+') {
                    continue;
                }
                s.push(fc);
            }
            if width_is_star {
                if !width_bad_star {
                    s.push('*');
                }
            } else {
                s.push_str(&width_digits);
            }
            if has_prec && !drop_prec {
                s.push('.');
                if prec_is_star {
                    if !prec_bad_star {
                        s.push('*');
                    }
                } else {
                    s.push_str(&prec_digits);
                }
            }
            s.push(verb_ch);
            s
        };

        if ch == 'T'
            && let Value::Uint8(_) = val
        {
            let mut verb_args = Vec::with_capacity(3);
            if let Some(w) = width_arg {
                verb_args.push(w);
            }
            if let Some(p) = prec_arg {
                verb_args.push(p);
            }
            verb_args.push(value_to_fmt_uint8_custom(val));
            let clean = build_clean_verb(false, false, 'T');
            out.push_str(&sprintf(&clean, &verb_args));
            continue;
        }

        if ch == 'q'
            && let Value::String(s) = val
            && s.chars()
                .any(|c| is_print(Edition::Go124, c as u32) != sp_gofmt::is_print(c))
            && (!prec_is_star || prec_int.is_some())
        {
            let truncated = match prec_int {
                Some(limit) if has_prec => truncate_runes(s, limit),
                _ => s.as_str(),
            };
            let quoted = if sharp && can_backquote_go(truncated) {
                format!("`{truncated}`")
            } else {
                quote_go124(truncated, plus)
            };
            let mut verb_args = Vec::with_capacity(2);
            if let Some(w) = width_arg {
                verb_args.push(w);
            }
            verb_args.push(FmtValue::Str(quoted));
            let as_s = build_clean_verb(true, true, 's');
            out.push_str(&sprintf(&as_s, &verb_args));
            continue;
        }

        let _ = verb_slice;
        let mut verb_args = Vec::with_capacity(3);
        if let Some(w) = width_arg {
            verb_args.push(w);
        }
        if let Some(p) = prec_arg {
            verb_args.push(p);
        }
        verb_args.push(val.to_fmt_value());
        let clean = build_clean_verb(false, false, ch);
        out.push_str(&sprintf(&clean, &verb_args));
    }

    if !reordered && arg_num < args.len() {
        let extras: Vec<FmtValue> = args[arg_num..]
            .iter()
            .map(value_to_fmt_uint8_custom)
            .collect();
        out.push_str(&sprintf("", &extras));
    }
    out
}

fn url_query_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xF) as usize] as char);
        }
    }
    out
}

fn url_query_unescape(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(format!("invalid URL escape {:?}", &s[i..]));
                }
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(((h << 4) | l) as u8);
                        i += 3;
                    }
                    _ => {
                        let bad = String::from_utf8_lossy(&bytes[i..i + 3]);
                        return Err(format!("invalid URL escape {bad:?}"));
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut filtered = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b != b'\r' && b != b'\n' {
            filtered.push(b);
        }
    }
    if filtered.len() % 4 != 0 {
        return Err(format!(
            "illegal base64 data at input byte {}",
            filtered.len() - filtered.len() % 4
        ));
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(filtered.len() / 4 * 3);
    for (ci, chunk) in filtered.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && (ci + 1) * 4 != filtered.len()) {
            return Err(format!("illegal base64 data at input byte {}", ci * 4));
        }
        let a =
            val(chunk[0]).ok_or_else(|| format!("illegal base64 data at input byte {}", ci * 4))?;
        let b = val(chunk[1])
            .ok_or_else(|| format!("illegal base64 data at input byte {}", ci * 4 + 1))?;
        let c = if pad >= 2 {
            0
        } else {
            val(chunk[2])
                .ok_or_else(|| format!("illegal base64 data at input byte {}", ci * 4 + 2))?
        };
        let d = if pad >= 1 {
            0
        } else {
            val(chunk[3])
                .ok_or_else(|| format!("illegal base64 data at input byte {}", ci * 4 + 3))?
        };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}
