// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Closed value domain and pinned-timezone `TemplateTime` for Go `text/template`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use sp_gofmt::{FmtValue, ZonedTime, format_duration, format_time_go_string, zoned_from_unix};
use sp_gojson::JsonValue;
use sp_model::timezone::Zone;

/// Go zero time: `0001-01-01 00:00:00 +0000 UTC` in Unix seconds.
pub const GO_ZERO_UNIX_SECS: i64 = -62_135_596_800;

/// Timestamp value backed by pinned `sp-model::timezone` (`O68-1`), never host tzdata.
///
/// Stored as `(unix_secs, nsec)` (matching Go's `time.Time` internal range) so year `0000`,
/// Go's zero time `0001-01-01`, and dates outside `1677..2262` are represented without
/// `i64` nanosecond overflow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateTime {
    /// Whole seconds since Unix epoch (1970-01-01T00:00:00Z).
    pub unix_secs: i64,
    /// Subsecond nanoseconds in `0..=999_999_999`.
    pub nsec: u32,
    /// IANA zone name (e.g. `"UTC"`, `"America/New_York"`) or `"UTC"`.
    pub zone_name: String,
    /// Fixed offset override when parsed from a fixed numeric offset without an IANA zone.
    pub fixed_offset: Option<(i32, String)>,
}

impl TemplateTime {
    /// Go's zero `time.Time{}` (`0001-01-01 00:00:00 +0000 UTC`).
    pub fn zero() -> Self {
        Self {
            unix_secs: GO_ZERO_UNIX_SECS,
            nsec: 0,
            zone_name: "UTC".to_string(),
            fixed_offset: None,
        }
    }

    pub fn from_unix(unix_secs: i64, nsec: u32, zone_name: &str) -> Self {
        Self {
            unix_secs,
            nsec: nsec % 1_000_000_000,
            zone_name: zone_name.to_string(),
            fixed_offset: None,
        }
    }

    pub fn utc(unix_nanos: i64) -> Self {
        Self::from_unix(
            unix_nanos.div_euclid(1_000_000_000),
            unix_nanos.rem_euclid(1_000_000_000) as u32,
            "UTC",
        )
    }

    pub fn in_zone(unix_nanos: i64, zone_name: &str) -> Self {
        Self::from_unix(
            unix_nanos.div_euclid(1_000_000_000),
            unix_nanos.rem_euclid(1_000_000_000) as u32,
            zone_name,
        )
    }

    pub fn with_fixed_offset(unix_secs: i64, nsec: u32, offset_secs: i32, abbr: String) -> Self {
        Self {
            unix_secs,
            nsec: nsec % 1_000_000_000,
            zone_name: abbr.clone(),
            fixed_offset: Some((offset_secs, abbr)),
        }
    }

    pub fn unix_secs(&self) -> i64 {
        self.unix_secs
    }

    pub fn subsec_nanos(&self) -> u32 {
        self.nsec
    }

    pub fn unix_millis(&self) -> i64 {
        self.unix_secs
            .wrapping_mul(1_000)
            .wrapping_add(i64::from(self.nsec / 1_000_000))
    }

    pub fn unix_micros(&self) -> i64 {
        self.unix_secs
            .wrapping_mul(1_000_000)
            .wrapping_add(i64::from(self.nsec / 1_000))
    }

    pub fn unix_nanos_wrapping(&self) -> i64 {
        self.unix_secs
            .wrapping_mul(1_000_000_000)
            .wrapping_add(i64::from(self.nsec))
    }

    pub fn total_nanos_i128(&self) -> i128 {
        i128::from(self.unix_secs) * 1_000_000_000 + i128::from(self.nsec)
    }

    pub fn cmp_instant(&self, other: &Self) -> Ordering {
        (self.unix_secs, self.nsec).cmp(&(other.unix_secs, other.nsec))
    }

    pub fn add_duration(&self, d: i64) -> Self {
        let total = self.total_nanos_i128() + i128::from(d);
        let secs = total.div_euclid(1_000_000_000) as i64;
        let nsec = total.rem_euclid(1_000_000_000) as u32;
        Self {
            unix_secs: secs,
            nsec,
            zone_name: self.zone_name.clone(),
            fixed_offset: self.fixed_offset.clone(),
        }
    }

    pub fn sub_time(&self, other: &Self) -> i64 {
        let diff = self.total_nanos_i128() - other.total_nanos_i128();
        if diff > i128::from(i64::MAX) {
            i64::MAX
        } else if diff < i128::from(i64::MIN) {
            i64::MIN
        } else {
            diff as i64
        }
    }

    pub fn resolve_zone(&self) -> Zone {
        if self.zone_name.is_empty() || self.zone_name == "UTC" {
            Zone::utc()
        } else {
            Zone::load(&self.zone_name).unwrap_or_else(|_| Zone::utc())
        }
    }

    pub fn zoned(&self) -> (ZonedTime, bool) {
        let secs = self.unix_secs;
        let nsec = self.nsec;
        if let Some((off, ref abbr)) = self.fixed_offset {
            return (zoned_from_unix(secs, nsec, off, abbr), false);
        }
        let zone = self.resolve_zone();
        let (off, is_dst, abbr) = zone.offset_at(secs);
        (zoned_from_unix(secs, nsec, off, abbr), is_dst)
    }

    pub fn go_string(&self) -> String {
        let (zt, _) = self.zoned();
        format_time_go_string(&zt)
    }

    pub fn is_zero(&self) -> bool {
        self.unix_secs == GO_ZERO_UNIX_SECS && self.nsec == 0
    }
}

/// Closed runtime value domain for Go `text/template` evaluation.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Uint8(u8),
    Float(f64),
    Complex(f64, f64),
    String(String),
    Bytes(Vec<u8>),
    Slice(Vec<Value>),
    Map(BTreeMap<String, Value>),
    StringMap(BTreeMap<String, String>),
    /// Root template map where missing keys evaluate to `""` (matching Loki's `map[string]string` / `templateRoot`).
    RootMap(BTreeMap<String, Value>),
    Time(TemplateTime),
    /// Nanosecond duration (`time.Duration`).
    Duration(i64),
    Month(u8),
    Weekday(u8),
    Location(String),
}

const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const WEEKDAY_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

impl Value {
    /// Converts a decoded [`JsonValue`] into a template [`Value`].
    pub fn from_json(jv: JsonValue) -> Self {
        match jv {
            JsonValue::Null => Self::Nil,
            JsonValue::Bool(b) => Self::Bool(b),
            JsonValue::Number(f) => Self::Float(f),
            JsonValue::String(s) => Self::String(s),
            JsonValue::Array(arr) => Self::Slice(arr.into_iter().map(Self::from_json).collect()),
            JsonValue::Object(obj) => Self::Map(
                obj.into_iter()
                    .map(|(k, v)| (k, Self::from_json(v)))
                    .collect(),
            ),
        }
    }

    /// Exact Go `text/template` truthiness (`isTrue`).
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Nil => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Uint(u) => *u != 0,
            Self::Uint8(u) => *u != 0,
            Self::Float(f) => *f != 0.0,
            Self::Complex(re, im) => *re != 0.0 || *im != 0.0,
            Self::String(s) => !s.is_empty(),
            Self::Bytes(b) => !b.is_empty(),
            Self::Slice(v) => !v.is_empty(),
            Self::Map(m) => !m.is_empty(),
            Self::StringMap(m) => !m.is_empty(),
            Self::RootMap(m) => !m.is_empty(),
            Self::Time(_) => true,
            Self::Duration(d) => *d != 0,
            Self::Month(m) => *m != 0,
            Self::Weekday(w) => *w != 0,
            Self::Location(l) => !l.is_empty(),
        }
    }

    /// Go type name matching `internal/query/logql/templates_errors.go` `templateType`.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Nil => "<nil>",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint64",
            Self::Uint8(_) => "uint8",
            Self::Float(_) => "float64",
            Self::Complex(_, _) => "complex128",
            Self::String(_) => "string",
            Self::Bytes(_) => "[]uint8",
            Self::Slice(_) => "[]interface {}",
            Self::Map(_) | Self::RootMap(_) => "map[string]interface {}",
            Self::StringMap(_) => "map[string]string",
            Self::Time(_) => "time.Time",
            Self::Duration(_) => "time.Duration",
            Self::Month(_) => "time.Month",
            Self::Weekday(_) => "time.Weekday",
            Self::Location(_) => "*time.Location",
        }
    }

    /// Converts to `sp_gofmt::FmtValue` for `print`/`printf`/`println` and action rendering.
    pub fn to_fmt_value(&self) -> FmtValue {
        match self {
            Self::Nil => FmtValue::Nil,
            Self::Bool(b) => FmtValue::Bool(*b),
            Self::Int(i) => FmtValue::Int(*i),
            Self::Uint(u) => FmtValue::Uint(*u),
            Self::Uint8(u) => FmtValue::Uint(u64::from(*u)),
            Self::Float(f) => FmtValue::Float(*f),
            Self::Complex(r, i) => FmtValue::Complex(*r, *i),
            Self::String(s) => FmtValue::Str(s.clone()),
            Self::Bytes(b) => FmtValue::Bytes(b.clone()),
            Self::Slice(items) => FmtValue::Slice(items.iter().map(Self::to_fmt_value).collect()),
            Self::Map(m) | Self::RootMap(m) => FmtValue::Map(
                m.iter()
                    .map(|(k, v)| (k.clone(), v.to_fmt_value()))
                    .collect(),
            ),
            Self::StringMap(m) => FmtValue::StringMap(m.clone()),
            Self::Time(t) => {
                let s = t.go_string();
                FmtValue::Custom {
                    type_name: "time.Time".to_string(),
                    go_string_val: s.clone(),
                    string_val: s,
                }
            }
            Self::Duration(d) => {
                let s = format_duration(*d);
                FmtValue::Custom {
                    type_name: "time.Duration".to_string(),
                    go_string_val: s.clone(),
                    string_val: s,
                }
            }
            Self::Month(m) => {
                let s = MONTH_NAMES
                    .get(m.saturating_sub(1) as usize)
                    .copied()
                    .unwrap_or("")
                    .to_string();
                FmtValue::Custom {
                    type_name: "time.Month".to_string(),
                    go_string_val: s.clone(),
                    string_val: s,
                }
            }
            Self::Weekday(w) => {
                let s = WEEKDAY_NAMES
                    .get((*w as usize) % 7)
                    .copied()
                    .unwrap_or("")
                    .to_string();
                FmtValue::Custom {
                    type_name: "time.Weekday".to_string(),
                    go_string_val: s.clone(),
                    string_val: s,
                }
            }
            Self::Location(name) => FmtValue::Custom {
                type_name: "*time.Location".to_string(),
                go_string_val: name.clone(),
                string_val: name.clone(),
            },
        }
    }

    /// Renders this value as an action output (`{{ . }}`): `Nil` produces `""` in Go `text/template`
    /// when `missingkey=zero`, whereas explicit `nil` renders `"<no value>"`.
    pub fn render_action(&self) -> String {
        match self {
            Self::Nil => "<no value>".to_string(),
            _ => sp_gofmt::sprint(&[self.to_fmt_value()]),
        }
    }

    /// Coerces value to `i64` matching LogQL `templateInt` (`templatefuncs.go` lines 556-594).
    pub fn to_int64_coerce(&self) -> i64 {
        match self {
            Self::Int(i) => *i,
            Self::Uint(u) => *u as i64,
            Self::Uint8(u) => i64::from(*u),
            Self::Duration(d) => *d,
            Self::Month(m) => i64::from(*m),
            Self::Weekday(w) => i64::from(*w),
            Self::Float(f) => {
                if f.is_nan() || *f >= 9223372036854775808.0 || *f < -9223372036854775808.0 {
                    i64::MIN
                } else {
                    *f as i64
                }
            }
            Self::Bool(b) => i64::from(*b),
            Self::String(s) => {
                let mut x = s.as_str();
                if let Some(zero) = x.rfind('0')
                    && x[zero + 1..].trim_matches('.').is_empty()
                    && let Some(point) = x[..zero].rfind('.')
                    && x[point + 1..zero].trim_matches('0').is_empty()
                {
                    x = &x[..point];
                }
                sp_gofmt::parse_int(x, 0, 64).unwrap_or(0)
            }
            _ => 0,
        }
    }

    /// Coerces value to `f64` matching LogQL `templateFloat`.
    pub fn to_f64_coerce(&self) -> f64 {
        match self {
            Self::Int(i) => *i as f64,
            Self::Uint(u) => *u as f64,
            Self::Uint8(u) => f64::from(*u),
            Self::Float(f) => *f,
            Self::Duration(d) => *d as f64,
            Self::Month(m) => f64::from(*m),
            Self::Weekday(w) => f64::from(*w),
            Self::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Self::String(s) => sp_gofmt::parse_float(s).unwrap_or(0.0),
            _ => 0.0,
        }
    }

    /// Exact Go `text/template` value comparison (`eq`/`ne`/`lt`/`le`/`gt`/`ge`).
    /// Returns `Ok(CompareOutcome)` or `Err(reason)` if incomparable types.
    pub fn go_compare(&self, other: &Value) -> Result<CompareOutcome, String> {
        let norm_signed = |v: &Value| -> Option<i64> {
            match v {
                Value::Int(i) => Some(*i),
                Value::Duration(d) => Some(*d),
                Value::Month(m) => Some(i64::from(*m)),
                Value::Weekday(w) => Some(i64::from(*w)),
                _ => None,
            }
        };
        let norm_unsigned = |v: &Value| -> Option<u64> {
            match v {
                Value::Uint(u) => Some(*u),
                Value::Uint8(u) => Some(u64::from(*u)),
                _ => None,
            }
        };

        if matches!(self, Value::Nil) || matches!(other, Value::Nil) {
            return Ok(CompareOutcome::EqOnly(
                matches!(self, Value::Nil) && matches!(other, Value::Nil),
            ));
        }

        if let Some(ai) = norm_signed(self) {
            if let Some(bi) = norm_signed(other) {
                return Ok(CompareOutcome::Ordered(ai.cmp(&bi)));
            }
            if let Some(bu) = norm_unsigned(other) {
                if ai < 0 {
                    return Ok(CompareOutcome::Ordered(Ordering::Less));
                }
                let au = ai as u64;
                return Ok(CompareOutcome::Ordered(au.cmp(&bu)));
            }
            return Err("incompatible types for comparison".to_string());
        }
        if let Some(au) = norm_unsigned(self) {
            if let Some(bi) = norm_signed(other) {
                if bi < 0 {
                    return Ok(CompareOutcome::Ordered(Ordering::Greater));
                }
                let bu = bi as u64;
                return Ok(CompareOutcome::Ordered(au.cmp(&bu)));
            }
            if let Some(bu) = norm_unsigned(other) {
                return Ok(CompareOutcome::Ordered(au.cmp(&bu)));
            }
            return Err("incompatible types for comparison".to_string());
        }

        match (self, other) {
            (Value::String(a), Value::String(b)) => Ok(CompareOutcome::Ordered(a.cmp(b))),
            (Value::Bool(a), Value::Bool(b)) => Ok(CompareOutcome::EqOnly(a == b)),
            (Value::Float(a), Value::Float(b)) => {
                if a.is_nan() || b.is_nan() {
                    Ok(CompareOutcome::UnorderedFloat)
                } else {
                    Ok(CompareOutcome::Ordered(
                        a.partial_cmp(b).unwrap_or(Ordering::Equal),
                    ))
                }
            }
            (Value::Complex(ar, ai), Value::Complex(br, bi)) => {
                Ok(CompareOutcome::EqOnly(ar == br && ai == bi))
            }
            (Value::Time(a), Value::Time(b)) => Ok(CompareOutcome::EqOnly(
                a.unix_secs == b.unix_secs && a.nsec == b.nsec && a.zone_name == b.zone_name,
            )),
            (Value::Location(a), Value::Location(b)) => Ok(CompareOutcome::EqOnly(a == b)),
            _ => Err("incompatible types for comparison".to_string()),
        }
    }
}

/// Result of Go `text/template` value comparison (`eq`/`ne`/`lt`/`le`/`gt`/`ge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareOutcome {
    /// Values have a total ordering (`int`, `uint`, finite `float64`, `string`).
    Ordered(Ordering),
    /// Both values are `float64` and at least one is `NaN`: all `<, <=, >, >=, ==` are `false`, `!=` is `true`.
    UnorderedFloat,
    /// Values support equality (`eq`/`ne`) only (`bool`, `complex128`, `time.Time`, `*time.Location`, `nil`).
    EqOnly(bool),
}
