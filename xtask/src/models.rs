//! `cargo xtask models check` and `cargo xtask models export`: the TLA+ model of the single-voter write path
//! (`models/wal/WalApplyAck.tla`, Task 0.10).
//!
//! - `check` runs TLC for every configuration of `models/wal/*.cfg` and compares the verdict with the expectation
//!   its first comment line records (`\* expect: pass` or `\* expect: violates <Invariant>`). It installs nothing:
//!   the JDK and the tools jar are looked up at the paths `docs/support/rust-toolchain.md` documents
//!   (`~/opt/jdk-<version>/bin/java`, `~/dist/tools/tla/tla2tools.jar`; `SP_TLA_JAVA` and `SP_TLA2TOOLS` name
//!   other places), the jar's sha256 must equal the pinned one and the JDK's `release` file its pinned version. The
//!   run is recorded in `target/models/result.json` (bounds, states, depth, time, the sha256 of the specification and
//!   of every configuration, the build digest), and every run leaves its full TLC output in
//!   `target/models/<config>.out.txt` (named in the record by its sha256). The phase gate (`obligations run`) uses
//!   the record only as an index: it derives each verdict again from those outputs, through [`judge`].
//! - `export <config>` turns the trace of a violating run into a schedule fixture: a versioned JSON file of the
//!   exogenous events of the counterexample (`models/schedules/<config>.json`, format in `models/README.md`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const USAGE: &str = "usage: cargo xtask models check [--only <config>,...] [--mutants] [--workers N] [--build-digest <64 lowercase hex>] [--root DIR]\n       cargo xtask models export <config> [--out PATH] [--root DIR]";
pub const SPEC: &str = "models/wal/WalApplyAck.tla";
const CONFIG_DIR: &str = "models/wal";
const SCHEDULE_DIR: &str = "models/schedules";
const RESULT_DIR: &str = "target/models";
const RESULT_FILE: &str = "target/models/result.json";
const TOOLS_DOC: &str = "docs/support/rust-toolchain.md";
const FORMAT_VERSION: i64 = 1;
/// The constants of the specification that each enable one wrong transition.
const MUTATIONS: [&str; 6] = [
    "EarlyAck",
    "ApplyBeforeSync",
    "TailAsTorn",
    "IgnoreOlderBadSlot",
    "ServeBeforeCurrentSynced",
    "RootNotSynced",
];
/// The other switches of a configuration (each TRUE or FALSE).
const SWITCHES: [&str; 4] = ["Record", "DamageFrames", "DamageSlots", "DamageRoots"];
/// The matrix of configurations `models check` and the gate require, with the expectation of each. It is pinned
/// here, not in the files: a configuration that is missing, extra or expects something else is an error, so a green
/// run cannot leave out a mutant or a witness. A `reach_*` witness expects the violation of its `Unreachable_*`
/// property: the risky step is reachable in the unmutated model.
const REQUIRED: [(&str, &str); 19] = [
    ("correct", "pass"),
    ("early_ack", "violates NoReleaseBeforeSync"),
    ("apply_before_sync", "violates ReleasedIsDurable"),
    (
        "tail_as_torn",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "tail_as_torn_slot",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "ignore_older_bad_slot",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "serve_before_current_synced",
        "violates OnlyCurrentGenerationServed",
    ),
    ("root_not_synced", "violates OnlyCurrentGenerationServed"),
    (
        "reach_release_after_live_sync",
        "reaches Unreachable_ReleaseAfterLiveSync",
    ),
    (
        "reach_release_after_recovery_proof",
        "reaches Unreachable_ReleaseAfterRecoveryProof",
    ),
    (
        "reach_replay_after_crash",
        "reaches Unreachable_ReplayAfterCrash",
    ),
    (
        "reach_recovery_truncates_tail",
        "reaches Unreachable_RecoveryTruncatesTail",
    ),
    ("reach_slot_reuse", "reaches Unreachable_SlotReuse"),
    (
        "reach_generation_switch_completes",
        "reaches Unreachable_GenerationSwitchCompletes",
    ),
    (
        "reach_recovery_on_new_generation",
        "reaches Unreachable_RecoveryOnNewGeneration",
    ),
    (
        "reach_refusal_after_damage",
        "reaches Unreachable_RefusalAfterDamage",
    ),
    (
        "reach_recovery_proof_after_failed_frontier_write",
        "reaches Unreachable_RecoveryProofAfterFailedFrontierWrite",
    ),
    (
        "reach_recovery_proof_after_failed_frontier_sync",
        "reaches Unreachable_RecoveryProofAfterFailedFrontierSync",
    ),
    (
        "reach_live_certify_then_damage",
        "reaches Unreachable_LiveCertifiedFrameDamagedIsCorrupt",
    ),
];
/// The counterexamples (of a mutant) and witnesses (of a reachable step) that are committed schedule fixtures: each
/// must exist and be current.
const REQUIRED_SCHEDULES: [&str; 3] = [
    "early_ack",
    "tail_as_torn",
    "reach_live_certify_then_damage",
];
/// What `correct` must check, and the least it must search: the invariants, the bounds that make the risky steps
/// reachable (the witnesses prove they are) and an exhaustive search of at least this many distinct states.
const CORRECT_INVARIANTS: [&str; 8] = [
    "TypeOK",
    "NoReleaseBeforeSync",
    "RecoveryProofOnlyAfterPowerLoss",
    "NoReleaseBeforeApplyCut",
    "ReleasedIsDurable",
    "RecoveryNeverDropsAProvenDurableFrame",
    "ReceiptStable",
    "OnlyCurrentGenerationServed",
];
const CORRECT_MIN_DISTINCT: u64 = 1_000_000;
/// The exogenous events of a schedule and the exact fields of each (`ev` aside).
const EVENTS: [(&str, &[&str]); 16] = [
    ("propose", &["batch"]),
    ("wal_write", &["gen", "index", "ok"]),
    ("wal_sync", &["ok"]),
    ("segment_create", &["gen", "segment"]),
    ("segment_dir_sync", &["gen", "ok", "segment"]),
    ("frontier_write", &["gen", "ok", "seq", "slot"]),
    ("frontier_sync", &["ok"]),
    ("meta_commit", &["cut", "durable", "ok"]),
    ("stage_write", &["gen"]),
    ("stage_files_sync", &["gen", "ok"]),
    ("stage_dirs_sync", &["gen", "ok"]),
    ("current_rename", &["gen", "ok"]),
    ("current_dir_sync", &["ok"]),
    ("damage", &["file", "gen", "n"]),
    ("crash", &["survive"]),
    ("reopen", &[]),
];

// ---------------------------------------------------------------------------------------------------------------
// SHA-256 (the jar and the model files are bound by digest; no dependency is added for it)

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    let (blocks, _) = message.as_chunks::<64>();
    for block in blocks {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (slot, word) in w.iter_mut().zip(words) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (slot, add) in h.iter_mut().zip(v) {
            *slot = slot.wrapping_add(add);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Values: what TLC prints for `sched` (records, sequences, sets, strings, numbers, model values) and JSON

/// A TLA+ value as far as schedules need it. A set and a sequence are both `Seq`, a model value is a `Str`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<Value>),
    Rec(Vec<(String, Value)>),
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Rec(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    fn keys(&self) -> Vec<&str> {
        match self {
            Value::Rec(fields) => fields.iter().map(|(k, _)| k.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Reader<'a> {
        Reader {
            text: text.as_bytes(),
            at: 0,
        }
    }

    fn skip(&mut self) {
        while self.at < self.text.len() && self.text[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip();
        self.text.get(self.at).copied()
    }

    fn eat(&mut self, literal: &str) -> bool {
        self.skip();
        if self.text[self.at..].starts_with(literal.as_bytes()) {
            self.at += literal.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, literal: &str) -> Result<(), String> {
        if self.eat(literal) {
            Ok(())
        } else {
            Err(self.error(&format!("expected `{literal}`")))
        }
    }

    fn error(&self, what: &str) -> String {
        let end = (self.at + 24).min(self.text.len());
        format!(
            "{what} at byte {} (`{}`)",
            self.at,
            String::from_utf8_lossy(&self.text[self.at.min(end)..end])
        )
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.peek().is_some() {
            Err(self.error("trailing text"))
        } else {
            Ok(())
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect("\"")?;
        let mut bytes = Vec::new();
        loop {
            let Some(&c) = self.text.get(self.at) else {
                return Err(self.error("unterminated string"));
            };
            self.at += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.text.get(self.at) else {
                        return Err(self.error("unterminated escape"));
                    };
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => bytes.push(e),
                        b'n' => bytes.push(b'\n'),
                        b't' => bytes.push(b'\t'),
                        b'r' => bytes.push(b'\r'),
                        b'b' => bytes.push(8),
                        b'f' => bytes.push(12),
                        b'u' => {
                            let hex = self
                                .text
                                .get(self.at..self.at + 4)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32)
                                .ok_or_else(|| self.error("bad \\u escape"))?;
                            self.at += 4;
                            let mut buf = [0u8; 4];
                            bytes.extend_from_slice(hex.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.error("unknown escape")),
                    }
                }
                _ => bytes.push(c),
            }
        }
        String::from_utf8(bytes).map_err(|_| "string is not UTF-8".to_owned())
    }

    fn int(&mut self) -> Result<i64, String> {
        self.skip();
        let start = self.at;
        if self.text.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        while self.text.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        std::str::from_utf8(&self.text[start..self.at])
            .ok()
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| self.error("expected a number"))
    }

    fn ident(&mut self) -> Result<String, String> {
        self.skip();
        let start = self.at;
        while self
            .text
            .get(self.at)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            self.at += 1;
        }
        if start == self.at {
            return Err(self.error("expected a name"));
        }
        Ok(String::from_utf8_lossy(&self.text[start..self.at]).into_owned())
    }

    fn list(
        &mut self,
        close: &str,
        item: fn(&mut Reader<'a>) -> Result<Value, String>,
    ) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        if self.eat(close) {
            return Ok(out);
        }
        loop {
            out.push(item(self)?);
            if !self.eat(",") {
                self.expect(close)?;
                return Ok(out);
            }
        }
    }

    fn tla(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some(b'<') => {
                self.expect("<<")?;
                self.list(">>", Reader::tla).map(Value::Seq)
            }
            Some(b'{') => {
                self.expect("{")?;
                self.list("}", Reader::tla).map(Value::Seq)
            }
            Some(b'[') => {
                self.expect("[")?;
                let mut fields = Vec::new();
                loop {
                    let key = self.ident()?;
                    self.expect("|->")?;
                    fields.push((key, self.tla()?));
                    if !self.eat(",") {
                        self.expect("]")?;
                        return Ok(Value::Rec(fields));
                    }
                }
            }
            Some(b'"') => self.string().map(Value::Str),
            Some(c) if c.is_ascii_digit() || c == b'-' => self.int().map(Value::Int),
            Some(c) if c.is_ascii_alphabetic() || c == b'_' => Ok(match self.ident()?.as_str() {
                "TRUE" => Value::Bool(true),
                "FALSE" => Value::Bool(false),
                name => Value::Str(name.to_owned()),
            }),
            _ => Err(self.error("unsupported TLA+ value")),
        }
    }

    fn json(&mut self) -> Result<Value, String> {
        match self.peek() {
            Some(b'{') => {
                self.expect("{")?;
                let mut fields = Vec::new();
                if self.eat("}") {
                    return Ok(Value::Rec(fields));
                }
                loop {
                    let key = self.string()?;
                    self.expect(":")?;
                    fields.push((key, self.json()?));
                    if !self.eat(",") {
                        self.expect("}")?;
                        return Ok(Value::Rec(fields));
                    }
                }
            }
            Some(b'[') => {
                self.expect("[")?;
                self.list("]", Reader::json).map(Value::Seq)
            }
            Some(b'"') => self.string().map(Value::Str),
            Some(b't') => self.expect("true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect("false").map(|()| Value::Bool(false)),
            Some(c) if c.is_ascii_digit() || c == b'-' => self.int().map(Value::Int),
            _ => Err(self.error("unsupported JSON value")),
        }
    }
}

/// A value as TLC prints it.
pub fn parse_tla(text: &str) -> Result<Value, String> {
    let mut reader = Reader::new(text);
    let value = reader.tla()?;
    reader.finish()?;
    Ok(value)
}

/// A JSON document (integers only, no `null`).
pub fn parse_json(text: &str) -> Result<Value, String> {
    let mut reader = Reader::new(text);
    let value = reader.json()?;
    reader.finish()?;
    Ok(value)
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One-line JSON.
pub fn emit(value: &Value) -> String {
    match value {
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Str(s) => json_string(s),
        Value::Seq(items) => format!(
            "[{}]",
            items.iter().map(emit).collect::<Vec<_>>().join(", ")
        ),
        Value::Rec(fields) => format!(
            "{{{}}}",
            fields
                .iter()
                .map(|(k, v)| format!("{}: {}", json_string(k), emit(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn scalar(value: &Value) -> bool {
    !matches!(value, Value::Seq(_) | Value::Rec(_))
}

/// JSON with one member per line (a sequence of scalars stays on one line).
fn pretty(value: &Value, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth + 1);
    let close = "  ".repeat(depth);
    match value {
        Value::Seq(items) if items.iter().all(scalar) => out.push_str(&emit(value)),
        Value::Seq(items) => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&pad);
                pretty(item, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            out.push_str(&close);
            out.push(']');
        }
        Value::Rec(fields) if fields.is_empty() => out.push_str("{}"),
        Value::Rec(fields) => {
            out.push_str("{\n");
            for (i, (key, item)) in fields.iter().enumerate() {
                out.push_str(&format!("{pad}{}: ", json_string(key)));
                pretty(item, depth + 1, out);
                out.push_str(if i + 1 < fields.len() { ",\n" } else { "\n" });
            }
            out.push_str(&close);
            out.push('}');
        }
        _ => out.push_str(&emit(value)),
    }
}

/// Records with `ev` first and every other field in name order, at every depth: a schedule file is stable.
fn normalize(value: &Value) -> Value {
    match value {
        Value::Seq(items) => Value::Seq(items.iter().map(normalize).collect()),
        Value::Rec(fields) => {
            let mut sorted: Vec<(String, Value)> = fields
                .iter()
                .map(|(k, v)| (k.clone(), normalize(v)))
                .collect();
            sorted.sort_by(|(a, _), (b, _)| (a != "ev", a).cmp(&(b != "ev", b)));
            Value::Rec(sorted)
        }
        other => other.clone(),
    }
}

fn rec(fields: Vec<(&str, Value)>) -> Value {
    Value::Rec(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn text(s: &str) -> Value {
    Value::Str(s.to_owned())
}

fn count(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------------------------------------------
// Configurations

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    Pass,
    Violates(String),
    Reaches(String),
}

impl Expect {
    fn describe(&self) -> String {
        match self {
            Expect::Pass => "pass".to_owned(),
            Expect::Violates(inv) => format!("violates {inv}"),
            Expect::Reaches(prop) => format!("reaches {prop}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub name: String,
    pub expect: Expect,
    pub invariants: Vec<String>,
    pub properties: Vec<String>,
    /// The single-line directives (`SPECIFICATION Spec`, `CHECK_DEADLOCK FALSE`, `SYMMETRY ...`).
    pub directives: Vec<(String, String)>,
    pub constants: Vec<(String, String)>,
}

impl Config {
    fn constant(&self, name: &str) -> Option<&str> {
        self.constants
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn on(&self, name: &str) -> bool {
        self.constant(name) == Some("TRUE")
    }
}

/// The words TLC's configuration lexer takes as keywords. Everything else in a file must be an argument of one.
const CFG_KEYWORDS: [&str; 19] = [
    "INIT",
    "NEXT",
    "SPECIFICATION",
    "INVARIANT",
    "INVARIANTS",
    "PROPERTY",
    "PROPERTIES",
    "CONSTANT",
    "CONSTANTS",
    "CONSTRAINT",
    "CONSTRAINTS",
    "ACTION_CONSTRAINT",
    "ACTION_CONSTRAINTS",
    "SYMMETRY",
    "VIEW",
    "ALIAS",
    "TERMINAL",
    "POSTCONDITION",
    "CHECK_DEADLOCK",
];

/// A configuration without its comments (`\* ...` to the end of the line, `(* ... *)`), as whitespace-separated
/// words with `{`, `}`, `,` and `=` as words of their own: the tokens TLC reads, whatever the layout.
fn cfg_tokens(source: &str) -> Vec<String> {
    let mut clean = String::new();
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some('*')) => {
                for rest in chars.by_ref() {
                    if rest == '\n' {
                        clean.push('\n');
                        break;
                    }
                }
            }
            ('(', Some('*')) => {
                chars.next();
                let mut previous = ' ';
                for rest in chars.by_ref() {
                    if previous == '*' && rest == ')' {
                        break;
                    }
                    previous = rest;
                }
                clean.push(' ');
            }
            _ => clean.push(c),
        }
    }
    let mut tokens = Vec::new();
    let mut word = String::new();
    for c in clean.chars() {
        if c.is_whitespace() || matches!(c, '{' | '}' | ',' | '=') {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            if !c.is_whitespace() {
                tokens.push(c.to_string());
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

fn is_cfg_word(token: &str) -> bool {
    !CFG_KEYWORDS.contains(&token) && !matches!(token, "{" | "}" | "," | "=")
}

/// A constant's value: a word or a set of words (`{a, b}`), as written canonically (`{a, b}`).
fn cfg_value(tokens: &[String], at: &mut usize, name: &str) -> Result<String, String> {
    let token = tokens
        .get(*at)
        .ok_or_else(|| format!("constant {name} has no value"))?;
    *at += 1;
    if token != "{" {
        return if is_cfg_word(token) {
            Ok(token.clone())
        } else {
            Err(format!("constant {name}: `{token}` is not a value"))
        };
    }
    let mut items: Vec<&str> = Vec::new();
    loop {
        let token = tokens
            .get(*at)
            .ok_or_else(|| format!("constant {name}: a set is not closed"))?;
        *at += 1;
        match token.as_str() {
            "}" => break,
            "," if !items.is_empty() => {}
            t if is_cfg_word(t) => items.push(t),
            t => return Err(format!("constant {name}: `{t}` does not belong in a set")),
        }
    }
    Ok(format!("{{{}}}", items.join(", ")))
}

/// Parses a configuration by TLC's grammar: keywords with their arguments, in any layout. The word list of
/// `INVARIANTS` and `PROPERTY`, the `Name = Value` pairs of `CONSTANTS`, and the arguments of every other keyword are
/// read as tokens, so an indented keyword, a keyword on the line of another or one inside a list is a keyword and is
/// seen (and refused by `validate_config`); a word that is not an argument of a keyword is an error.
pub fn parse_config(name: &str, source: &str) -> Result<Config, String> {
    let at = format!("{CONFIG_DIR}/{name}.cfg");
    let mut expect = None;
    for line in source.lines() {
        if let Some(rest) = line.trim().strip_prefix("\\* expect:") {
            let words: Vec<&str> = rest.split_whitespace().collect();
            let parsed = match words.as_slice() {
                ["pass"] => Expect::Pass,
                ["violates", inv] => Expect::Violates((*inv).to_owned()),
                ["reaches", prop] => Expect::Reaches((*prop).to_owned()),
                _ => {
                    return Err(format!(
                        "{at}: `\\* expect:` is `pass`, `violates <Invariant>` or `reaches <Property>`"
                    ));
                }
            };
            if expect.replace(parsed).is_some() {
                return Err(format!("{at}: two `\\* expect:` lines"));
            }
        }
    }
    let expect = expect.ok_or_else(|| {
        format!(
            "{at}: no `\\* expect:` line (`pass`, `violates <Invariant>` or `reaches <Property>`)"
        )
    })?;

    let tokens = cfg_tokens(source);
    let (mut invariants, mut properties) = (Vec::new(), Vec::new());
    let (mut directives, mut constants) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < tokens.len() {
        let key = tokens[i].as_str();
        if !CFG_KEYWORDS.contains(&key) {
            return Err(format!(
                "{at}: `{key}` is not a configuration keyword and not an argument of one"
            ));
        }
        i += 1;
        match key {
            "CONSTANT" | "CONSTANTS" => {
                while i < tokens.len() && !CFG_KEYWORDS.contains(&tokens[i].as_str()) {
                    let constant = tokens[i].clone();
                    if !is_cfg_word(&constant) || tokens.get(i + 1).map(String::as_str) != Some("=")
                    {
                        return Err(format!(
                            "{at}: a constant is `Name = Value` (replacements with `<-` are not allowed), got `{constant}`"
                        ));
                    }
                    i += 2;
                    let value =
                        cfg_value(&tokens, &mut i, &constant).map_err(|e| format!("{at}: {e}"))?;
                    constants.push((constant, value));
                }
            }
            _ => {
                let mut args = Vec::new();
                while i < tokens.len() && !CFG_KEYWORDS.contains(&tokens[i].as_str()) {
                    if !is_cfg_word(&tokens[i]) {
                        return Err(format!("{at}: `{}` does not belong after {key}", tokens[i]));
                    }
                    args.push(tokens[i].clone());
                    i += 1;
                }
                match key {
                    "INVARIANT" | "INVARIANTS" => invariants.extend(args),
                    "PROPERTY" | "PROPERTIES" => properties.extend(args),
                    _ => directives.push((key.to_owned(), args.join(" "))),
                }
            }
        }
    }
    Ok(Config {
        name: name.to_owned(),
        expect,
        invariants,
        properties,
        directives,
        constants,
    })
}

/// The definitions the specification has (a line `Name ==` at column 0).
fn defined(spec: &str, name: &str) -> bool {
    spec.lines().any(|l| {
        l.strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with("=="))
    })
}

/// What `correct` must keep: the bounds that make the risky steps reachable and every pinned invariant.
fn check_correct(config: &Config, at: &str) -> Result<(), String> {
    let at_least =
        |name: &str, least: i64| match config.constant(name).and_then(|v| v.parse::<i64>().ok()) {
            Some(v) if v >= least => Ok(()),
            _ => Err(format!("{at}: {name} must be at least {least}")),
        };
    for (name, least) in [
        ("MaxIdx", 3),
        ("MaxCrashes", 2),
        ("MaxFails", 1),
        ("MaxDamage", 1),
        ("MaxSwitches", 1),
    ] {
        at_least(name, least)?;
    }
    if config.constant("SegSize") != Some("1") {
        return Err(format!("{at}: SegSize must be 1 (every frame rotates)"));
    }
    let batches = config
        .constant("Batches")
        .map_or(0, |b| b.split(',').count());
    if batches < 3 {
        return Err(format!("{at}: Batches must name at least 3 batches"));
    }
    for name in ["DamageFrames", "DamageSlots", "DamageRoots"] {
        if !config.on(name) {
            return Err(format!("{at}: {name} must be TRUE"));
        }
    }
    for inv in CORRECT_INVARIANTS {
        if !config.invariants.iter().any(|i| i == inv) {
            return Err(format!("{at}: `correct` must check invariant {inv}"));
        }
    }
    Ok(())
}

/// A configuration is coherent: the graph is the specification's (`SPECIFICATION Spec` and nothing that cuts or
/// reshapes it), it lists defined invariants or properties, switches are TRUE or FALSE, `correct`-style
/// configurations enable no mutation, a mutant enables exactly one, records the schedule and lists only the invariant
/// it must violate, and a witness enables none and lists only the property it expects to be violated.
pub fn validate_config(config: &Config, spec: &str) -> Result<(), String> {
    let at = format!("{CONFIG_DIR}/{}.cfg", config.name);
    for (key, value) in &config.directives {
        match (key.as_str(), value.as_str()) {
            ("SPECIFICATION", "Spec") | ("CHECK_DEADLOCK", "FALSE") => {}
            ("SYMMETRY", "BatchSymmetry") if config.name == "correct" => {}
            _ => {
                return Err(format!(
                    "{at}: directive `{key} {value}` is not allowed: a configuration selects `SPECIFICATION Spec` and no constraint, view, init or next of its own"
                ));
            }
        }
    }
    if !config
        .directives
        .iter()
        .any(|(k, v)| k == "SPECIFICATION" && v == "Spec")
    {
        return Err(format!("{at}: no `SPECIFICATION Spec`"));
    }
    for name in config.invariants.iter().chain(&config.properties) {
        if !defined(spec, name) {
            return Err(format!("{at}: {name} is not defined in {SPEC}"));
        }
    }
    for switch in MUTATIONS.iter().chain(&SWITCHES) {
        match config.constant(switch) {
            Some("TRUE" | "FALSE") => {}
            _ => return Err(format!("{at}: constant {switch} must be TRUE or FALSE")),
        }
    }
    let enabled = MUTATIONS.iter().filter(|m| config.on(m)).count();
    let record = config.on("Record");
    match &config.expect {
        Expect::Pass => {
            if config.invariants.is_empty() || !config.properties.is_empty() {
                return Err(format!(
                    "{at}: a configuration that must pass lists invariants only"
                ));
            }
            if enabled != 0 || record {
                return Err(format!(
                    "{at}: a configuration that must pass enables no mutation and does not record the schedule"
                ));
            }
            if config.name == "correct" {
                check_correct(config, &at)?;
            }
            Ok(())
        }
        Expect::Violates(inv) => {
            if enabled != 1 || !record {
                Err(format!(
                    "{at}: a mutant configuration enables exactly one mutation and records the schedule"
                ))
            } else if config.invariants != [inv.clone()] || !config.properties.is_empty() {
                Err(format!(
                    "{at}: a mutant lists only the invariant it must violate ({inv})"
                ))
            } else {
                Ok(())
            }
        }
        Expect::Reaches(prop) => {
            if enabled != 0 {
                Err(format!("{at}: a witness enables no mutation"))
            } else if !config.invariants.is_empty() || config.properties != [prop.clone()] {
                Err(format!(
                    "{at}: a witness lists only the property it expects to be violated ({prop})"
                ))
            } else if !prop.starts_with("Unreachable_") {
                Err(format!(
                    "{at}: a witness property is named `Unreachable_...`"
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn read(root: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(root.join(file)).map_err(|e| format!("cannot read {file}: {e}"))
}

/// Every configuration of `models/wal`, validated, in name order. The set must be exactly the pinned matrix.
fn load_configs(root: &Path, spec: &str) -> Result<Vec<Config>, String> {
    let dir = root.join(CONFIG_DIR);
    let entries = fs::read_dir(&dir).map_err(|e| format!("cannot read {CONFIG_DIR}: {e}"))?;
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter_map(|n| n.strip_suffix(".cfg").map(str::to_owned))
        .collect();
    names.sort();
    let mut configs = Vec::new();
    for name in names {
        let source = read(root, &format!("{CONFIG_DIR}/{name}.cfg"))?;
        let config = parse_config(&name, &source)?;
        validate_config(&config, spec)?;
        configs.push(config);
    }
    for (name, want) in REQUIRED {
        match configs.iter().find(|c| c.name == name) {
            None => {
                return Err(format!(
                    "required configuration {CONFIG_DIR}/{name}.cfg is missing"
                ));
            }
            Some(c) if c.expect.describe() != want => {
                return Err(format!(
                    "{CONFIG_DIR}/{name}.cfg must expect `{want}`, it expects `{}`",
                    c.expect.describe()
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(extra) = configs
        .iter()
        .find(|c| !REQUIRED.iter().any(|(name, _)| *name == c.name))
    {
        return Err(format!(
            "{CONFIG_DIR}/{}.cfg is not in the matrix pinned in xtask/src/models.rs (add it there with its expectation)",
            extra.name
        ));
    }
    Ok(configs)
}

// ---------------------------------------------------------------------------------------------------------------
// The tools: documented paths, pinned digests; nothing is installed

#[derive(Debug)]
pub struct Tools {
    pub java: PathBuf,
    pub jar: PathBuf,
    pub jar_sha256: String,
    pub java_version: String,
}

struct Pinned {
    jdk_dir: String,
    jdk_version: String,
    jar_sha256: String,
}

fn pinned(doc: &str) -> Result<Pinned, String> {
    let row = |prefix: &str| -> Result<Vec<String>, String> {
        doc.lines()
            .find(|l| l.starts_with(prefix))
            .map(|l| l.split('|').map(|c| c.trim().to_owned()).collect())
            .ok_or_else(|| format!("{TOOLS_DOC} has no `{prefix}` row"))
    };
    let jdk = row("| Java runtime")?;
    let build = jdk
        .get(2)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{TOOLS_DOC}: the Java runtime row has no version"))?;
    let jar = row("| TLA+ tools jar")?;
    let sha = jar
        .get(4)
        .and_then(|c| c.split('`').nth(1))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{TOOLS_DOC}: the TLA+ tools jar row has no sha256"))?;
    Ok(Pinned {
        jdk_dir: format!("jdk-{build}"),
        jdk_version: build.split('+').next().unwrap_or(build).to_owned(),
        jar_sha256: sha.to_owned(),
    })
}

/// Finds the JDK and the jar at the documented places (`home` is `$HOME`; `java` and `jar` override them) and
/// verifies them against the pins of `doc`. Installs nothing.
pub fn locate(
    doc: &str,
    home: Option<&Path>,
    java: Option<PathBuf>,
    jar: Option<PathBuf>,
) -> Result<Tools, String> {
    let pin = pinned(doc)?;
    let jar = jar
        .or_else(|| home.map(|h| h.join("dist/tools/tla/tla2tools.jar")))
        .ok_or("HOME is not set and SP_TLA2TOOLS names no jar")?;
    let java = java
        .or_else(|| home.map(|h| h.join("opt").join(&pin.jdk_dir).join("bin/java")))
        .ok_or("HOME is not set and SP_TLA_JAVA names no java")?;
    if !jar.is_file() {
        return Err(format!(
            "the TLA+ tools jar is not at {} (install it as {TOOLS_DOC} describes; `models check` installs nothing)",
            jar.display()
        ));
    }
    if !java.is_file() {
        return Err(format!(
            "the JDK is not at {} (install it as {TOOLS_DOC} describes; `models check` installs nothing)",
            java.display()
        ));
    }
    let bytes = fs::read(&jar).map_err(|e| format!("cannot read {}: {e}", jar.display()))?;
    let jar_sha256 = sha256_hex(&bytes);
    if jar_sha256 != pin.jar_sha256 {
        return Err(format!(
            "{} has sha256 {jar_sha256}, {TOOLS_DOC} pins {}",
            jar.display(),
            pin.jar_sha256
        ));
    }
    let release = java
        .parent()
        .and_then(Path::parent)
        .map(|jdk| jdk.join("release"))
        .ok_or_else(|| format!("{} is not <jdk>/bin/java", java.display()))?;
    let release_text = fs::read_to_string(&release)
        .map_err(|e| format!("cannot read {}: {e}", release.display()))?;
    let version = release_text
        .lines()
        .find_map(|l| l.strip_prefix("JAVA_VERSION="))
        .map(|v| v.trim_matches('"').to_owned())
        .ok_or_else(|| format!("{} has no JAVA_VERSION", release.display()))?;
    if version != pin.jdk_version {
        return Err(format!(
            "{} is Java {version}, {TOOLS_DOC} pins {}",
            java.display(),
            pin.jdk_version
        ));
    }
    Ok(Tools {
        java,
        jar,
        jar_sha256,
        java_version: version,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// TLC

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// An invariant or an action property is violated.
    Violation(String),
    Failed(String),
}

#[derive(Debug)]
pub struct Tlc {
    pub verdict: Verdict,
    pub generated: u64,
    pub distinct: u64,
    pub depth: u64,
}

fn stats(line: &str) -> Option<(u64, u64)> {
    let (generated, rest) = line.split_once(" states generated, ")?;
    let (distinct, _) = rest.split_once(" distinct states found")?;
    Some((generated.parse().ok()?, distinct.parse().ok()?))
}

/// The verdict and the figures of a TLC run, from its output. Any error line other than the violation of the
/// invariant or property and its trace header makes the run `Failed`, whatever else the output says.
pub fn parse_tlc(output: &str) -> Tlc {
    let (mut pass, mut violated, mut error) = (false, None, None);
    let (mut generated, mut distinct, mut depth) = (0, 0, 0);
    for line in output.lines() {
        let line = line.trim_end();
        if line == "Model checking completed. No error has been found." {
            pass = true;
        } else if let Some(name) = line
            .strip_prefix("Error: Invariant ")
            .or_else(|| line.strip_prefix("Error: Action property "))
            .and_then(|r| r.strip_suffix(" is violated."))
        {
            violated.get_or_insert_with(|| name.to_owned());
        } else if line.starts_with("Error:")
            && line != "Error: The behavior up to this point is:"
            && error.is_none()
        {
            error = Some(line.to_owned());
        } else if let Some((g, d)) = stats(line) {
            (generated, distinct) = (g, d);
        } else if let Some(n) = line
            .strip_prefix("The depth of the complete state graph search is ")
            .and_then(|r| r.strip_suffix('.'))
        {
            depth = n.parse().unwrap_or(0);
        }
    }
    let verdict = if let Some(why) = error {
        Verdict::Failed(why)
    } else if let Some(name) = violated {
        Verdict::Violation(name)
    } else if pass {
        Verdict::Pass
    } else {
        let lines: Vec<&str> = output.lines().collect();
        Verdict::Failed(format!(
            "no verdict: {}",
            lines[lines.len().saturating_sub(3)..].join(" | ")
        ))
    };
    Tlc {
        verdict,
        generated,
        distinct,
        depth,
    }
}

struct Run {
    output: String,
    millis: u64,
    /// The exit status of the TLC process (`None` when a signal ended it).
    code: Option<i32>,
}

fn run_tlc(tools: &Tools, root: &Path, config: &Config, workers: &str) -> Result<Run, String> {
    let dir = root.join(CONFIG_DIR);
    let metadir = root.join(RESULT_DIR).join("states").join(&config.name);
    let _ = fs::remove_dir_all(&metadir);
    fs::create_dir_all(&metadir)
        .map_err(|e| format!("cannot create {}: {e}", metadir.display()))?;
    let spec_name = Path::new(SPEC)
        .file_name()
        .ok_or("the specification has no file name")?;
    let started = Instant::now();
    let output = Command::new(&tools.java)
        .current_dir(&dir)
        .arg("-XX:+UseParallelGC")
        .arg("-cp")
        .arg(&tools.jar)
        .arg("tlc2.TLC")
        .arg("-config")
        .arg(dir.join(format!("{}.cfg", config.name)))
        .arg("-metadir")
        .arg(&metadir)
        .args(["-workers", workers])
        .arg(spec_name)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", tools.java.display()))?;
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let _ = fs::remove_dir_all(&metadir);
    Ok(Run {
        output: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        millis,
        code: output.status.code(),
    })
}

/// Whether a TLC run is what the configuration expects. A pass needs exit status 0, the terminal statistics of an
/// exhaustive search (and, for `correct`, at least `CORRECT_MIN_DISTINCT` states); a violation needs TLC's violation
/// status (12 for an invariant, 13 for a property), a counterexample of at least two states and, where the
/// schedule is recorded, a `sched` that reads back.
fn judge_run(config: &Config, run: &Run, tlc: &Tlc) -> Result<(), String> {
    let reported = match &tlc.verdict {
        Verdict::Pass => "no violation".to_owned(),
        Verdict::Violation(name) => format!("a violation of {name}"),
        Verdict::Failed(why) => why.clone(),
    };
    match (&config.expect, &tlc.verdict) {
        (Expect::Pass, Verdict::Pass) => {
            if run.code != Some(0) {
                return Err(format!(
                    "TLC exited with {:?} after reporting a pass",
                    run.code
                ));
            }
            if tlc.generated == 0 || tlc.distinct == 0 || tlc.depth == 0 {
                return Err(
                    "TLC printed no terminal statistics: not an exhaustive search".to_owned(),
                );
            }
            if config.name == "correct" && tlc.distinct < CORRECT_MIN_DISTINCT {
                return Err(format!(
                    "`correct` searched {} distinct states, fewer than the {CORRECT_MIN_DISTINCT} that make the search meaningful",
                    tlc.distinct
                ));
            }
            Ok(())
        }
        (Expect::Violates(want) | Expect::Reaches(want), Verdict::Violation(got))
            if want == got =>
        {
            if !matches!(run.code, Some(12 | 13)) {
                return Err(format!(
                    "TLC exited with {:?} after reporting a violation (12 or 13 expected)",
                    run.code
                ));
            }
            if !run.output.lines().any(|l| l.starts_with("State 2:")) {
                return Err("the counterexample has no step: TLC printed no trace".to_owned());
            }
            if config.on("Record") {
                last_sched(&run.output)?;
            }
            Ok(())
        }
        _ => Err(format!(
            "expected {}, TLC reported {reported}",
            config.expect.describe()
        )),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// check

struct CheckArgs {
    only: Option<Vec<String>>,
    mutants: bool,
    workers: Option<String>,
    digest: Option<String>,
}

fn check_args(args: &[String]) -> Result<CheckArgs, String> {
    let mut parsed = CheckArgs {
        only: None,
        mutants: false,
        workers: None,
        digest: std::env::var("SP_BUILD_DIGEST")
            .ok()
            .filter(|d| !d.is_empty()),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |what: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{what} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--only" => {
                let names = value("--only")?;
                parsed.only = Some(names.split(',').map(str::to_owned).collect());
            }
            "--mutants" => parsed.mutants = true,
            "--workers" => parsed.workers = Some(value("--workers")?),
            "--build-digest" => parsed.digest = Some(value("--build-digest")?),
            _ => return Err(USAGE.to_owned()),
        }
    }
    if let Some(d) = &parsed.digest
        && (d.len() != 64
            || !d
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err(format!(
            "the build digest must be the source digest: 64 lowercase hex digits, got `{d}`"
        ));
    }
    Ok(parsed)
}

fn check(root: &Path, args: &[String]) -> Result<String, String> {
    let args = check_args(args)?;
    let doc = read(root, TOOLS_DOC)?;
    let spec = read(root, SPEC)?;
    let all = load_configs(root, &spec)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let tools = locate(
        &doc,
        home.as_deref(),
        std::env::var_os("SP_TLA_JAVA").map(PathBuf::from),
        std::env::var_os("SP_TLA2TOOLS").map(PathBuf::from),
    )?;
    if let Some(only) = &args.only {
        for name in only {
            if !all.iter().any(|c| &c.name == name) {
                return Err(format!("no configuration {name} in {CONFIG_DIR}"));
            }
        }
    }
    let selected: Vec<&Config> = all
        .iter()
        .filter(|c| {
            args.only.as_ref().is_none_or(|o| o.contains(&c.name))
                && (!args.mutants || c.expect != Expect::Pass)
        })
        .collect();
    if selected.is_empty() {
        return Err("no configuration selected".to_owned());
    }
    let out_dir = root.join(RESULT_DIR);
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("cannot create {}: {e}", out_dir.display()))?;

    let mut records = Vec::new();
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    for config in selected {
        // The shortest counterexample of a breadth-first search is only the same trace run to run with one worker
        // (several workers return any of the equally short ones), and the committed schedules are compared with it:
        // a mutant or a witness always runs with one worker, whatever `--workers` says. Only `correct` (a pass,
        // nothing to compare) uses the workers asked for, `auto` by default.
        let workers = if config.expect == Expect::Pass {
            args.workers.clone().unwrap_or_else(|| "auto".to_owned())
        } else {
            "1".to_owned()
        };
        let run = run_tlc(&tools, root, config, &workers)?;
        let tlc = parse_tlc(&run.output);
        let out_path = out_dir.join(format!("{}.out.txt", config.name));
        fs::write(&out_path, &run.output)
            .map_err(|e| format!("cannot write {}: {e}", out_path.display()))?;
        let (outcome, violated) = match &tlc.verdict {
            Verdict::Pass => ("pass".to_owned(), None),
            Verdict::Violation(inv) => ("violation".to_owned(), Some(inv.clone())),
            Verdict::Failed(why) => (format!("error: {why}"), None),
        };
        let verdict_ok = judge_run(config, &run, &tlc);
        let mut ok = verdict_ok.is_ok();
        if let Err(why) = verdict_ok {
            failures.push(format!("{}: {why}", config.name));
        }
        // The committed schedule of a mutant must be the one this run's counterexample exports; the required ones
        // must exist.
        let required = REQUIRED_SCHEDULES.contains(&config.name.as_str());
        let schedule_file = root
            .join(SCHEDULE_DIR)
            .join(format!("{}.json", config.name));
        let schedule = if !ok {
            "none"
        } else {
            match fs::read_to_string(&schedule_file) {
                Ok(committed) => {
                    if schedule_from_trace(config, &run.output)
                        .is_ok_and(|fresh| fresh == committed)
                    {
                        "current"
                    } else {
                        failures.push(format!(
                            "{}: {SCHEDULE_DIR}/{}.json is not the schedule of this counterexample (run `cargo xtask models export {}`)",
                            config.name, config.name, config.name
                        ));
                        "stale"
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => "none",
                Err(e) => {
                    failures.push(format!(
                        "{}: the required schedule {SCHEDULE_DIR}/{}.json cannot be read: {e}",
                        config.name, config.name
                    ));
                    "missing"
                }
            }
        };
        if matches!(schedule, "stale" | "missing") {
            ok = false;
        }
        lines.push(format!(
            "{:<28} {:<48} {:>12} states generated {:>11} distinct, depth {:>3}, {:>7.1} s, workers {workers}{}",
            config.name,
            config.expect.describe(),
            tlc.generated,
            tlc.distinct,
            tlc.depth,
            run.millis as f64 / 1000.0,
            if ok { "" } else { "  MISMATCH" }
        ));
        records.push(rec(vec![
            ("name", text(&config.name)),
            (
                "cfg_sha256",
                Value::Str(sha256_hex(
                    read(root, &format!("{CONFIG_DIR}/{}.cfg", config.name))?.as_bytes(),
                )),
            ),
            (
                "output_sha256",
                Value::Str(sha256_hex(run.output.as_bytes())),
            ),
            ("expect", text(&config.expect.describe())),
            (
                "invariants",
                Value::Seq(config.invariants.iter().map(|i| text(i)).collect()),
            ),
            (
                "constants",
                Value::Rec(
                    config
                        .constants
                        .iter()
                        .map(|(k, v)| (k.clone(), text(v)))
                        .collect(),
                ),
            ),
            ("outcome", text(&outcome)),
            ("violated", violated.map_or_else(|| text(""), Value::Str)),
            ("exit_code", Value::Int(run.code.map_or(-1, i64::from))),
            ("states_generated", count(tlc.generated)),
            ("distinct_states", count(tlc.distinct)),
            ("depth", count(tlc.depth)),
            ("millis", count(run.millis)),
            ("workers", text(&workers)),
            ("schedule", text(schedule)),
            ("ok", Value::Bool(ok)),
        ]));
    }

    let complete = records.len() == all.len();
    let result = rec(vec![
        ("version", Value::Int(FORMAT_VERSION)),
        ("complete", Value::Bool(complete)),
        ("ok", Value::Bool(failures.is_empty())),
        (
            "build_digest",
            args.digest.as_deref().map_or_else(|| text(""), text),
        ),
        ("spec", text(SPEC)),
        ("spec_sha256", Value::Str(sha256_hex(spec.as_bytes()))),
        ("tla2tools_sha256", Value::Str(tools.jar_sha256.clone())),
        ("java_version", Value::Str(tools.java_version.clone())),
        ("configs", Value::Seq(records)),
    ]);
    let mut json = String::new();
    pretty(&result, 0, &mut json);
    json.push('\n');
    let path = root.join(RESULT_FILE);
    fs::write(&path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))?;

    let mut report = lines.join("\n");
    report.push_str(&format!("\nresults in {RESULT_FILE}"));
    if !complete {
        report.push_str(" (partial run: the phase gate refuses it)");
    }
    if failures.is_empty() {
        Ok(format!("ok\n{report}"))
    } else {
        Err(format!("{}\n{report}", failures.join("\n")))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Schedules

/// A schedule fixture (`models/schedules/<name>.json`) read back and checked.
#[derive(Debug)]
pub struct Schedule {
    pub name: String,
    /// The invariant a mutant violates, or the property a witness reaches.
    pub violates: String,
    pub reaches: bool,
    pub events: Vec<Value>,
}

fn flag(event: &Value, key: &str) -> bool {
    matches!(event.get(key), Some(Value::Bool(_)))
}

fn number(event: &Value, key: &str) -> bool {
    matches!(event.get(key), Some(Value::Int(n)) if *n >= 0)
}

fn word(event: &Value, key: &str) -> bool {
    matches!(event.get(key), Some(Value::Str(s)) if !s.is_empty())
}

/// A survivor of a crash: the sector (its file kind, generation and number), the version it keeps (typed by the
/// file kind) and whether that is the synced one.
fn survivor_ok(survivor: &Value) -> bool {
    let Some(sector) = survivor.get("sector") else {
        return false;
    };
    survivor.keys().len() == 3
        && matches!(
            survivor.get("kept").and_then(Value::as_str),
            Some("synced" | "unsynced")
        )
        && sector.keys().len() == 3
        && number(sector, "gen")
        && number(sector, "n")
        && match (
            sector.get("file").and_then(Value::as_str),
            survivor.get("version"),
        ) {
            (Some("wal"), Some(Value::Str(_)))
            | (Some("frontier" | "root"), Some(Value::Rec(_) | Value::Str(_)))
            | (Some("sealed"), Some(Value::Seq(_) | Value::Str(_)))
            | (Some("current"), Some(Value::Int(_))) => true,
            (Some("segment" | "generation"), Some(Value::Str(v))) => {
                v == "present" || v == "absent"
            }
            _ => false,
        }
}

fn check_event(event: &Value, at: &str) -> Result<(), String> {
    let kind = event
        .get("ev")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{at}: an event has no `ev`"))?;
    let (_, fields) = EVENTS
        .iter()
        .find(|(name, _)| *name == kind)
        .ok_or_else(|| format!("{at}: `{kind}` is not an exogenous event"))?;
    let mut keys: Vec<&str> = event.keys().into_iter().filter(|k| *k != "ev").collect();
    keys.sort_unstable();
    if keys != *fields {
        return Err(format!(
            "{at}: event {kind} has fields {keys:?}, expected {fields:?}"
        ));
    }
    for field in *fields {
        let good = match *field {
            "ok" | "durable" => flag(event, field),
            "batch" => word(event, field),
            "file" => matches!(
                event.get("file").and_then(Value::as_str),
                Some("wal" | "frontier" | "root" | "sealed")
            ),
            "survive" => match event.get(field) {
                Some(Value::Seq(items)) => items.iter().all(survivor_ok),
                _ => false,
            },
            _ => number(event, field),
        };
        if !good {
            return Err(format!("{at}: event {kind}: field `{field}` is malformed"));
        }
    }
    Ok(())
}

/// Reads a schedule fixture: version 1, the model, the configuration, the invariant it violates and events that
/// are exogenous only, each with exactly its fields.
pub fn validate_schedule(source: &str) -> Result<Schedule, String> {
    let doc = parse_json(source)?;
    if doc.get("version").and_then(Value::as_int) != Some(FORMAT_VERSION) {
        return Err(format!("`version` must be {FORMAT_VERSION}"));
    }
    let string = |key: &str| {
        doc.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("`{key}` must be a string"))
    };
    let (name, config) = (string("name")?, string("config")?);
    let (violates, reaches) = match (doc.get("violates"), doc.get("reaches")) {
        (Some(Value::Str(v)), None) => (v.clone(), false),
        (None, Some(Value::Str(r))) => (r.clone(), true),
        _ => return Err("exactly one of `violates` and `reaches` must be a string".to_owned()),
    };
    if string("model")? != SPEC {
        return Err(format!("`model` must be {SPEC}"));
    }
    if name != config {
        return Err("`name` and `config` must agree".to_owned());
    }
    let constants_ok = doc.get("constants").is_some_and(|c| {
        c.keys().len() == 3
            && matches!(
                c.get("Batches"),
                Some(Value::Seq(b)) if !b.is_empty() && b.iter().all(|x| x.as_str().is_some())
            )
            && number(c, "MaxIdx")
            && number(c, "SegSize")
    });
    if !constants_ok {
        return Err("`constants` must be {Batches, MaxIdx, SegSize}".to_owned());
    }
    let Some(Value::Seq(events)) = doc.get("events") else {
        return Err("`events` must be an array".to_owned());
    };
    if events.is_empty() {
        return Err("`events` is empty".to_owned());
    }
    for (i, event) in events.iter().enumerate() {
        check_event(event, &format!("events[{i}]"))?;
    }
    Ok(Schedule {
        name,
        violates,
        reaches,
        events: events.clone(),
    })
}

/// The `sched` of the last state of a TLC trace.
fn last_sched(trace: &str) -> Result<Value, String> {
    let lines: Vec<&str> = trace.lines().collect();
    let start = lines
        .iter()
        .rposition(|l| l.starts_with("State "))
        .ok_or("the trace has no state")?;
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        if let Some(first) = line.strip_prefix("/\\ sched = ") {
            let mut value = first.to_owned();
            for more in &lines[i + 1..] {
                if more.starts_with(' ') {
                    value.push(' ');
                    value.push_str(more.trim());
                } else {
                    break;
                }
            }
            return parse_tla(&value);
        }
    }
    Err(
        "the last state of the trace has no `sched` (the configuration must set Record = TRUE)"
            .to_owned(),
    )
}

/// The schedule fixture of a counterexample (a mutant's violation) or of a witness (a reached step): the exogenous
/// events of the trace TLC printed.
pub fn schedule_from_trace(config: &Config, trace: &str) -> Result<String, String> {
    let (want, reaches) = match &config.expect {
        Expect::Violates(want) => (want, false),
        Expect::Reaches(want) => (want, true),
        Expect::Pass => {
            return Err(format!(
                "{} expects no violation: nothing to export",
                config.name
            ));
        }
    };
    match parse_tlc(trace).verdict {
        Verdict::Violation(got) if &got == want => {}
        other => {
            return Err(format!(
                "the trace of {} does not show {want} violated ({other:?})",
                config.name
            ));
        }
    }
    let Value::Seq(events) = last_sched(trace)? else {
        return Err("`sched` is not a sequence".to_owned());
    };
    let batches = config
        .constant("Batches")
        .map(|b| {
            b.trim_matches(|c| c == '{' || c == '}')
                .split(',')
                .map(|n| Value::Str(n.trim().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let number_of = |name: &str| {
        config
            .constant(name)
            .and_then(|v| v.parse::<i64>().ok())
            .map(Value::Int)
            .ok_or_else(|| format!("{} has no number {name}", config.name))
    };
    let constants = rec(vec![
        ("Batches", Value::Seq(batches)),
        ("MaxIdx", number_of("MaxIdx")?),
        ("SegSize", number_of("SegSize")?),
    ]);
    let mut out = format!(
        "{{\n  \"version\": {FORMAT_VERSION},\n  \"name\": {},\n  \"model\": {},\n  \"config\": {},\n  \"{}\": {},\n  \"constants\": {},\n  \"events\": [\n",
        json_string(&config.name),
        json_string(SPEC),
        json_string(&config.name),
        if reaches { "reaches" } else { "violates" },
        json_string(want),
        emit(&constants)
    );
    for (i, event) in events.iter().enumerate() {
        out.push_str("    ");
        out.push_str(&emit(&normalize(event)));
        out.push_str(if i + 1 < events.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ]\n}\n");
    let schedule = validate_schedule(&out)?;
    if schedule.name != config.name
        || &schedule.violates != want
        || schedule.reaches != reaches
        || schedule.events.len() != events.len()
    {
        return Err("the exported schedule does not read back as the trace".to_owned());
    }
    Ok(out)
}

fn export(root: &Path, args: &[String]) -> Result<String, String> {
    let (name, mut out) = match args.split_first() {
        Some((name, rest)) if !name.starts_with("--") => {
            let mut out = None;
            let mut it = rest.iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--out" => out = it.next().map(PathBuf::from),
                    _ => return Err(USAGE.to_owned()),
                }
            }
            (name.clone(), out)
        }
        _ => return Err(USAGE.to_owned()),
    };
    let spec = read(root, SPEC)?;
    let config = load_configs(root, &spec)?
        .into_iter()
        .find(|c| c.name == name)
        .ok_or_else(|| format!("no configuration {name} in {CONFIG_DIR}"))?;
    if matches!(config.expect, Expect::Pass) {
        return Err(format!(
            "{name} expects `{}` and has no counterexample: nothing to export",
            config.expect.describe()
        ));
    }
    let trace = read(root, &format!("{RESULT_DIR}/{name}.out.txt"))
        .map_err(|e| format!("{e}: run `cargo xtask models check --only {name}` first"))?;
    let json = schedule_from_trace(&config, &trace)?;
    let path = out
        .take()
        .unwrap_or_else(|| root.join(SCHEDULE_DIR).join(format!("{name}.json")));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(&path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(format!("ok: schedule written to {}", path.display()))
}

// ---------------------------------------------------------------------------------------------------------------
// The phase gate's view of a result

/// Whether the recorded model run is evidence for `invariant` of `spec_file` under build digest `digest`. The record
/// is only an index: the run must be complete, bound to the digest and made of the specification and
/// configurations as they are now (exactly the pinned matrix), and the verdict of every configuration is derived
/// again here, from the TLC output the record names (its sha256 must match) and the recorded exit status, with the
/// same judgement `check` applies; a recorded `ok` or `outcome` is never consulted. Then the `correct`
/// configuration must list the invariant (a cited `Unreachable_*` witness is credited by the `reach_*` configuration
/// that violated it). `Err((result, detail))` is the gate's outcome (`not run` when there is no usable record).
pub fn judge(
    root: &Path,
    spec_file: &str,
    invariant: &str,
    digest: &str,
) -> Result<(), (&'static str, String)> {
    let stale = |detail: String| ("not run", detail);
    let fail = |detail: String| ("fail", detail);
    let rerun = "run `cargo xtask models check` on a lab VM with the pinned tools";
    let record = fs::read_to_string(root.join(RESULT_FILE))
        .map_err(|e| stale(format!("no model result ({RESULT_FILE}: {e}): {rerun}")))?;
    let result = parse_json(&record)
        .map_err(|e| stale(format!("{RESULT_FILE} is not a model result: {e}")))?;
    if result.get("version").and_then(Value::as_int) != Some(FORMAT_VERSION) {
        return Err(stale(format!(
            "{RESULT_FILE} has another format version: {rerun}"
        )));
    }
    if result.get("spec").and_then(Value::as_str) != Some(spec_file) {
        return Err(fail(format!("the model result is not for {spec_file}")));
    }
    if result.get("complete") != Some(&Value::Bool(true)) {
        return Err(stale(format!("the model result is a partial run: {rerun}")));
    }
    match result.get("build_digest").and_then(Value::as_str) {
        Some(d) if d == digest => {}
        Some("") | None => {
            return Err(stale(format!(
                "the model result is not bound to a build digest: {rerun} with --build-digest {digest}"
            )));
        }
        Some(d) => {
            return Err(stale(format!(
                "the model result is bound to build digest {d}, not {digest}: evidence is bound to the build the gate evaluates"
            )));
        }
    }
    let current = |file: &str| {
        fs::read(root.join(file))
            .map(|b| sha256_hex(&b))
            .map_err(|e| stale(format!("cannot read {file}: {e}")))
    };
    if result.get("spec_sha256").and_then(Value::as_str) != Some(current(spec_file)?.as_str()) {
        return Err(stale(format!(
            "{spec_file} changed since the model run: {rerun}"
        )));
    }
    let spec_text = fs::read_to_string(root.join(spec_file))
        .map_err(|e| stale(format!("cannot read {spec_file}: {e}")))?;
    let configs = load_configs(root, &spec_text).map_err(|e| stale(format!("{e}: {rerun}")))?;
    let Some(Value::Seq(records)) = result.get("configs") else {
        return Err(stale("the model result has no configurations".to_owned()));
    };
    for config in &configs {
        let name = &config.name;
        let mut mine = records
            .iter()
            .filter(|r| r.get("name").and_then(Value::as_str) == Some(name.as_str()));
        let (Some(entry), None) = (mine.next(), mine.next()) else {
            return Err(fail(format!(
                "configuration {name} has no record, or more than one, in the model result"
            )));
        };
        let file = format!("{CONFIG_DIR}/{name}.cfg");
        if entry.get("cfg_sha256").and_then(Value::as_str) != Some(current(&file)?.as_str()) {
            return Err(stale(format!(
                "{file} changed since the model run: {rerun}"
            )));
        }
        let out_file = format!("{RESULT_DIR}/{name}.out.txt");
        let output = fs::read_to_string(root.join(&out_file))
            .map_err(|e| stale(format!("cannot read {out_file}: {e}: {rerun}")))?;
        if entry.get("output_sha256").and_then(Value::as_str)
            != Some(sha256_hex(output.as_bytes()).as_str())
        {
            return Err(stale(format!(
                "{out_file} changed since the model run: {rerun}"
            )));
        }
        let code = match entry.get("exit_code").and_then(Value::as_int) {
            Some(c) if c >= 0 => i32::try_from(c).ok(),
            _ => None,
        };
        let tlc = parse_tlc(&output);
        let run = Run {
            output,
            millis: 0,
            code,
        };
        judge_run(config, &run, &tlc).map_err(|why| fail(format!("{name}: {why}")))?;
        if REQUIRED_SCHEDULES.contains(&name.as_str()) {
            let committed =
                fs::read_to_string(root.join(SCHEDULE_DIR).join(format!("{name}.json")))
                    .map_err(|e| stale(format!("cannot read {SCHEDULE_DIR}/{name}.json: {e}")))?;
            if schedule_from_trace(config, &run.output).ok().as_deref() != Some(committed.as_str())
            {
                return Err(fail(format!(
                    "{SCHEDULE_DIR}/{name}.json is not the schedule of the recorded counterexample of {name}"
                )));
            }
        }
    }
    if invariant.starts_with("Unreachable_") {
        let reached = configs
            .iter()
            .any(|c| c.expect == Expect::Reaches(invariant.to_owned()));
        return if reached {
            Ok(())
        } else {
            Err(fail(format!(
                "no witness configuration shows {invariant} violated (reached)"
            )))
        };
    }
    let correct = configs
        .iter()
        .find(|c| c.name == "correct")
        .ok_or_else(|| fail("there is no `correct` configuration".to_owned()))?;
    if !correct.invariants.iter().any(|i| i == invariant) {
        return Err(fail(format!(
            "the `correct` configuration does not check invariant {invariant}"
        )));
    }
    Ok(())
}

/// `cargo xtask models <args>`; returns the text to print on success.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let mut root = root.to_path_buf();
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--root" {
            root = PathBuf::from(it.next().ok_or_else(|| USAGE.to_owned())?);
        } else {
            rest.push(arg.clone());
        }
    }
    match rest.split_first() {
        Some((cmd, more)) if cmd == "check" => check(&root, more),
        Some((cmd, more)) if cmd == "export" => export(&root, more),
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(PathBuf::from)
            .unwrap_or_default()
    }

    fn spec() -> String {
        fs::read_to_string(repo().join(SPEC)).expect("the specification")
    }

    fn config(name: &str) -> Config {
        let source = fs::read_to_string(repo().join(format!("{CONFIG_DIR}/{name}.cfg")))
            .expect("the configuration");
        parse_config(name, &source).expect("a coherent configuration")
    }

    /// The invariants the specification cites (`\* obligation:` directly above the definition), with their rows.
    fn cited(spec: &str) -> Vec<(String, Vec<String>)> {
        let lines: Vec<&str> = spec.lines().collect();
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
                && let Some(def) = lines.get(i + 1)
                && let Some((name, _)) = def.split_once("==")
            {
                out.push((
                    name.trim().to_owned(),
                    ids.split(',').map(|s| s.trim().to_owned()).collect(),
                ));
            }
        }
        out
    }

    const DOC: &str = "| Tool | Version | Source | sha256 |\n|---|---|---|---|\n| Java runtime (Eclipse Temurin JDK, for TLA+) | 21.0.13.1+2 | `https://example/jdk.tar.gz` | `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e` |\n| TLA+ tools jar | v1.7.4 (release) | `https://example/tla2tools.jar` | `JAR` (computed) |\n";

    struct Home(PathBuf);

    impl Home {
        fn new(name: &str, jar: &[u8], java_version: &str) -> (Home, String) {
            let dir =
                std::env::temp_dir().join(format!("xtask-models-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("opt/jdk-21.0.13.1+2/bin")).expect("jdk dir");
            fs::create_dir_all(dir.join("dist/tools/tla")).expect("tla dir");
            fs::write(dir.join("opt/jdk-21.0.13.1+2/bin/java"), "").expect("java");
            fs::write(
                dir.join("opt/jdk-21.0.13.1+2/release"),
                format!("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"{java_version}\"\n"),
            )
            .expect("release");
            fs::write(dir.join("dist/tools/tla/tla2tools.jar"), jar).expect("jar");
            let doc = DOC.replace("JAR", &sha256_hex(b"the pinned jar"));
            (Home(dir), doc)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // obligation: I-model-9
    #[test]
    fn sha256_matches_the_published_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    // obligation: I-model-9
    #[test]
    fn the_tools_are_found_at_the_documented_paths_and_nothing_is_installed() {
        let (home, doc) = Home::new("ok", b"the pinned jar", "21.0.13.1");
        let tools = locate(&doc, Some(&home.0), None, None).expect("the pinned tools");
        assert_eq!(tools.java, home.0.join("opt/jdk-21.0.13.1+2/bin/java"));
        assert_eq!(tools.jar, home.0.join("dist/tools/tla/tla2tools.jar"));
        assert_eq!(tools.java_version, "21.0.13.1");
        let count = |p: &Path| fs::read_dir(p).map_or(0, Iterator::count);
        assert_eq!(count(&home.0), 2, "locate creates nothing");
    }

    // obligation: I-model-9
    #[test]
    fn a_jar_with_another_sha256_or_a_missing_tool_is_refused() {
        let (home, doc) = Home::new("jar", b"another jar", "21.0.13.1");
        let err = locate(&doc, Some(&home.0), None, None).expect_err("jar differs");
        assert!(
            err.contains("pins") && err.contains(&sha256_hex(b"another jar")),
            "{err}"
        );

        let (home, doc) = Home::new("jdk", b"the pinned jar", "21.0.12");
        let err = locate(&doc, Some(&home.0), None, None).expect_err("JDK differs");
        assert!(
            err.contains("Java 21.0.12") && err.contains("21.0.13.1"),
            "{err}"
        );

        let (home, doc) = Home::new("gone", b"the pinned jar", "21.0.13.1");
        fs::remove_file(home.0.join("dist/tools/tla/tla2tools.jar")).expect("remove");
        let err = locate(&doc, Some(&home.0), None, None).expect_err("no jar");
        assert!(err.contains("installs nothing"), "{err}");
        let err = locate(&doc, None, None, None).expect_err("no HOME");
        assert!(err.contains("HOME"), "{err}");
    }

    // obligation: I-model-9
    #[test]
    fn the_support_document_pins_the_jar_and_the_jdk() {
        let doc = fs::read_to_string(repo().join(TOOLS_DOC)).expect("the support document");
        let pin = pinned(&doc).expect("pins");
        assert_eq!(pin.jdk_dir, "jdk-21.0.13.1+2");
        assert_eq!(pin.jdk_version, "21.0.13.1");
        assert_eq!(pin.jar_sha256.len(), 64);
    }

    // obligation: I-model-7
    #[test]
    fn tlc_output_is_judged_by_its_verdict_and_figures() {
        let pass = "Progress(3): 10 states generated (1 s/min)\nModel checking completed. No error has been found.\n180314 states generated, 59368 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 34.\n";
        let tlc = parse_tlc(pass);
        assert_eq!(tlc.verdict, Verdict::Pass);
        assert_eq!(
            (tlc.generated, tlc.distinct, tlc.depth),
            (180_314, 59_368, 34)
        );

        let bad = "Error: Invariant NoReleaseBeforeSync is violated.\nError: The behavior up to this point is:\n5615 states generated, 2458 distinct states found, 887 states left on queue.\n";
        let tlc = parse_tlc(bad);
        assert_eq!(
            tlc.verdict,
            Verdict::Violation("NoReleaseBeforeSync".to_owned())
        );
        assert_eq!(tlc.distinct, 2458);

        let err = parse_tlc("Error: Parsing or semantic analysis failed.\n");
        assert_eq!(
            err.verdict,
            Verdict::Failed("Error: Parsing or semantic analysis failed.".to_owned())
        );
        assert!(
            matches!(parse_tlc("").verdict, Verdict::Failed(_)),
            "silence is not a pass"
        );
    }

    // obligation: I-model-7
    #[test]
    fn a_property_violation_is_a_violation_and_a_stray_error_is_a_failure() {
        let witness = "Error: Action property Unreachable_SlotReuse is violated.\nError: The behavior up to this point is:\n10544 states generated, 2439 distinct states found, 490 states left on queue.\n";
        assert_eq!(
            parse_tlc(witness).verdict,
            Verdict::Violation("Unreachable_SlotReuse".to_owned())
        );
        let stray = "Error: Invariant X is violated.\nError: Out of memory.\n";
        assert!(matches!(parse_tlc(stray).verdict, Verdict::Failed(_)));
        let after_pass = "Model checking completed. No error has been found.\nError: something\n";
        assert!(matches!(parse_tlc(after_pass).verdict, Verdict::Failed(_)));
    }

    fn judged(config: &Config, output: &str, code: Option<i32>) -> Result<(), String> {
        let run = Run {
            output: output.to_owned(),
            millis: 1,
            code,
        };
        judge_run(config, &run, &parse_tlc(output))
    }

    // obligation: I-model-7
    #[test]
    fn a_run_is_judged_by_exit_status_statistics_and_trace() {
        let correct = config("correct");
        let pass = "Model checking completed. No error has been found.\n9273710 states generated, 9273710 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 52.\n";
        judged(&correct, pass, Some(0)).expect("an exhaustive pass");
        assert!(
            judged(&correct, pass, Some(1)).is_err(),
            "a pass needs exit status 0"
        );
        assert!(
            judged(
                &correct,
                &pass.replace("9273710 distinct", "10 distinct"),
                Some(0)
            )
            .is_err(),
            "a search below the floor proves little"
        );
        assert!(
            judged(
                &correct,
                "Model checking completed. No error has been found.\n",
                Some(0)
            )
            .is_err(),
            "no terminal statistics"
        );

        let witness = config("reach_slot_reuse");
        let hit = "Error: Action property Unreachable_SlotReuse is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\nState 2: <WriteFrontier line 1>\n5 states generated, 4 distinct states found, 1 states left on queue.\n";
        judged(&witness, hit, Some(13)).expect("a reached witness");
        assert!(
            judged(&witness, hit, Some(0)).is_err(),
            "a violation has a violation status"
        );
        assert!(
            judged(&witness, &hit.replace("State 2:", "Stage 2:"), Some(13)).is_err(),
            "a counterexample has steps"
        );
        assert!(
            judged(&witness, pass, Some(0)).is_err(),
            "an unreachable step is no witness"
        );

        let early = config("early_ack");
        judged(&early, TRACE, Some(12)).expect("a mutant counterexample");
        let torn = TRACE.replace("   [ev |-> \"reopen\"]>>", "   [ev |-> ");
        assert!(
            judged(&early, &torn, Some(12)).is_err(),
            "a recorded schedule must read back"
        );
    }

    // obligation: I-model-7, I-model-12
    #[test]
    fn every_configuration_is_coherent_and_each_mutant_names_a_cited_invariant() {
        let spec = spec();
        let cited = cited(&spec);
        let configs = load_configs(&repo(), &spec).expect("coherent configurations");
        let names: Vec<&str> = configs.iter().map(|c| c.name.as_str()).collect();
        for required in ["correct", "early_ack", "apply_before_sync", "tail_as_torn"] {
            assert!(
                names.contains(&required),
                "{required} is missing: {names:?}"
            );
        }
        let correct = configs
            .iter()
            .find(|c| c.name == "correct")
            .expect("correct");
        assert_eq!(correct.expect, Expect::Pass);
        for (name, rows) in &cited {
            if name.starts_with("Unreachable_") {
                assert!(
                    rows.iter().any(|r| r == "I-model-12"),
                    "{name} must cite I-model-12"
                );
                assert!(
                    configs
                        .iter()
                        .any(|c| c.expect == Expect::Reaches(name.clone())),
                    "{name} has no witness configuration"
                );
            } else {
                assert!(
                    correct.invariants.contains(name),
                    "`correct` must check the cited invariant {name}"
                );
            }
        }
        for mutant in configs.iter().filter(|c| c.name != "correct") {
            match &mutant.expect {
                Expect::Violates(inv) => {
                    let rows = cited
                        .iter()
                        .find(|(n, _)| n == inv)
                        .map(|(_, rows)| rows)
                        .unwrap_or_else(|| panic!("{inv} of {} is not cited", mutant.name));
                    assert!(
                        rows.iter().any(|r| r == "I-model-7"),
                        "{inv} must cite I-model-7"
                    );
                }
                Expect::Reaches(prop) => {
                    assert!(mutant.name.starts_with("reach_"), "{}", mutant.name);
                    assert!(defined(&spec, prop), "{prop} is not defined");
                }
                Expect::Pass => panic!("{} is neither correct nor a mutant", mutant.name),
            }
        }
        // The brief's mapping.
        assert_eq!(
            config("early_ack").expect,
            Expect::Violates("NoReleaseBeforeSync".to_owned())
        );
        assert_eq!(
            config("apply_before_sync").expect,
            Expect::Violates("ReleasedIsDurable".to_owned())
        );
        assert_eq!(
            config("tail_as_torn").expect,
            Expect::Violates("RecoveryNeverDropsAProvenDurableFrame".to_owned())
        );
    }

    // obligation: I-model-7
    #[test]
    fn a_configuration_that_does_not_say_what_it_expects_or_mixes_mutations_is_refused() {
        let spec = spec();
        let ok = fs::read_to_string(repo().join("models/wal/early_ack.cfg")).expect("cfg");
        let parsed = parse_config("x", &ok).expect("parses");
        validate_config(&parsed, &spec).expect("coherent");

        let no_expect = ok.replace("\\* expect:", "\\* note:");
        assert!(parse_config("x", &no_expect).is_err());

        let two = ok.replace("TailAsTorn = FALSE", "TailAsTorn = TRUE");
        let err = validate_config(&parse_config("x", &two).expect("parses"), &spec)
            .expect_err("two mutations");
        assert!(err.contains("exactly one mutation"), "{err}");

        let mut wide = parse_config("x", &ok).expect("parses");
        wide.invariants.push("ReceiptStable".to_owned());
        assert!(
            validate_config(&wide, &spec).is_err(),
            "a mutant lists only its invariant"
        );

        let mut unknown = parse_config("x", &ok).expect("parses");
        unknown.invariants = vec!["NoSuchInvariant".to_owned()];
        unknown.expect = Expect::Violates("NoSuchInvariant".to_owned());
        assert!(validate_config(&unknown, &spec).is_err());

        let correct = fs::read_to_string(repo().join("models/wal/correct.cfg")).expect("cfg");
        let enabled = correct.replace("EarlyAck = FALSE", "EarlyAck = TRUE");
        assert!(validate_config(&parse_config("x", &enabled).expect("parses"), &spec).is_err());
    }

    // obligation: I-model-7
    #[test]
    fn a_directive_cannot_hide_in_indentation_or_a_continuation() {
        let spec = spec();
        let correct = fs::read_to_string(repo().join("models/wal/correct.cfg")).expect("cfg");
        for (from, to, why) in [
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE\n    CONSTRAINT Quiescent\n",
                "a constraint indented after a scalar directive",
            ),
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE\n\tINIT Init\n",
                "a tab-indented init",
            ),
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE CONSTRAINT Quiescent\n",
                "a constraint on the same line",
            ),
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE\n  ACTION_CONSTRAINT Quiescent\n",
                "an action constraint",
            ),
            (
                "SPECIFICATION Spec\n",
                "SPECIFICATION Spec\n    Other\n",
                "a continuation of a scalar directive",
            ),
            (
                "SYMMETRY BatchSymmetry\n",
                "SYMMETRY BatchSymmetry\n    VIEW hist\n",
                "a view after the symmetry",
            ),
            (
                "    Zero = Zero\n",
                "    Zero = Zero\n    CONSTRAINT Quiescent\n",
                "a constraint inside the constants",
            ),
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE\n    SOMETHING Else\n",
                "an unknown word",
            ),
            (
                "CHECK_DEADLOCK FALSE\n",
                "CHECK_DEADLOCK FALSE\n    NEXT Next\n",
                "a next of its own",
            ),
            (
                "    Zero = Zero\n",
                "    Zero = Zero\n    Extra <- Other\n",
                "a replacement constant",
            ),
        ] {
            let text = correct.replace(from, to);
            assert_ne!(text, correct, "{why}: the edit applies");
            let result = parse_config("correct", &text).and_then(|c| validate_config(&c, &spec));
            assert!(result.is_err(), "{why} is refused");
        }
        // Comments and layout that change nothing stay legal.
        let tidy = correct.replace(
            "CHECK_DEADLOCK FALSE\n",
            "CHECK_DEADLOCK   FALSE   \\* no deadlock check\n\n",
        );
        let parsed = parse_config("correct", &tidy).expect("parses");
        validate_config(&parsed, &spec).expect("a comment and blank lines are harmless");
    }

    fn copy_models(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("xtask-models-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join(CONFIG_DIR)).expect("models dir");
        for entry in fs::read_dir(repo().join(CONFIG_DIR)).expect("the configurations") {
            let path = entry.expect("entry").path();
            if let Some(file) = path.file_name() {
                fs::copy(&path, root.join(CONFIG_DIR).join(file)).expect("copy");
            }
        }
        root
    }

    // obligation: I-model-7
    #[test]
    fn a_missing_extra_or_reexpecting_configuration_is_refused_and_correct_cannot_shrink() {
        let spec = spec();
        let root = copy_models("matrix");
        load_configs(&root, &spec).expect("the committed matrix");
        let cfg = |name: &str| root.join(CONFIG_DIR).join(format!("{name}.cfg"));

        let apply = fs::read_to_string(cfg("apply_before_sync")).expect("cfg");
        fs::remove_file(cfg("apply_before_sync")).expect("remove");
        let err = load_configs(&root, &spec).expect_err("a missing mutant");
        assert!(
            err.contains("required configuration models/wal/apply_before_sync.cfg is missing"),
            "{err}"
        );
        fs::write(cfg("apply_before_sync"), &apply).expect("restore");

        fs::write(cfg("extra"), &apply).expect("extra");
        let err = load_configs(&root, &spec).expect_err("an extra configuration");
        assert!(err.contains("extra.cfg is not in the matrix"), "{err}");
        fs::remove_file(cfg("extra")).expect("remove");

        fs::write(
            cfg("apply_before_sync"),
            apply.replace("violates ReleasedIsDurable", "pass"),
        )
        .expect("edit");
        assert!(load_configs(&root, &spec).is_err(), "another expectation");
        fs::write(cfg("apply_before_sync"), &apply).expect("restore");
        let _ = fs::remove_dir_all(&root);

        let correct = fs::read_to_string(repo().join("models/wal/correct.cfg")).expect("cfg");
        let check = |text: &str| {
            let parsed = parse_config("correct", text).expect("parses");
            validate_config(&parsed, &spec)
        };
        check(&correct).expect("the committed correct");
        for extra in [
            "CONSTRAINT Quiescent\n",
            "ACTION_CONSTRAINT Quiescent\n",
            "INIT Init\n",
            "NEXT Next\n",
            "VIEW hist\n",
            "ALIAS hist\n",
        ] {
            let err = check(&format!("{correct}{extra}")).expect_err(extra);
            assert!(err.contains("is not allowed"), "{extra}: {err}");
        }
        for (from, to, why) in [
            ("MaxIdx = 3", "MaxIdx = 2", "MaxIdx must be at least 3"),
            (
                "MaxCrashes = 2",
                "MaxCrashes = 1",
                "MaxCrashes must be at least 2",
            ),
            ("SegSize = 1", "SegSize = 2", "SegSize must be 1"),
            (
                "DamageRoots = TRUE",
                "DamageRoots = FALSE",
                "DamageRoots must be TRUE",
            ),
            (
                "Batches = {b1, b2, b3}",
                "Batches = {b1, b2}",
                "at least 3 batches",
            ),
            (
                "    RecoveryNeverDropsAProvenDurableFrame\n",
                "",
                "must check invariant RecoveryNeverDrops",
            ),
        ] {
            let err = check(&correct.replace(from, to)).expect_err(why);
            assert!(err.contains(why), "{why}: {err}");
        }
    }

    const TRACE: &str = "Error: Invariant NoReleaseBeforeSync is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ st = \"up\"\n/\\ sched = <<>>\nState 2: <Propose line 1, col 1 to line 2, col 2 of module WalApplyAck>\n/\\ st = \"up\"\n/\\ sched = <<[ev |-> \"propose\", batch |-> b1]>>\nState 3: <Crash line 3, col 5 to line 4, col 6 of module WalApplyAck>\n/\\ st = \"down\"\n/\\ sched = <<[ev |-> \"propose\", batch |-> b1],\n   [ ev |-> \"crash\",\n     survive |-> { [ version |-> [seq |-> 2, fb |-> b1, idx |-> 1],\n                     sector |-> [n |-> 0, gen |-> 0, file |-> \"frontier\"],\n                     kept |-> \"unsynced\" ] } ],\n   [ev |-> \"reopen\"]>>\n/\\ crashes = 1\n5615 states generated, 2458 distinct states found, 887 states left on queue.\n";

    // obligation: I-model-8
    #[test]
    fn a_counterexample_is_exported_as_a_versioned_schedule_of_exogenous_events() {
        let early = config("early_ack");
        let json = schedule_from_trace(&early, TRACE).expect("exported");
        let schedule = validate_schedule(&json).expect("valid");
        assert_eq!(schedule.name, "early_ack");
        assert_eq!(schedule.violates, "NoReleaseBeforeSync");
        let kinds: Vec<&str> = schedule
            .events
            .iter()
            .filter_map(|e| e.get("ev").and_then(Value::as_str))
            .collect();
        assert_eq!(kinds, ["propose", "crash", "reopen"]);
        assert!(
            json.contains("{\"ev\": \"propose\", \"batch\": \"b1\"}"),
            "{json}"
        );
        assert!(
            json.contains("\"survive\": [{\"kept\": \"unsynced\", \"sector\": {\"file\": \"frontier\", \"gen\": 0, \"n\": 0}, \"version\": {\"fb\": \"b1\", \"idx\": 1, \"seq\": 2}}]"),
            "{json}"
        );
        assert!(json.contains("\"version\": 1"), "{json}");
    }

    // obligation: I-model-8
    #[test]
    fn a_trace_that_is_not_the_named_violation_or_has_no_schedule_is_not_exported() {
        let early = config("early_ack");
        let other = TRACE.replace("NoReleaseBeforeSync", "ReceiptStable");
        assert!(schedule_from_trace(&early, &other).is_err());
        let silent = TRACE.replace("sched", "unrelated");
        assert!(schedule_from_trace(&early, &silent).is_err());
        let passing = config("correct");
        assert!(schedule_from_trace(&passing, TRACE).is_err());
    }

    // obligation: I-model-8
    #[test]
    fn a_schedule_may_hold_exogenous_events_only() {
        let good = "{\n  \"version\": 1,\n  \"name\": \"early_ack\",\n  \"model\": \"models/wal/WalApplyAck.tla\",\n  \"config\": \"early_ack\",\n  \"violates\": \"NoReleaseBeforeSync\",\n  \"constants\": {\"Batches\": [\"b1\"], \"MaxIdx\": 1, \"SegSize\": 1},\n  \"events\": [{\"ev\": \"wal_sync\", \"ok\": true}]\n}\n";
        validate_schedule(good).expect("valid");
        for (from, to, why) in [
            ("wal_sync", "release", "internal event"),
            ("\"ok\": true", "\"ok\": 1", "malformed field"),
            ("\"ok\": true", "\"ok\": true, \"x\": 1", "extra field"),
            ("\"version\": 1", "\"version\": 2", "version"),
            ("[{\"ev\": \"wal_sync\", \"ok\": true}]", "[]", "empty"),
            (
                "\"Batches\": [\"b1\"], ",
                "",
                "constants without the batches",
            ),
            (
                "\"SegSize\": 1",
                "\"SegSize\": \"1\"",
                "constants of the wrong type",
            ),
            (
                "{\"ev\": \"wal_sync\", \"ok\": true}",
                "{\"ev\": \"damage\", \"file\": \"segment\", \"gen\": 0, \"n\": 1}",
                "damage of a file kind the model does not damage",
            ),
            (
                "{\"ev\": \"wal_sync\", \"ok\": true}",
                "{\"ev\": \"crash\", \"survive\": [{\"kept\": \"synced\", \"sector\": {\"file\": \"current\", \"gen\": 0, \"n\": 0}, \"version\": \"zero\"}]}",
                "a survivor version of the wrong type for its file",
            ),
            (
                "{\"ev\": \"wal_sync\", \"ok\": true}",
                "{\"ev\": \"crash\", \"survive\": [{\"kept\": \"maybe\", \"sector\": {\"file\": \"wal\", \"gen\": 0, \"n\": 1}, \"version\": \"b1\"}]}",
                "a survivor that is neither synced nor unsynced",
            ),
        ] {
            assert!(validate_schedule(&good.replace(from, to)).is_err(), "{why}");
        }
    }

    // obligation: I-model-8
    #[test]
    fn the_committed_schedules_are_valid_counterexamples_of_their_configurations() {
        for (name, invariant, must, must_not) in [
            (
                "early_ack",
                "NoReleaseBeforeSync",
                "wal_sync",
                "frontier_sync",
            ),
            (
                "tail_as_torn",
                "RecoveryNeverDropsAProvenDurableFrame",
                "frontier_write",
                "",
            ),
            (
                "reach_live_certify_then_damage",
                "Unreachable_LiveCertifiedFrameDamagedIsCorrupt",
                "frontier_sync",
                "",
            ),
        ] {
            let source = fs::read_to_string(repo().join(format!("{SCHEDULE_DIR}/{name}.json")))
                .unwrap_or_else(|e| panic!("{name}.json: {e}"));
            let schedule = validate_schedule(&source).expect("valid");
            assert_eq!(schedule.name, name);
            assert_eq!(schedule.violates, invariant);
            assert_eq!(schedule.reaches, name.starts_with("reach_"));
            let kinds: Vec<&str> = schedule
                .events
                .iter()
                .filter_map(|e| e.get("ev").and_then(Value::as_str))
                .collect();
            assert_eq!(
                kinds.first(),
                Some(&"propose"),
                "{name} starts with a proposal"
            );
            assert!(kinds.contains(&must), "{name} has {must}: {kinds:?}");
            if !must_not.is_empty() {
                assert!(
                    !kinds.contains(&must_not),
                    "{name} never syncs the frontier: {kinds:?}"
                );
            }
        }
        for (name, first) in [
            ("tail_as_torn", "frontier_write"),
            ("reach_live_certify_then_damage", "frontier_sync"),
        ] {
            let source = fs::read_to_string(repo().join(format!("{SCHEDULE_DIR}/{name}.json")))
                .unwrap_or_else(|e| panic!("{name}.json: {e}"));
            let kinds: Vec<String> = validate_schedule(&source)
                .expect("valid")
                .events
                .iter()
                .filter_map(|e| e.get("ev").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let at = |k: &str| kinds.iter().position(|x| x == k);
            assert!(
                at(first) < at("crash")
                    && at("crash") < at("damage")
                    && at("damage") < at("reopen"),
                "{name}: {kinds:?}"
            );
        }
    }

    // obligation: I-model-8
    #[test]
    fn values_round_trip_between_tla_and_json() {
        let v = parse_tla(
            "<<[ev |-> \"wal_write\", index |-> 1, ok |-> TRUE, who |-> b2], {}, <<>>, -3>>",
        )
        .expect("parses");
        let json = emit(&v);
        assert_eq!(parse_json(&json).expect("json"), v);
        assert!(parse_tla("<<1, 2").is_err() && parse_tla("[a |-> ]").is_err());
        assert!(parse_json("{\"a\": 1} x").is_err());
    }
}
