//! Auth, Org/Team/Token, Source-Policy, Retention, and Action-Matrix registry (`plan3` Task 3.4).
//!
//! Enforces obligations `O14-1`, `O20-1`, `O21-1`, `O56-1`, `P-ingest-3`, `D4-5`, and `O47-1`.
//!
//! Pure sans-IO core scanned by `cargo xtask lint-seams` (zero clocks, randomness, filesystem,
//! network, threads, or processes).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_auth::{Permission, Scope, SourceName};
use sp_model::{Id, SIGNALS, Signal, sha256};

use crate::command::{
    CommandError, push_bytes, push_str, read_bool, read_bytes, read_fixed_32, read_i64, read_id,
    read_str, read_u8, read_u16, read_u32, read_u64,
};
use crate::state::ControlState;
use crate::table::LedgerTable;

// ------------------------------------------------------------------------------------------------
// Bounds & Domain Constants
// ------------------------------------------------------------------------------------------------

pub const NANOS_PER_DAY: i64 = 86_400 * 1_000_000_000;
pub const MAX_ELEVATION_LIFETIME_NS: i64 = 15 * 60 * 1_000_000_000;
pub const MAX_SESSION_LIFETIME_NS: i64 = 12 * 3_600 * 1_000_000_000;
pub const AUDIT_RETENTION_WINDOW_NS: i64 = 365 * NANOS_PER_DAY;

pub const MIN_RETENTION_DAYS: u16 = 1;
pub const MAX_RETENTION_DAYS: u16 = 3_650;
pub const MAX_RESTRICTED_RAW_RETENTION_DAYS: u16 = 7;
pub const DEFAULT_AUDIT_RETENTION_DAYS: u16 = 365;

pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_PASSWORD_HASH_BYTES: usize = 256;
pub const MAX_TOTP_ENVELOPE_BYTES: usize = 256;
pub const MAX_KEY_ID_BYTES: usize = 64;
pub const MAX_RECOVERY_CODES: usize = 16;
pub const MAX_TEAM_MEMBERS: usize = 256;
pub const MAX_TEAM_PROJECTS: usize = 128;
pub const MAX_TOKEN_PROJECTS: usize = 128;
pub const MAX_ELEVATION_ORGS: usize = 32;
pub const MAX_ALLOWED_ORIGINS: usize = 16;
pub const MAX_ORIGIN_BYTES: usize = 256;
pub const MAX_TEMPLATES: usize = 32;
pub const MAX_TEMPLATE_FIELDS: usize = 16;
pub const MAX_ALLOWED_VALUES: usize = 32;
pub const MAX_FIELD_VALUE_BYTES: usize = 64;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_RATIONALE_BYTES: usize = 256;
pub const MAX_RESTRICTED_RAW_BYTES: u32 = 65_536;

// Key prefix bytes inside `RegistryLedger` (1 byte tag + canonical key bytes).
const KEY_BOOTSTRAP: u8 = b'B';
const KEY_ORG: u8 = b'O';
const KEY_PROJECT: u8 = b'P';
const KEY_TEAM: u8 = b'T';
const KEY_USER: u8 = b'U';
const KEY_MEMBERSHIP: u8 = b'M';
const KEY_ROLE_GRANT: u8 = b'G';
const KEY_SESSION: u8 = b'S';
const KEY_TOTP: u8 = b'F';
const KEY_API_TOKEN: u8 = b'K';
const KEY_ELEVATION: u8 = b'E';
const KEY_SOURCE: u8 = b'C';
const KEY_TYPED_POLICY: u8 = b'Y';
const KEY_RESTRICTED_READER: u8 = b'R';
const KEY_RETENTION: u8 = b'D';
const KEY_AUDIT_GLOBAL_HWM: u8 = b'H';
const KEY_AUDIT_ORG_HWM: u8 = b'A';

const FINGERPRINT_DOMAIN: &[u8] = b"sp-auth/visibility-fingerprint/v1";

// ------------------------------------------------------------------------------------------------
// Permission Wire Codec (matches `sp-auth/src/scope.rs` codes verbatim)
// ------------------------------------------------------------------------------------------------

/// Stable 1-byte code for [`Permission`], identical to `sp-auth`'s visibility fingerprint input.
pub const fn permission_to_code(p: Permission) -> u8 {
    match p {
        Permission::TelemetryRead => 0,
        Permission::TelemetryIngest => 1,
        Permission::RawRead => 2,
        Permission::ArtifactsRead => 3,
        Permission::ArtifactsWrite => 4,
        Permission::ReplayRead => 5,
        Permission::ProfilesRead => 6,
        Permission::IssuesWrite => 7,
        Permission::IncidentsWrite => 8,
        Permission::RulesWrite => 9,
        Permission::PolicyWrite => 10,
        Permission::OrgAdmin => 11,
        Permission::InstanceAdmin => 12,
    }
}

/// Decodes a 1-byte [`Permission`] code.
pub const fn permission_from_code(code: u8) -> Option<Permission> {
    match code {
        0 => Some(Permission::TelemetryRead),
        1 => Some(Permission::TelemetryIngest),
        2 => Some(Permission::RawRead),
        3 => Some(Permission::ArtifactsRead),
        4 => Some(Permission::ArtifactsWrite),
        5 => Some(Permission::ReplayRead),
        6 => Some(Permission::ProfilesRead),
        7 => Some(Permission::IssuesWrite),
        8 => Some(Permission::IncidentsWrite),
        9 => Some(Permission::RulesWrite),
        10 => Some(Permission::PolicyWrite),
        11 => Some(Permission::OrgAdmin),
        12 => Some(Permission::InstanceAdmin),
        _ => None,
    }
}

pub(crate) fn encode_permissions(out: &mut Vec<u8>, perms: &BTreeSet<Permission>) {
    out.push(perms.len() as u8);
    for &p in perms {
        out.push(permission_to_code(p));
    }
}

pub(crate) fn decode_permissions(
    src: &[u8],
    pos: &mut usize,
) -> Result<BTreeSet<Permission>, CommandError> {
    let n = read_u8(src, pos)? as usize;
    if n > Permission::ALL.len() {
        return Err(CommandError::InvalidField("permissions_len"));
    }
    let mut set = BTreeSet::new();
    for _ in 0..n {
        let p = permission_from_code(read_u8(src, pos)?)
            .ok_or(CommandError::InvalidField("permission_code"))?;
        if !set.insert(p) {
            return Err(CommandError::InvalidField("duplicate_permission"));
        }
    }
    Ok(set)
}

pub(crate) fn encode_id_set(out: &mut Vec<u8>, ids: &BTreeSet<Id>) {
    out.extend_from_slice(&(ids.len() as u16).to_le_bytes());
    for id in ids {
        out.extend_from_slice(id.as_bytes());
    }
}

pub(crate) fn decode_id_set(
    src: &[u8],
    pos: &mut usize,
    limit: usize,
    kind: &'static str,
) -> Result<BTreeSet<Id>, CommandError> {
    let n = read_u16(src, pos)? as usize;
    if n > limit {
        return Err(CommandError::Oversized {
            kind,
            len: n,
            limit,
        });
    }
    let mut set = BTreeSet::new();
    for _ in 0..n {
        if !set.insert(read_id(src, pos)?) {
            return Err(CommandError::InvalidField("duplicate_id"));
        }
    }
    Ok(set)
}

fn read_fixed_64(src: &[u8], pos: &mut usize) -> Result<[u8; 64], CommandError> {
    if *pos + 64 > src.len() {
        return Err(CommandError::Truncated);
    }
    let mut b = [0u8; 64];
    b.copy_from_slice(&src[*pos..*pos + 64]);
    *pos += 64;
    Ok(b)
}

/// Validates an exact HTTPS origin (`https://host[:port]`, no wildcard, no path/query/fragment).
pub fn validate_https_origin(origin: &str) -> bool {
    if origin.len() > MAX_ORIGIN_BYTES {
        return false;
    }
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'*' | b'@' | b'\\'))
    {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return false;
        };
        let ipv6 = &after_open[..close_idx];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            || !ipv6.contains(':')
        {
            return false;
        }
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ipv6, port)
    } else if let Some((h, p)) = rest.split_once(':') {
        if p.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (rest, None)
    };
    if host.is_empty() {
        return false;
    }
    if !rest.starts_with('[') {
        if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
            return false;
        }
        for label in host.split('.') {
            if label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        match port_str.parse::<u16>() {
            Ok(p) if p >= 1 => {}
            _ => return false,
        }
    }
    true
}

// ------------------------------------------------------------------------------------------------
// Action Permission Matrix (`O20-1`)
// ------------------------------------------------------------------------------------------------

/// Closed workflow/admin action kinds checked by [`action_authorized`] (`O20-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkflowAction {
    /// Any incident mutation on `project` (requires `incidents.write` or `org.admin`).
    IncidentAction { project: Id },
    /// Any error-issue mutation on `project` (requires `issues.write` or `org.admin`).
    IssueAction { project: Id },
    /// Grouping-policy migration on `project` (requires `issues.write` AND `policy.write`, or `org.admin`).
    GroupingMigration { project: Id },
    /// Organization-wide administrative action (requires `org.admin`).
    OrgAdminAction,
}

/// Pure action permission matrix check (`O20-1`):
/// * Incident actions require `incidents.write` on the target project (or `org.admin`).
/// * Issue actions require `issues.write` on the target project (or `org.admin`).
/// * Grouping migration additionally requires `policy.write` alongside `issues.write` (or `org.admin`).
/// * `org.admin` holds all org actions.
/// * `rules.write` alone authorizes NO incident, issue, grouping, or org-admin action.
pub fn action_authorized(scope: &Scope, action: WorkflowAction) -> bool {
    let is_org_admin = |project: Option<Id>| {
        scope.allows(scope.org(), Permission::OrgAdmin)
            || project.is_some_and(|p| scope.allows(p, Permission::OrgAdmin))
    };
    match action {
        WorkflowAction::IncidentAction { project } => {
            is_org_admin(Some(project)) || scope.allows(project, Permission::IncidentsWrite)
        }
        WorkflowAction::IssueAction { project } => {
            is_org_admin(Some(project)) || scope.allows(project, Permission::IssuesWrite)
        }
        WorkflowAction::GroupingMigration { project } => {
            is_org_admin(Some(project))
                || (scope.allows(project, Permission::IssuesWrite)
                    && scope.allows(project, Permission::PolicyWrite))
        }
        WorkflowAction::OrgAdminAction => is_org_admin(None),
    }
}

// ------------------------------------------------------------------------------------------------
// Retention Kind & Resolution (`O21-1`)
// ------------------------------------------------------------------------------------------------

/// Closed target of an audited org or project retention override (`O21-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RetentionKind {
    Signal(Signal),
    RestrictedRaw,
    Audit,
}

impl RetentionKind {
    pub fn encode(self, out: &mut Vec<u8>) {
        match self {
            RetentionKind::Signal(s) => {
                out.push(1);
                out.push(s.code());
            }
            RetentionKind::RestrictedRaw => {
                out.push(2);
                out.push(0);
            }
            RetentionKind::Audit => {
                out.push(3);
                out.push(0);
            }
        }
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<RetentionKind, CommandError> {
        let tag = read_u8(src, pos)?;
        let sub = read_u8(src, pos)?;
        match tag {
            1 => Ok(RetentionKind::Signal(
                Signal::from_code(sub).ok_or(CommandError::InvalidField("retention_signal"))?,
            )),
            2 if sub == 0 => Ok(RetentionKind::RestrictedRaw),
            3 if sub == 0 => Ok(RetentionKind::Audit),
            _ => Err(CommandError::InvalidField("retention_kind")),
        }
    }
}

/// Design §12 retention defaults per signal/kind (`docs/privacy/retention.md`).
pub const fn default_retention_days(kind: RetentionKind) -> u16 {
    match kind {
        RetentionKind::Signal(Signal::Metric)
        | RetentionKind::Signal(Signal::Log)
        | RetentionKind::Signal(Signal::Span)
        | RetentionKind::Signal(Signal::Capability)
        | RetentionKind::Signal(Signal::Loss) => 14,
        RetentionKind::Signal(Signal::Error)
        | RetentionKind::Signal(Signal::JobAttempt)
        | RetentionKind::Signal(Signal::Condition) => 90,
        RetentionKind::Signal(Signal::ReplayChunk)
        | RetentionKind::Signal(Signal::ProfileChunk) => 7,
        RetentionKind::RestrictedRaw => 1,
        RetentionKind::Audit => DEFAULT_AUDIT_RETENTION_DAYS,
    }
}

/// Validates retention day bounds for `kind` (`1..=3650`, `restricted_raw <= 7`, `audit >= 365`).
pub fn validate_retention_override(
    project: Option<Id>,
    kind: RetentionKind,
    days: u16,
) -> Result<(), CommandError> {
    match kind {
        RetentionKind::Signal(_) => {
            if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
                return Err(CommandError::InvalidField("retention_days"));
            }
        }
        RetentionKind::RestrictedRaw => {
            if !(MIN_RETENTION_DAYS..=MAX_RESTRICTED_RAW_RETENTION_DAYS).contains(&days) {
                return Err(CommandError::InvalidField("restricted_raw_retention_days"));
            }
        }
        RetentionKind::Audit => {
            if project.is_some() {
                return Err(CommandError::InvalidField("audit_retention_org_only"));
            }
            if !(DEFAULT_AUDIT_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
                return Err(CommandError::InvalidField("audit_retention_days"));
            }
        }
    }
    Ok(())
}

/// Resolves effective retention days for `(org, project, kind)` from defaults + audited org/project
/// overrides (project override takes precedence over org override, then design default).
/// NEVER consults source-policy day counts (`O21-1`).
pub fn resolve_retention_days(
    state: &ControlState,
    org: Id,
    project: Id,
    kind: RetentionKind,
) -> u16 {
    if let Some(proj) = state
        .registry()
        .retention_override(org, Some(project), kind)
    {
        return proj.days;
    }
    if let Some(org_ov) = state.registry().retention_override(org, None, kind) {
        return org_ov.days;
    }
    default_retention_days(kind)
}

/// Computes exact per-signal receipt deadlines (`now_ns + resolved_days * NANOS_PER_DAY`) from
/// resolved org/project retention settings (defaults + audited overrides), NEVER from source-policy
/// day counts (`O21-1`).
pub fn resolve_retention_deadlines(
    state: &ControlState,
    org: Id,
    project: Id,
    signal_kinds: &[Signal],
    now_ns: i64,
) -> BTreeMap<Signal, i64> {
    let mut out = BTreeMap::new();
    for &sig in signal_kinds {
        let days = resolve_retention_days(state, org, project, RetentionKind::Signal(sig));
        let deadline = now_ns.saturating_add(i64::from(days).saturating_mul(NANOS_PER_DAY));
        out.insert(sig, deadline);
    }
    out
}

/// Computes the exact receipt deadline for a `restricted_raw` source from resolved org/project
/// `RetentionKind::RestrictedRaw` settings (default 1 day, audited override <= 7 days), NEVER from
/// source-policy day counts (`O21-1`).
pub fn resolve_restricted_raw_deadline(
    state: &ControlState,
    org: Id,
    project: Id,
    now_ns: i64,
) -> i64 {
    let days = resolve_retention_days(state, org, project, RetentionKind::RestrictedRaw)
        .min(MAX_RESTRICTED_RAW_RETENTION_DAYS);
    now_ns.saturating_add(i64::from(days).saturating_mul(NANOS_PER_DAY))
}

/// Produces the fixed `[i64; SIGNALS]` deadline array matching `sp_model::Receipt::deadlines`
/// (`0` for absent signals, resolved deadline for present signals; `restricted_raw` logs use
/// resolved `RestrictedRaw` retention, NEVER source-policy day counts, `O21-1`).
pub fn resolve_receipt_deadlines_array(
    state: &ControlState,
    org: Id,
    project: Id,
    signal_kinds: &[Signal],
    is_restricted_raw: bool,
    now_ns: i64,
) -> [i64; SIGNALS] {
    let mut deadlines = [0i64; SIGNALS];
    for &sig in signal_kinds {
        let d = if is_restricted_raw && sig == Signal::Log {
            resolve_restricted_raw_deadline(state, org, project, now_ns)
        } else {
            let days = resolve_retention_days(state, org, project, RetentionKind::Signal(sig));
            now_ns.saturating_add(i64::from(days).saturating_mul(NANOS_PER_DAY))
        };
        deadlines[usize::from(sig.code())] = d;
    }
    deadlines
}

// ------------------------------------------------------------------------------------------------
// Source Policy & Credential Types (`P-ingest-3`, `O14-1`)
// ------------------------------------------------------------------------------------------------

/// Source onboarding transport class (`private` server/agent vs `browser` SDK, `P-ingest-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SourceKind {
    Private = 1,
    Browser = 2,
}

impl SourceKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<SourceKind> {
        match code {
            1 => Some(SourceKind::Private),
            2 => Some(SourceKind::Browser),
            _ => None,
        }
    }
}

/// Source capture policy class (`structured` default vs named `restricted_raw`, `P-ingest-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SourceClassPolicy {
    Structured = 1,
    RestrictedRaw = 2,
}

impl SourceClassPolicy {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<SourceClassPolicy> {
        match code {
            1 => Some(SourceClassPolicy::Structured),
            2 => Some(SourceClassPolicy::RestrictedRaw),
            _ => None,
        }
    }
}

/// One typed field declared inside a [`LogTemplateSpec`] (`P-ingest-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateFieldSpec {
    pub name: String,
    pub field_type: String,
    pub allowed_values: Vec<String>,
    pub restricted_raw: bool,
}

impl TemplateFieldSpec {
    pub fn validate(&self, class: SourceClassPolicy) -> Result<(), CommandError> {
        if self.name.is_empty() || self.name.len() > MAX_FIELD_VALUE_BYTES {
            return Err(CommandError::InvalidField("template_field_name"));
        }
        if self.field_type.is_empty() || self.field_type.len() > 32 {
            return Err(CommandError::InvalidField("template_field_type"));
        }
        if self.allowed_values.len() > MAX_ALLOWED_VALUES {
            return Err(CommandError::Oversized {
                kind: "template_allowed_values",
                len: self.allowed_values.len(),
                limit: MAX_ALLOWED_VALUES,
            });
        }
        let mut seen_vals = BTreeSet::new();
        for v in &self.allowed_values {
            if v.is_empty() || v.len() > MAX_FIELD_VALUE_BYTES || !seen_vals.insert(v.as_str()) {
                return Err(CommandError::InvalidField("template_allowed_value"));
            }
        }
        if self.restricted_raw && class != SourceClassPolicy::RestrictedRaw {
            return Err(CommandError::InvalidField(
                "restricted_raw_field_in_structured_policy",
            ));
        }
        if self.restricted_raw && !self.allowed_values.is_empty() {
            return Err(CommandError::InvalidField(
                "restricted_raw_field_must_have_no_allowlist",
            ));
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.name);
        push_str(out, &self.field_type);
        out.extend_from_slice(&(self.allowed_values.len() as u16).to_le_bytes());
        for v in &self.allowed_values {
            push_str(out, v);
        }
        out.push(u8::from(self.restricted_raw));
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<TemplateFieldSpec, CommandError> {
        let name = read_str(src, pos, MAX_FIELD_VALUE_BYTES, "template_field_name")?;
        let field_type = read_str(src, pos, 32, "template_field_type")?;
        let n = read_u16(src, pos)? as usize;
        if n > MAX_ALLOWED_VALUES {
            return Err(CommandError::Oversized {
                kind: "template_allowed_values",
                len: n,
                limit: MAX_ALLOWED_VALUES,
            });
        }
        let mut allowed_values = Vec::with_capacity(n);
        for _ in 0..n {
            allowed_values.push(read_str(
                src,
                pos,
                MAX_FIELD_VALUE_BYTES,
                "template_allowed_value",
            )?);
        }
        let restricted_raw = read_bool(src, pos)?;
        Ok(TemplateFieldSpec {
            name,
            field_type,
            allowed_values,
            restricted_raw,
        })
    }
}

/// One registered log template revision inside a [`TypedSourcePolicyRecord`] (`P-ingest-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogTemplateSpec {
    pub template_id: String,
    pub revision: u64,
    pub pattern: String,
    pub fields: Vec<TemplateFieldSpec>,
}

impl LogTemplateSpec {
    pub fn validate(&self, class: SourceClassPolicy) -> Result<(), CommandError> {
        if self.template_id.is_empty() || self.template_id.len() > MAX_FIELD_VALUE_BYTES {
            return Err(CommandError::InvalidField("template_id"));
        }
        if self.revision == 0 {
            return Err(CommandError::InvalidField("template_revision"));
        }
        if self.pattern.is_empty() || self.pattern.len() > MAX_PATTERN_BYTES {
            return Err(CommandError::InvalidField("template_pattern"));
        }
        if self.fields.len() > MAX_TEMPLATE_FIELDS {
            return Err(CommandError::Oversized {
                kind: "template_fields",
                len: self.fields.len(),
                limit: MAX_TEMPLATE_FIELDS,
            });
        }
        let mut seen_fields = BTreeSet::new();
        for f in &self.fields {
            f.validate(class)?;
            if !seen_fields.insert(f.name.as_str()) {
                return Err(CommandError::InvalidField("duplicate_template_field"));
            }
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.template_id);
        out.extend_from_slice(&self.revision.to_le_bytes());
        push_str(out, &self.pattern);
        out.extend_from_slice(&(self.fields.len() as u16).to_le_bytes());
        for f in &self.fields {
            f.encode(out);
        }
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<LogTemplateSpec, CommandError> {
        let template_id = read_str(src, pos, MAX_FIELD_VALUE_BYTES, "template_id")?;
        let revision = read_u64(src, pos)?;
        let pattern = read_str(src, pos, MAX_PATTERN_BYTES, "template_pattern")?;
        let n = read_u16(src, pos)? as usize;
        if n > MAX_TEMPLATE_FIELDS {
            return Err(CommandError::Oversized {
                kind: "template_fields",
                len: n,
                limit: MAX_TEMPLATE_FIELDS,
            });
        }
        let mut fields = Vec::with_capacity(n);
        for _ in 0..n {
            fields.push(TemplateFieldSpec::decode(src, pos)?);
        }
        Ok(LogTemplateSpec {
            template_id,
            revision,
            pattern,
            fields,
        })
    }
}

/// Mandatory metadata for a named `restricted_raw` source policy (`P-ingest-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictedRawPolicySpec {
    pub owner: Id,
    pub rationale: String,
    pub expires_at_ns: i64,
    pub max_bytes: u32,
    pub retention_days: u16,
}

impl RestrictedRawPolicySpec {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.rationale.trim().is_empty() || self.rationale.len() > MAX_RATIONALE_BYTES {
            return Err(CommandError::InvalidField("restricted_raw_rationale"));
        }
        if self.expires_at_ns <= 0 {
            return Err(CommandError::InvalidField("restricted_raw_expiry"));
        }
        if self.max_bytes == 0 || self.max_bytes > MAX_RESTRICTED_RAW_BYTES {
            return Err(CommandError::InvalidField("restricted_raw_max_bytes"));
        }
        if !(MIN_RETENTION_DAYS..=MAX_RESTRICTED_RAW_RETENTION_DAYS).contains(&self.retention_days)
        {
            return Err(CommandError::InvalidField("restricted_raw_retention_days"));
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.owner.as_bytes());
        push_str(out, &self.rationale);
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.extend_from_slice(&self.max_bytes.to_le_bytes());
        out.extend_from_slice(&self.retention_days.to_le_bytes());
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<RestrictedRawPolicySpec, CommandError> {
        let owner = read_id(src, pos)?;
        let rationale = read_str(src, pos, MAX_RATIONALE_BYTES, "restricted_raw_rationale")?;
        let expires_at_ns = read_i64(src, pos)?;
        let max_bytes = read_u32(src, pos)?;
        let retention_days = read_u16(src, pos)?;
        Ok(RestrictedRawPolicySpec {
            owner,
            rationale,
            expires_at_ns,
            max_bytes,
            retention_days,
        })
    }
}

/// Ed25519 signing envelope metadata attached to a published typed source policy (`P-ingest-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519SigningMeta {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
    pub signed_at_ns: i64,
}

impl Ed25519SigningMeta {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.key_id.is_empty() || self.key_id.len() > MAX_KEY_ID_BYTES {
            return Err(CommandError::InvalidField("signing_key_id"));
        }
        if self.public_key == [0u8; 32] {
            return Err(CommandError::InvalidField("signing_public_key"));
        }
        if self.signature == [0u8; 64] {
            return Err(CommandError::InvalidField("signing_signature"));
        }
        if self.signed_at_ns <= 0 {
            return Err(CommandError::InvalidField("signing_signed_at_ns"));
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.key_id);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.signed_at_ns.to_le_bytes());
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<Ed25519SigningMeta, CommandError> {
        let key_id = read_str(src, pos, MAX_KEY_ID_BYTES, "signing_key_id")?;
        let public_key = read_fixed_32(src, pos)?;
        let signature = read_fixed_64(src, pos)?;
        let signed_at_ns = read_i64(src, pos)?;
        Ok(Ed25519SigningMeta {
            key_id,
            public_key,
            signature,
            signed_at_ns,
        })
    }
}

/// Computes the exact wire size of a [`TypedSourcePolicyRecord`] encoded for [`RegistryLedger`].
pub(crate) fn typed_policy_encoded_size(
    allowed_signals: &[Signal],
    templates: &[LogTemplateSpec],
    restricted_raw: Option<&RestrictedRawPolicySpec>,
    signing: &Ed25519SigningMeta,
) -> usize {
    let mut len = 16 + 16 + 16 + 8 + 32 + 1 + 1 + allowed_signals.len() + 2;
    for t in templates {
        len = len
            .saturating_add(2)
            .saturating_add(t.template_id.len())
            .saturating_add(8)
            .saturating_add(2)
            .saturating_add(t.pattern.len())
            .saturating_add(2);
        for f in &t.fields {
            len = len
                .saturating_add(2)
                .saturating_add(f.name.len())
                .saturating_add(2)
                .saturating_add(f.field_type.len())
                .saturating_add(2)
                .saturating_add(1);
            for v in &f.allowed_values {
                len = len.saturating_add(2).saturating_add(v.len());
            }
        }
    }
    len = len.saturating_add(1);
    if let Some(spec) = restricted_raw {
        len = len
            .saturating_add(16 + 2 + 8 + 4 + 2)
            .saturating_add(spec.rationale.len());
    }
    len = len
        .saturating_add(2)
        .saturating_add(2)
        .saturating_add(signing.key_id.len())
        .saturating_add(32 + 64 + 8)
        .saturating_add(32);
    len
}

/// Validates a typed policy body before encoding or apply (`P-ingest-3`).
#[allow(clippy::too_many_arguments)]
pub fn validate_typed_policy_spec(
    policy_revision: u64,
    class: SourceClassPolicy,
    allowed_signals: &[Signal],
    templates: &[LogTemplateSpec],
    restricted_raw: Option<&RestrictedRawPolicySpec>,
    source_policy_days: u16,
    signing: &Ed25519SigningMeta,
) -> Result<(), CommandError> {
    if policy_revision == 0 {
        return Err(CommandError::InvalidField("policy_revision"));
    }
    if allowed_signals.is_empty() || allowed_signals.len() > SIGNALS {
        return Err(CommandError::InvalidField("allowed_signals"));
    }
    let mut seen_signals = BTreeSet::new();
    for &sig in allowed_signals {
        if !seen_signals.insert(sig) {
            return Err(CommandError::InvalidField("duplicate_allowed_signal"));
        }
    }
    if templates.len() > MAX_TEMPLATES {
        return Err(CommandError::Oversized {
            kind: "templates",
            len: templates.len(),
            limit: MAX_TEMPLATES,
        });
    }
    let mut seen_templates = BTreeSet::new();
    for t in templates {
        t.validate(class)?;
        if !seen_templates.insert(t.template_id.as_str()) {
            return Err(CommandError::InvalidField("duplicate_template_id"));
        }
    }
    signing.validate()?;
    let encoded_len =
        typed_policy_encoded_size(allowed_signals, templates, restricted_raw, signing);
    if encoded_len > RegistryLedger::MAX_VALUE_BYTES {
        return Err(CommandError::Oversized {
            kind: "typed_policy_record",
            len: encoded_len,
            limit: RegistryLedger::MAX_VALUE_BYTES,
        });
    }
    match class {
        SourceClassPolicy::Structured => {
            if restricted_raw.is_some() {
                return Err(CommandError::InvalidField(
                    "structured_policy_forbids_restricted_raw_spec",
                ));
            }
            if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&source_policy_days) {
                return Err(CommandError::InvalidField("source_policy_days"));
            }
        }
        SourceClassPolicy::RestrictedRaw => {
            let Some(spec) = restricted_raw else {
                return Err(CommandError::InvalidField("missing_restricted_raw_spec"));
            };
            spec.validate()?;
            if !(MIN_RETENTION_DAYS..=MAX_RESTRICTED_RAW_RETENTION_DAYS)
                .contains(&source_policy_days)
            {
                return Err(CommandError::InvalidField(
                    "restricted_raw_source_policy_days",
                ));
            }
            for &sig in allowed_signals {
                if !matches!(sig, Signal::Log | Signal::Capability | Signal::Loss) {
                    return Err(CommandError::InvalidField("restricted_raw_allowed_signals"));
                }
            }
            let has_raw_field = templates
                .iter()
                .any(|t| t.fields.iter().any(|f| f.restricted_raw));
            if !has_raw_field {
                return Err(CommandError::InvalidField(
                    "restricted_raw_requires_raw_template_field",
                ));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Persisted Registry Record Schemas
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapRecord {
    pub bootstrap_token_hash: [u8; 32],
    pub admin_user_id: Id,
    pub admin_email: String,
    pub bootstrapped_at_ns: i64,
    pub version: u64,
}

impl BootstrapRecord {
    pub fn key_bytes() -> Vec<u8> {
        vec![KEY_BOOTSTRAP]
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80 + self.admin_email.len());
        out.extend_from_slice(&self.bootstrap_token_hash);
        out.extend_from_slice(self.admin_user_id.as_bytes());
        push_str(&mut out, &self.admin_email);
        out.extend_from_slice(&self.bootstrapped_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<BootstrapRecord, CommandError> {
        let mut pos = 0usize;
        let rec = BootstrapRecord {
            bootstrap_token_hash: read_fixed_32(src, &mut pos)?,
            admin_user_id: read_id(src, &mut pos)?,
            admin_email: read_str(src, &mut pos, MAX_NAME_BYTES, "admin_email")?,
            bootstrapped_at_ns: read_i64(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgRecord {
    pub org: Id,
    pub name: String,
    pub enabled: bool,
    pub version: u64,
}

impl OrgRecord {
    pub fn key_bytes(org: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(17);
        k.push(KEY_ORG);
        k.extend_from_slice(org.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.name.len());
        out.extend_from_slice(self.org.as_bytes());
        push_str(&mut out, &self.name);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<OrgRecord, CommandError> {
        let mut pos = 0usize;
        let rec = OrgRecord {
            org: read_id(src, &mut pos)?,
            name: read_str(src, &mut pos, MAX_NAME_BYTES, "org_name")?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectRecord {
    pub org: Id,
    pub project: Id,
    pub name: String,
    pub enabled: bool,
    pub version: u64,
}

impl ProjectRecord {
    pub fn key_bytes(org: Id, project: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_PROJECT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + self.name.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        push_str(&mut out, &self.name);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ProjectRecord, CommandError> {
        let mut pos = 0usize;
        let rec = ProjectRecord {
            org: read_id(src, &mut pos)?,
            project: read_id(src, &mut pos)?,
            name: read_str(src, &mut pos, MAX_NAME_BYTES, "project_name")?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub user: Id,
    pub email: String,
    pub password_hash: Vec<u8>,
    pub instance_admin: bool,
    pub enabled: bool,
    pub version: u64,
}

impl UserRecord {
    pub fn key_bytes(user: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(17);
        k.push(KEY_USER);
        k.extend_from_slice(user.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.email.len() + self.password_hash.len());
        out.extend_from_slice(self.user.as_bytes());
        push_str(&mut out, &self.email);
        push_bytes(&mut out, &self.password_hash);
        out.push(u8::from(self.instance_admin));
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<UserRecord, CommandError> {
        let mut pos = 0usize;
        let rec = UserRecord {
            user: read_id(src, &mut pos)?,
            email: read_str(src, &mut pos, MAX_NAME_BYTES, "user_email")?,
            password_hash: read_bytes(src, &mut pos, MAX_PASSWORD_HASH_BYTES, "password_hash")?,
            instance_admin: read_bool(src, &mut pos)?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamRecord {
    pub org: Id,
    pub team: Id,
    pub name: String,
    pub members: BTreeSet<Id>,
    pub projects: BTreeSet<Id>,
    pub permissions: BTreeSet<Permission>,
    pub enabled: bool,
    pub version: u64,
}

impl TeamRecord {
    pub fn key_bytes(org: Id, team: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_TEAM);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(team.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.name.len() + self.members.len() * 16 + self.projects.len() * 16,
        );
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.team.as_bytes());
        push_str(&mut out, &self.name);
        encode_id_set(&mut out, &self.members);
        encode_id_set(&mut out, &self.projects);
        encode_permissions(&mut out, &self.permissions);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<TeamRecord, CommandError> {
        let mut pos = 0usize;
        let rec = TeamRecord {
            org: read_id(src, &mut pos)?,
            team: read_id(src, &mut pos)?,
            name: read_str(src, &mut pos, MAX_NAME_BYTES, "team_name")?,
            members: decode_id_set(src, &mut pos, MAX_TEAM_MEMBERS, "team_members")?,
            projects: decode_id_set(src, &mut pos, MAX_TEAM_PROJECTS, "team_projects")?,
            permissions: decode_permissions(src, &mut pos)?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipRecord {
    pub org: Id,
    pub user: Id,
    pub org_admin: bool,
    pub active: bool,
    pub version: u64,
}

impl MembershipRecord {
    pub fn key_bytes(org: Id, user: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_MEMBERSHIP);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(user.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(42);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.user.as_bytes());
        out.push(u8::from(self.org_admin));
        out.push(u8::from(self.active));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<MembershipRecord, CommandError> {
        let mut pos = 0usize;
        let rec = MembershipRecord {
            org: read_id(src, &mut pos)?,
            user: read_id(src, &mut pos)?,
            org_admin: read_bool(src, &mut pos)?,
            active: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleGrantRecord {
    pub org: Id,
    pub project: Id,
    pub principal: Id,
    pub permissions: BTreeSet<Permission>,
    pub enabled: bool,
    pub version: u64,
}

impl RoleGrantRecord {
    pub fn key_bytes(org: Id, project: Id, principal: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_ROLE_GRANT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(principal.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        encode_permissions(&mut out, &self.permissions);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<RoleGrantRecord, CommandError> {
        let mut pos = 0usize;
        let rec = RoleGrantRecord {
            org: read_id(src, &mut pos)?,
            project: read_id(src, &mut pos)?,
            principal: read_id(src, &mut pos)?,
            permissions: decode_permissions(src, &mut pos)?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub principal: Id,
    pub session_id: Id,
    pub session_token_hash: [u8; 32],
    pub csrf_token_hash: [u8; 32],
    pub created_at_ns: i64,
    pub auth_at_ns: i64,
    pub expires_at_ns: i64,
    pub revoked: bool,
    pub rotated_to: Option<Id>,
    pub version: u64,
}

impl SessionRecord {
    pub fn key_bytes(principal: Id, session_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_SESSION);
        k.extend_from_slice(principal.as_bytes());
        k.extend_from_slice(session_id.as_bytes());
        k
    }

    pub fn is_active_at(&self, now_ns: i64) -> bool {
        !self.revoked && now_ns < self.expires_at_ns
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(148);
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(&self.session_token_hash);
        out.extend_from_slice(&self.csrf_token_hash);
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.auth_at_ns.to_le_bytes());
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.push(u8::from(self.revoked));
        match self.rotated_to {
            None => out.push(0),
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
        }
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<SessionRecord, CommandError> {
        let mut pos = 0usize;
        let principal = read_id(src, &mut pos)?;
        let session_id = read_id(src, &mut pos)?;
        let session_token_hash = read_fixed_32(src, &mut pos)?;
        let csrf_token_hash = read_fixed_32(src, &mut pos)?;
        let created_at_ns = read_i64(src, &mut pos)?;
        let auth_at_ns = read_i64(src, &mut pos)?;
        let expires_at_ns = read_i64(src, &mut pos)?;
        let revoked = read_bool(src, &mut pos)?;
        let rotated_to = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(SessionRecord {
            principal,
            session_id,
            session_token_hash,
            csrf_token_hash,
            created_at_ns,
            auth_at_ns,
            expires_at_ns,
            revoked,
            rotated_to,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpRecord {
    pub principal: Id,
    pub encrypted_secret_envelope: Vec<u8>,
    pub key_id: String,
    pub enabled: bool,
    pub last_used_step: u64,
    pub recovery_code_hashes: Vec<[u8; 32]>,
    pub consumed_recovery_hashes: Vec<[u8; 32]>,
    pub version: u64,
}

impl TotpRecord {
    pub fn key_bytes(principal: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(17);
        k.push(KEY_TOTP);
        k.extend_from_slice(principal.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.encrypted_secret_envelope.len()
                + self.key_id.len()
                + (self.recovery_code_hashes.len() + self.consumed_recovery_hashes.len()) * 32,
        );
        out.extend_from_slice(self.principal.as_bytes());
        push_bytes(&mut out, &self.encrypted_secret_envelope);
        push_str(&mut out, &self.key_id);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.last_used_step.to_le_bytes());
        out.push(self.recovery_code_hashes.len() as u8);
        for h in &self.recovery_code_hashes {
            out.extend_from_slice(h);
        }
        out.push(self.consumed_recovery_hashes.len() as u8);
        for h in &self.consumed_recovery_hashes {
            out.extend_from_slice(h);
        }
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<TotpRecord, CommandError> {
        let mut pos = 0usize;
        let principal = read_id(src, &mut pos)?;
        let encrypted_secret_envelope =
            read_bytes(src, &mut pos, MAX_TOTP_ENVELOPE_BYTES, "totp_envelope")?;
        let key_id = read_str(src, &mut pos, MAX_KEY_ID_BYTES, "totp_key_id")?;
        let enabled = read_bool(src, &mut pos)?;
        let last_used_step = read_u64(src, &mut pos)?;
        let n_rem = read_u8(src, &mut pos)? as usize;
        if n_rem > MAX_RECOVERY_CODES {
            return Err(CommandError::Oversized {
                kind: "recovery_codes",
                len: n_rem,
                limit: MAX_RECOVERY_CODES,
            });
        }
        let mut recovery_code_hashes = Vec::with_capacity(n_rem);
        for _ in 0..n_rem {
            recovery_code_hashes.push(read_fixed_32(src, &mut pos)?);
        }
        let n_con = read_u8(src, &mut pos)? as usize;
        if n_con > MAX_RECOVERY_CODES {
            return Err(CommandError::Oversized {
                kind: "consumed_recovery_codes",
                len: n_con,
                limit: MAX_RECOVERY_CODES,
            });
        }
        let mut consumed_recovery_hashes = Vec::with_capacity(n_con);
        for _ in 0..n_con {
            consumed_recovery_hashes.push(read_fixed_32(src, &mut pos)?);
        }
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(TotpRecord {
            principal,
            encrypted_secret_envelope,
            key_id,
            enabled,
            last_used_step,
            recovery_code_hashes,
            consumed_recovery_hashes,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiTokenRecord {
    pub org: Id,
    pub token_id: Id,
    pub principal: Id,
    /// Purpose-separated keyed HMAC-SHA256 hash ONLY (never plaintext secret).
    pub token_hash: [u8; 32],
    pub projects: BTreeSet<Id>,
    pub permissions: BTreeSet<Permission>,
    pub issued_at_ns: i64,
    pub expires_at_ns: i64,
    pub revoked: bool,
    pub version: u64,
}

impl ApiTokenRecord {
    pub fn key_bytes(org: Id, token_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_API_TOKEN);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(token_id.as_bytes());
        k
    }

    pub fn is_active_at(&self, now_ns: i64) -> bool {
        !self.revoked && now_ns < self.expires_at_ns
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.projects.len() * 16);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.token_id.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(&self.token_hash);
        encode_id_set(&mut out, &self.projects);
        encode_permissions(&mut out, &self.permissions);
        out.extend_from_slice(&self.issued_at_ns.to_le_bytes());
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.push(u8::from(self.revoked));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ApiTokenRecord, CommandError> {
        let mut pos = 0usize;
        let rec = ApiTokenRecord {
            org: read_id(src, &mut pos)?,
            token_id: read_id(src, &mut pos)?,
            principal: read_id(src, &mut pos)?,
            token_hash: read_fixed_32(src, &mut pos)?,
            projects: decode_id_set(src, &mut pos, MAX_TOKEN_PROJECTS, "token_projects")?,
            permissions: decode_permissions(src, &mut pos)?,
            issued_at_ns: read_i64(src, &mut pos)?,
            expires_at_ns: read_i64(src, &mut pos)?,
            revoked: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationGrantRecord {
    pub elevation_id: Id,
    pub principal: Id,
    pub session_id: Id,
    pub orgs: BTreeSet<Id>,
    pub audit_seq: u64,
    pub audit_id: Id,
    pub granted_at_ns: i64,
    pub expires_at_ns: i64,
    pub revoked: bool,
    pub reason: String,
    pub version: u64,
}

impl ElevationGrantRecord {
    pub fn key_bytes(elevation_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(17);
        k.push(KEY_ELEVATION);
        k.extend_from_slice(elevation_id.as_bytes());
        k
    }

    pub fn is_active_for(&self, principal: Id, session_id: Id, org: Id, now_ns: i64) -> bool {
        !self.revoked
            && self.principal == principal
            && self.session_id == session_id
            && self.orgs.contains(&org)
            && self.audit_seq > 0
            && now_ns >= self.granted_at_ns
            && now_ns < self.expires_at_ns
            && self.expires_at_ns.saturating_sub(self.granted_at_ns) <= MAX_ELEVATION_LIFETIME_NS
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.orgs.len() * 16 + self.reason.len());
        out.extend_from_slice(self.elevation_id.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        out.extend_from_slice(self.session_id.as_bytes());
        encode_id_set(&mut out, &self.orgs);
        out.extend_from_slice(&self.audit_seq.to_le_bytes());
        out.extend_from_slice(self.audit_id.as_bytes());
        out.extend_from_slice(&self.granted_at_ns.to_le_bytes());
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.push(u8::from(self.revoked));
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ElevationGrantRecord, CommandError> {
        let mut pos = 0usize;
        let rec = ElevationGrantRecord {
            elevation_id: read_id(src, &mut pos)?,
            principal: read_id(src, &mut pos)?,
            session_id: read_id(src, &mut pos)?,
            orgs: decode_id_set(src, &mut pos, MAX_ELEVATION_ORGS, "elevation_orgs")?,
            audit_seq: read_u64(src, &mut pos)?,
            audit_id: read_id(src, &mut pos)?,
            granted_at_ns: read_i64(src, &mut pos)?,
            expires_at_ns: read_i64(src, &mut pos)?,
            revoked: read_bool(src, &mut pos)?,
            reason: read_str(
                src,
                &mut pos,
                crate::audit::MAX_AUDIT_REASON_BYTES,
                "elevation_reason",
            )?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRecord {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub name: String,
    pub kind: SourceKind,
    pub class: SourceClassPolicy,
    pub allowed_origins: Vec<String>,
    /// Keyed HMAC-SHA256 hash ONLY (never plaintext source credential).
    pub credential_hash: [u8; 32],
    pub credential_revoked: bool,
    pub revoked: bool,
    pub revoked_at_ns: Option<i64>,
    pub active_policy_revision: u64,
    pub version: u64,
}

impl SourceRecord {
    pub fn key_bytes(org: Id, project: Id, source: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_SOURCE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(source.as_bytes());
        k
    }

    pub fn credential_active(&self) -> bool {
        !self.revoked && !self.credential_revoked
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(140 + self.name.len() + self.allowed_origins.len() * 32);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.source.as_bytes());
        push_str(&mut out, &self.name);
        out.push(self.kind.code());
        out.push(self.class.code());
        out.extend_from_slice(&(self.allowed_origins.len() as u16).to_le_bytes());
        for o in &self.allowed_origins {
            push_str(&mut out, o);
        }
        out.extend_from_slice(&self.credential_hash);
        out.push(u8::from(self.credential_revoked));
        out.push(u8::from(self.revoked));
        match self.revoked_at_ns {
            None => out.push(0),
            Some(ts) => {
                out.push(1);
                out.extend_from_slice(&ts.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.active_policy_revision.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<SourceRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let source = read_id(src, &mut pos)?;
        let name = read_str(src, &mut pos, MAX_NAME_BYTES, "source_name")?;
        let kind = SourceKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("source_kind"))?;
        let class = SourceClassPolicy::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("source_class"))?;
        let n_orig = read_u16(src, &mut pos)? as usize;
        if n_orig > MAX_ALLOWED_ORIGINS {
            return Err(CommandError::Oversized {
                kind: "allowed_origins",
                len: n_orig,
                limit: MAX_ALLOWED_ORIGINS,
            });
        }
        let mut allowed_origins = Vec::with_capacity(n_orig);
        for _ in 0..n_orig {
            allowed_origins.push(read_str(src, &mut pos, MAX_ORIGIN_BYTES, "origin")?);
        }
        let credential_hash = read_fixed_32(src, &mut pos)?;
        let credential_revoked = read_bool(src, &mut pos)?;
        let revoked = read_bool(src, &mut pos)?;
        let revoked_at_ns = if read_bool(src, &mut pos)? {
            Some(read_i64(src, &mut pos)?)
        } else {
            None
        };
        let active_policy_revision = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(SourceRecord {
            org,
            project,
            source,
            name,
            kind,
            class,
            allowed_origins,
            credential_hash,
            credential_revoked,
            revoked,
            revoked_at_ns,
            active_policy_revision,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedSourcePolicyRecord {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub policy_revision: u64,
    pub policy_hash: [u8; 32],
    pub class: SourceClassPolicy,
    pub allowed_signals: Vec<Signal>,
    pub templates: Vec<LogTemplateSpec>,
    pub restricted_raw: Option<RestrictedRawPolicySpec>,
    /// Informational day count carried on the source policy; NEVER used for receipt deadlines (`O21-1`).
    pub source_policy_days: u16,
    pub signing: Ed25519SigningMeta,
    pub byte_cap: u64,
    pub series_cap: u64,
    pub field_cap: u64,
    pub version: u64,
}

impl TypedSourcePolicyRecord {
    pub fn key_bytes(org: Id, project: Id, source: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_TYPED_POLICY);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(source.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(&self.policy_revision.to_le_bytes());
        out.extend_from_slice(&self.policy_hash);
        out.push(self.class.code());
        out.push(self.allowed_signals.len() as u8);
        for &s in &self.allowed_signals {
            out.push(s.code());
        }
        out.extend_from_slice(&(self.templates.len() as u16).to_le_bytes());
        for t in &self.templates {
            t.encode(&mut out);
        }
        match &self.restricted_raw {
            None => out.push(0),
            Some(spec) => {
                out.push(1);
                spec.encode(&mut out);
            }
        }
        out.extend_from_slice(&self.source_policy_days.to_le_bytes());
        self.signing.encode(&mut out);
        out.extend_from_slice(&self.byte_cap.to_le_bytes());
        out.extend_from_slice(&self.series_cap.to_le_bytes());
        out.extend_from_slice(&self.field_cap.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<TypedSourcePolicyRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let source = read_id(src, &mut pos)?;
        let policy_revision = read_u64(src, &mut pos)?;
        let policy_hash = read_fixed_32(src, &mut pos)?;
        let class = SourceClassPolicy::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("policy_class"))?;
        let n_sig = read_u8(src, &mut pos)? as usize;
        if n_sig > SIGNALS {
            return Err(CommandError::InvalidField("allowed_signals_len"));
        }
        let mut allowed_signals = Vec::with_capacity(n_sig);
        for _ in 0..n_sig {
            allowed_signals.push(
                Signal::from_code(read_u8(src, &mut pos)?)
                    .ok_or(CommandError::InvalidField("allowed_signal"))?,
            );
        }
        let n_tpl = read_u16(src, &mut pos)? as usize;
        if n_tpl > MAX_TEMPLATES {
            return Err(CommandError::Oversized {
                kind: "templates",
                len: n_tpl,
                limit: MAX_TEMPLATES,
            });
        }
        let mut templates = Vec::with_capacity(n_tpl);
        for _ in 0..n_tpl {
            templates.push(LogTemplateSpec::decode(src, &mut pos)?);
        }
        let restricted_raw = if read_bool(src, &mut pos)? {
            Some(RestrictedRawPolicySpec::decode(src, &mut pos)?)
        } else {
            None
        };
        let source_policy_days = read_u16(src, &mut pos)?;
        let signing = Ed25519SigningMeta::decode(src, &mut pos)?;
        let byte_cap = read_u64(src, &mut pos)?;
        let series_cap = read_u64(src, &mut pos)?;
        let field_cap = read_u64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(TypedSourcePolicyRecord {
            org,
            project,
            source,
            policy_revision,
            policy_hash,
            class,
            allowed_signals,
            templates,
            restricted_raw,
            source_policy_days,
            signing,
            byte_cap,
            series_cap,
            field_cap,
            version,
        })
    }
}

/// Computes canonical SHA-256 hash of a typed source policy payload (`P-ingest-3`).
#[allow(clippy::too_many_arguments)]
pub fn compute_typed_policy_hash(
    org: Id,
    project: Id,
    source: Id,
    policy_revision: u64,
    class: SourceClassPolicy,
    allowed_signals: &[Signal],
    templates: &[LogTemplateSpec],
    restricted_raw: Option<&RestrictedRawPolicySpec>,
    source_policy_days: u16,
    byte_cap: u64,
    series_cap: u64,
    field_cap: u64,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"sp-typed-policy-v1");
    buf.extend_from_slice(org.as_bytes());
    buf.extend_from_slice(project.as_bytes());
    buf.extend_from_slice(source.as_bytes());
    buf.extend_from_slice(&policy_revision.to_le_bytes());
    buf.push(class.code());
    buf.push(allowed_signals.len() as u8);
    for &s in allowed_signals {
        buf.push(s.code());
    }
    buf.extend_from_slice(&(templates.len() as u16).to_le_bytes());
    for t in templates {
        t.encode(&mut buf);
    }
    match restricted_raw {
        None => buf.push(0),
        Some(spec) => {
            buf.push(1);
            spec.encode(&mut buf);
        }
    }
    buf.extend_from_slice(&source_policy_days.to_le_bytes());
    buf.extend_from_slice(&byte_cap.to_le_bytes());
    buf.extend_from_slice(&series_cap.to_le_bytes());
    buf.extend_from_slice(&field_cap.to_le_bytes());
    sha256(&buf)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestrictedReaderGrantRecord {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub principal: Id,
    pub source_name: String,
    pub enabled: bool,
    pub version: u64,
}

impl RestrictedReaderGrantRecord {
    pub fn key_bytes(org: Id, project: Id, source: Id, principal: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(65);
        k.push(KEY_RESTRICTED_READER);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(source.as_bytes());
        k.extend_from_slice(principal.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80 + self.source_name.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.source.as_bytes());
        out.extend_from_slice(self.principal.as_bytes());
        push_str(&mut out, &self.source_name);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<RestrictedReaderGrantRecord, CommandError> {
        let mut pos = 0usize;
        let rec = RestrictedReaderGrantRecord {
            org: read_id(src, &mut pos)?,
            project: read_id(src, &mut pos)?,
            source: read_id(src, &mut pos)?,
            principal: read_id(src, &mut pos)?,
            source_name: read_str(src, &mut pos, MAX_NAME_BYTES, "source_name")?,
            enabled: read_bool(src, &mut pos)?,
            version: read_u64(src, &mut pos)?,
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(rec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionOverrideRecord {
    pub org: Id,
    pub project: Option<Id>,
    pub kind: RetentionKind,
    pub days: u16,
    pub actor: Id,
    pub updated_at_ns: i64,
    pub reason: String,
    pub version: u64,
}

impl RetentionOverrideRecord {
    pub fn key_bytes(org: Id, project: Option<Id>, kind: RetentionKind) -> Vec<u8> {
        let mut k = Vec::with_capacity(36);
        k.push(KEY_RETENTION);
        k.extend_from_slice(org.as_bytes());
        match project {
            None => k.push(0),
            Some(p) => {
                k.push(1);
                k.extend_from_slice(p.as_bytes());
            }
        }
        kind.encode(&mut k);
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(80 + self.reason.len());
        out.extend_from_slice(self.org.as_bytes());
        match self.project {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                out.extend_from_slice(p.as_bytes());
            }
        }
        self.kind.encode(&mut out);
        out.extend_from_slice(&self.days.to_le_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.updated_at_ns.to_le_bytes());
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<RetentionOverrideRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let kind = RetentionKind::decode(src, &mut pos)?;
        let days = read_u16(src, &mut pos)?;
        let actor = read_id(src, &mut pos)?;
        let updated_at_ns = read_i64(src, &mut pos)?;
        let reason = read_str(
            src,
            &mut pos,
            crate::audit::MAX_AUDIT_REASON_BYTES,
            "retention_reason",
        )?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(RetentionOverrideRecord {
            org,
            project,
            kind,
            days,
            actor,
            updated_at_ns,
            reason,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Visibility Read Projection (`O14-1`)
// ------------------------------------------------------------------------------------------------

/// Deterministic effective visibility projection for one `(org, principal)` pair (`O14-1`).
///
/// The `fingerprint` uses the exact `sp-auth/visibility-fingerprint/v1` SHA-256 input encoding so
/// it matches `sp_auth::Scope::fingerprint` byte-for-byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveVisibility {
    pub org: Id,
    pub principal: Id,
    pub policy_epoch: u64,
    pub project_grants: BTreeMap<Id, BTreeSet<Permission>>,
    pub restricted_sources: BTreeMap<Id, BTreeSet<SourceName>>,
    pub fingerprint: [u8; 32],
}

impl EffectiveVisibility {
    /// Computes the canonical `sp-auth/visibility-fingerprint/v1` SHA-256 digest.
    pub fn compute_fingerprint(
        org: Id,
        principal: Id,
        project_grants: &BTreeMap<Id, BTreeSet<Permission>>,
        restricted_sources: &BTreeMap<Id, BTreeSet<SourceName>>,
    ) -> [u8; 32] {
        let mut input = Vec::new();
        input.extend_from_slice(FINGERPRINT_DOMAIN);
        input.extend_from_slice(org.as_bytes());
        input.extend_from_slice(principal.as_bytes());
        let grant_count: usize = project_grants.values().map(BTreeSet::len).sum();
        input.extend_from_slice(&(grant_count as u64).to_be_bytes());
        for (project, actions) in project_grants {
            for &action in actions {
                input.extend_from_slice(project.as_bytes());
                input.push(permission_to_code(action));
            }
        }
        let source_count: usize = restricted_sources.values().map(BTreeSet::len).sum();
        input.extend_from_slice(&(source_count as u64).to_be_bytes());
        for (project, names) in restricted_sources {
            for name in names {
                input.extend_from_slice(project.as_bytes());
                input.extend_from_slice(&(name.as_str().len() as u32).to_be_bytes());
                input.extend_from_slice(name.as_str().as_bytes());
            }
        }
        sha256(&input)
    }

    pub fn allows(&self, project: Id, perm: Permission) -> bool {
        self.project_grants
            .get(&project)
            .is_some_and(|set| set.contains(&perm))
    }

    pub fn allows_restricted_source(&self, project: Id, name: &SourceName) -> bool {
        self.allows(project, Permission::RawRead)
            && self
                .restricted_sources
                .get(&project)
                .is_some_and(|names| names.contains(name))
    }
}

/// Resolves the effective visibility and canonical visibility fingerprint for `(org, principal)`.
///
/// Enforces:
/// * Inactive or absent org membership grants nothing.
/// * `org.admin` grants `(org, Permission::OrgAdmin)` without implicitly granting any project data.
/// * Disabled teams and disabled role grants grant nothing.
/// * `O14-1`: turning a reader's restricted-source switch OFF removes that source from that
///   reader's `restricted_sources` and changes their `fingerprint` immediately, while leaving
///   already-ingested revoked-source readability unchanged for other authorized readers!
pub fn resolve_principal_visibility(
    state: &ControlState,
    org: Id,
    principal: Id,
) -> EffectiveVisibility {
    let policy_epoch = state.authority().org(org).map_or(0, |a| a.policy_epoch);
    let mut project_grants: BTreeMap<Id, BTreeSet<Permission>> = BTreeMap::new();
    let mut restricted_sources: BTreeMap<Id, BTreeSet<SourceName>> = BTreeMap::new();

    let reg = state.registry();
    let org_disabled = reg.org(org).is_some_and(|o| !o.enabled);
    let user_disabled = reg.user(principal).is_some_and(|u| !u.enabled);
    let active_member = if org_disabled || user_disabled {
        None
    } else {
        reg.membership(org, principal).filter(|m| m.active)
    };
    let Some(member) = active_member else {
        let fingerprint = EffectiveVisibility::compute_fingerprint(
            org,
            principal,
            &project_grants,
            &restricted_sources,
        );
        return EffectiveVisibility {
            org,
            principal,
            policy_epoch,
            project_grants,
            restricted_sources,
            fingerprint,
        };
    };

    if member.org_admin {
        project_grants
            .entry(org)
            .or_default()
            .insert(Permission::OrgAdmin);
    }

    let project_enabled = |project: Id| reg.project(org, project).is_none_or(|p| p.enabled);

    for grant in reg.role_grants().values() {
        if grant.org == org
            && grant.principal == principal
            && grant.enabled
            && project_enabled(grant.project)
        {
            let entry = project_grants.entry(grant.project).or_default();
            for &p in &grant.permissions {
                entry.insert(p);
            }
        }
    }

    for team in reg.teams().values() {
        if team.org == org && team.enabled && team.members.contains(&principal) {
            for &proj in &team.projects {
                if project_enabled(proj) {
                    let entry = project_grants.entry(proj).or_default();
                    for &p in &team.permissions {
                        entry.insert(p);
                    }
                }
            }
        }
    }

    // O14-1: collect enabled restricted-source reader grants for this reader.
    // Note: revoked sources remain readable for authorized readers whose switch is ON;
    // toggling a reader's switch OFF removes it from THAT reader's visibility immediately.
    for reader_grant in reg.restricted_readers().values() {
        if reader_grant.org == org
            && reader_grant.principal == principal
            && reader_grant.enabled
            && project_enabled(reader_grant.project)
            && reg
                .source(org, reader_grant.project, reader_grant.source)
                .is_some_and(|s| s.class == SourceClassPolicy::RestrictedRaw)
            && project_grants
                .get(&reader_grant.project)
                .is_some_and(|perms| perms.contains(&Permission::RawRead))
            && let Ok(sname) = SourceName::new(&reader_grant.source_name)
        {
            restricted_sources
                .entry(reader_grant.project)
                .or_default()
                .insert(sname);
        }
    }

    let fingerprint = EffectiveVisibility::compute_fingerprint(
        org,
        principal,
        &project_grants,
        &restricted_sources,
    );
    EffectiveVisibility {
        org,
        principal,
        policy_epoch,
        project_grants,
        restricted_sources,
        fingerprint,
    }
}

/// Checks whether `principal` may currently read restricted source `(org, project, source)` (`O14-1`).
pub fn can_read_restricted_source(
    state: &ControlState,
    org: Id,
    project: Id,
    source: Id,
    principal: Id,
) -> bool {
    let Some(src) = state.registry().source(org, project, source) else {
        return false;
    };
    if src.class != SourceClassPolicy::RestrictedRaw {
        return false;
    }
    let Some(grant) = state
        .registry()
        .restricted_reader(org, project, source, principal)
    else {
        return false;
    };
    if !grant.enabled {
        return false;
    }
    let vis = resolve_principal_visibility(state, org, principal);
    SourceName::new(&src.name).is_ok_and(|sn| vis.allows_restricted_source(project, &sn))
}

// ------------------------------------------------------------------------------------------------
// RegistryLedger (TableKind::Registry = 20, per-record LedgerTable)
// ------------------------------------------------------------------------------------------------

/// Per-record registry ledger table storing auth, org/project/team/user/grant, session/TOTP/token/
/// elevation, source/policy/reader, and retention override records behind [`LedgerTable`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistryLedger {
    bootstrap: Option<BootstrapRecord>,
    orgs: BTreeMap<Id, OrgRecord>,
    projects: BTreeMap<(Id, Id), ProjectRecord>,
    teams: BTreeMap<(Id, Id), TeamRecord>,
    users: BTreeMap<Id, UserRecord>,
    memberships: BTreeMap<(Id, Id), MembershipRecord>,
    role_grants: BTreeMap<(Id, Id, Id), RoleGrantRecord>,
    sessions: BTreeMap<(Id, Id), SessionRecord>,
    totps: BTreeMap<Id, TotpRecord>,
    api_tokens: BTreeMap<(Id, Id), ApiTokenRecord>,
    elevations: BTreeMap<Id, ElevationGrantRecord>,
    sources: BTreeMap<(Id, Id, Id), SourceRecord>,
    typed_policies: BTreeMap<(Id, Id, Id), TypedSourcePolicyRecord>,
    restricted_readers: BTreeMap<(Id, Id, Id, Id), RestrictedReaderGrantRecord>,
    retention_overrides: BTreeMap<(Id, Option<Id>, RetentionKind), RetentionOverrideRecord>,
    audit_global_hwm: u64,
    audit_org_hwms: BTreeMap<Id, u64>,
    bytes_written: u64,
    touched_keys: usize,
}

impl RegistryLedger {
    // --- Read accessors & per-object versions (`O56-1`) ---

    pub fn bootstrap(&self) -> Option<&BootstrapRecord> {
        self.bootstrap.as_ref()
    }

    pub fn bootstrap_version(&self) -> u64 {
        self.bootstrap.as_ref().map_or(0, |r| r.version)
    }

    pub fn org(&self, org: Id) -> Option<&OrgRecord> {
        self.orgs.get(&org)
    }

    pub fn org_version(&self, org: Id) -> u64 {
        self.orgs.get(&org).map_or(0, |r| r.version)
    }

    pub fn project(&self, org: Id, project: Id) -> Option<&ProjectRecord> {
        self.projects.get(&(org, project))
    }

    pub fn project_version(&self, org: Id, project: Id) -> u64 {
        self.projects.get(&(org, project)).map_or(0, |r| r.version)
    }

    pub fn team(&self, org: Id, team: Id) -> Option<&TeamRecord> {
        self.teams.get(&(org, team))
    }

    pub fn team_version(&self, org: Id, team: Id) -> u64 {
        self.teams.get(&(org, team)).map_or(0, |r| r.version)
    }

    pub fn teams(&self) -> &BTreeMap<(Id, Id), TeamRecord> {
        &self.teams
    }

    pub fn user(&self, user: Id) -> Option<&UserRecord> {
        self.users.get(&user)
    }

    pub fn user_by_email(&self, email: &str) -> Option<&UserRecord> {
        let lower = email.to_ascii_lowercase();
        self.users
            .values()
            .find(|u| u.email.to_ascii_lowercase() == lower)
    }

    pub fn user_version(&self, user: Id) -> u64 {
        self.users.get(&user).map_or(0, |r| r.version)
    }

    pub fn membership(&self, org: Id, user: Id) -> Option<&MembershipRecord> {
        self.memberships.get(&(org, user))
    }

    pub fn membership_version(&self, org: Id, user: Id) -> u64 {
        self.memberships.get(&(org, user)).map_or(0, |r| r.version)
    }

    pub fn memberships_for_user(&self, user: Id) -> Vec<Id> {
        self.memberships
            .values()
            .filter(|m| m.user == user && m.active)
            .map(|m| m.org)
            .collect()
    }

    pub fn role_grant(&self, org: Id, project: Id, principal: Id) -> Option<&RoleGrantRecord> {
        self.role_grants.get(&(org, project, principal))
    }

    pub fn role_grant_version(&self, org: Id, project: Id, principal: Id) -> u64 {
        self.role_grants
            .get(&(org, project, principal))
            .map_or(0, |r| r.version)
    }

    pub fn role_grants(&self) -> &BTreeMap<(Id, Id, Id), RoleGrantRecord> {
        &self.role_grants
    }

    pub fn session(&self, principal: Id, session_id: Id) -> Option<&SessionRecord> {
        self.sessions.get(&(principal, session_id))
    }

    pub fn session_version(&self, principal: Id, session_id: Id) -> u64 {
        self.sessions
            .get(&(principal, session_id))
            .map_or(0, |r| r.version)
    }

    pub fn has_session_token_hash(&self, session_token_hash: &[u8; 32]) -> bool {
        self.sessions
            .values()
            .any(|s| &s.session_token_hash == session_token_hash)
    }

    pub fn lookup_active_session_by_hash(
        &self,
        session_token_hash: &[u8; 32],
        now_ns: i64,
    ) -> Option<&SessionRecord> {
        self.sessions
            .values()
            .find(|s| &s.session_token_hash == session_token_hash && s.is_active_at(now_ns))
    }

    pub fn totp(&self, principal: Id) -> Option<&TotpRecord> {
        self.totps.get(&principal)
    }

    pub fn totp_version(&self, principal: Id) -> u64 {
        self.totps.get(&principal).map_or(0, |r| r.version)
    }

    pub fn api_token(&self, org: Id, token_id: Id) -> Option<&ApiTokenRecord> {
        self.api_tokens.get(&(org, token_id))
    }

    pub fn api_token_version(&self, org: Id, token_id: Id) -> u64 {
        self.api_tokens
            .get(&(org, token_id))
            .map_or(0, |r| r.version)
    }

    pub fn has_api_token_hash(&self, token_hash: &[u8; 32]) -> bool {
        self.api_tokens
            .values()
            .any(|t| &t.token_hash == token_hash)
    }

    pub fn lookup_active_api_token_by_hash(
        &self,
        token_hash: &[u8; 32],
        now_ns: i64,
    ) -> Option<&ApiTokenRecord> {
        self.api_tokens
            .values()
            .find(|t| &t.token_hash == token_hash && t.is_active_at(now_ns))
    }

    pub fn elevation(&self, elevation_id: Id) -> Option<&ElevationGrantRecord> {
        self.elevations.get(&elevation_id)
    }

    pub fn elevation_version(&self, elevation_id: Id) -> u64 {
        self.elevations.get(&elevation_id).map_or(0, |r| r.version)
    }

    pub fn active_elevation(
        &self,
        elevation_id: Id,
        principal: Id,
        session_id: Id,
        org: Id,
        now_ns: i64,
    ) -> Option<&ElevationGrantRecord> {
        if !self
            .user(principal)
            .is_some_and(|u| u.enabled && u.instance_admin)
        {
            return None;
        }
        if !self
            .session(principal, session_id)
            .is_some_and(|s| s.is_active_at(now_ns))
        {
            return None;
        }
        self.elevations
            .get(&elevation_id)
            .filter(|e| e.is_active_for(principal, session_id, org, now_ns))
    }

    pub fn elevations_for_session(&self, principal: Id, session_id: Id) -> Vec<Id> {
        self.elevations
            .values()
            .filter(|e| !e.revoked && e.principal == principal && e.session_id == session_id)
            .map(|e| e.elevation_id)
            .collect()
    }

    pub fn source(&self, org: Id, project: Id, source: Id) -> Option<&SourceRecord> {
        self.sources.get(&(org, project, source))
    }

    pub fn source_version(&self, org: Id, project: Id, source: Id) -> u64 {
        self.sources
            .get(&(org, project, source))
            .map_or(0, |r| r.version)
    }

    pub fn has_source_credential_hash(&self, hash: &[u8; 32]) -> bool {
        self.sources.values().any(|s| &s.credential_hash == hash)
    }

    pub fn has_source_name(&self, org: Id, project: Id, name: &str) -> bool {
        self.sources
            .values()
            .any(|s| s.org == org && s.project == project && s.name == name)
    }

    pub fn lookup_active_source_by_credential_hash(
        &self,
        credential_hash: &[u8; 32],
    ) -> Option<&SourceRecord> {
        self.sources
            .values()
            .find(|s| &s.credential_hash == credential_hash && s.credential_active())
    }

    pub fn typed_policy(
        &self,
        org: Id,
        project: Id,
        source: Id,
    ) -> Option<&TypedSourcePolicyRecord> {
        self.typed_policies.get(&(org, project, source))
    }

    pub fn typed_policy_version(&self, org: Id, project: Id, source: Id) -> u64 {
        self.typed_policies
            .get(&(org, project, source))
            .map_or(0, |r| r.version)
    }

    pub fn restricted_reader(
        &self,
        org: Id,
        project: Id,
        source: Id,
        principal: Id,
    ) -> Option<&RestrictedReaderGrantRecord> {
        self.restricted_readers
            .get(&(org, project, source, principal))
    }

    pub fn restricted_reader_version(
        &self,
        org: Id,
        project: Id,
        source: Id,
        principal: Id,
    ) -> u64 {
        self.restricted_readers
            .get(&(org, project, source, principal))
            .map_or(0, |r| r.version)
    }

    pub fn restricted_readers(&self) -> &BTreeMap<(Id, Id, Id, Id), RestrictedReaderGrantRecord> {
        &self.restricted_readers
    }

    pub fn orgs(&self) -> &BTreeMap<Id, OrgRecord> {
        &self.orgs
    }

    pub fn projects(&self) -> &BTreeMap<(Id, Id), ProjectRecord> {
        &self.projects
    }

    pub fn users(&self) -> &BTreeMap<Id, UserRecord> {
        &self.users
    }

    pub fn memberships(&self) -> &BTreeMap<(Id, Id), MembershipRecord> {
        &self.memberships
    }

    pub fn sources(&self) -> &BTreeMap<(Id, Id, Id), SourceRecord> {
        &self.sources
    }

    pub fn typed_policies(&self) -> &BTreeMap<(Id, Id, Id), TypedSourcePolicyRecord> {
        &self.typed_policies
    }

    pub fn elevations(&self) -> &BTreeMap<Id, ElevationGrantRecord> {
        &self.elevations
    }

    pub fn api_tokens(&self) -> &BTreeMap<(Id, Id), ApiTokenRecord> {
        &self.api_tokens
    }

    pub fn retention_overrides(
        &self,
    ) -> &BTreeMap<(Id, Option<Id>, RetentionKind), RetentionOverrideRecord> {
        &self.retention_overrides
    }

    pub fn retention_override(
        &self,
        org: Id,
        project: Option<Id>,
        kind: RetentionKind,
    ) -> Option<&RetentionOverrideRecord> {
        self.retention_overrides.get(&(org, project, kind))
    }

    pub fn retention_override_version(
        &self,
        org: Id,
        project: Option<Id>,
        kind: RetentionKind,
    ) -> u64 {
        self.retention_overrides
            .get(&(org, project, kind))
            .map_or(0, |r| r.version)
    }

    pub(crate) fn audit_global_hwm(&self) -> u64 {
        self.audit_global_hwm
    }

    pub(crate) fn audit_org_hwms(&self) -> &BTreeMap<Id, u64> {
        &self.audit_org_hwms
    }

    // --- Internal write helpers (exact per-record mutations) ---

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    fn note_put(&mut self, k: Vec<u8>, v: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
        (k, v)
    }

    pub(crate) fn put_bootstrap(&mut self, rec: BootstrapRecord) -> (Vec<u8>, Vec<u8>) {
        let k = BootstrapRecord::key_bytes();
        let v = rec.encode();
        self.bootstrap = Some(rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_org(&mut self, rec: OrgRecord) -> (Vec<u8>, Vec<u8>) {
        let k = OrgRecord::key_bytes(rec.org);
        let v = rec.encode();
        self.orgs.insert(rec.org, rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_project(&mut self, rec: ProjectRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ProjectRecord::key_bytes(rec.org, rec.project);
        let v = rec.encode();
        self.projects.insert((rec.org, rec.project), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_user(&mut self, rec: UserRecord) -> (Vec<u8>, Vec<u8>) {
        let k = UserRecord::key_bytes(rec.user);
        let v = rec.encode();
        self.users.insert(rec.user, rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_team(&mut self, rec: TeamRecord) -> (Vec<u8>, Vec<u8>) {
        let k = TeamRecord::key_bytes(rec.org, rec.team);
        let v = rec.encode();
        self.teams.insert((rec.org, rec.team), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_membership(&mut self, rec: MembershipRecord) -> (Vec<u8>, Vec<u8>) {
        let k = MembershipRecord::key_bytes(rec.org, rec.user);
        let v = rec.encode();
        self.memberships.insert((rec.org, rec.user), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_role_grant(&mut self, rec: RoleGrantRecord) -> (Vec<u8>, Vec<u8>) {
        let k = RoleGrantRecord::key_bytes(rec.org, rec.project, rec.principal);
        let v = rec.encode();
        self.role_grants
            .insert((rec.org, rec.project, rec.principal), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_session(&mut self, rec: SessionRecord) -> (Vec<u8>, Vec<u8>) {
        let k = SessionRecord::key_bytes(rec.principal, rec.session_id);
        let v = rec.encode();
        self.sessions.insert((rec.principal, rec.session_id), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_totp(&mut self, rec: TotpRecord) -> (Vec<u8>, Vec<u8>) {
        let k = TotpRecord::key_bytes(rec.principal);
        let v = rec.encode();
        self.totps.insert(rec.principal, rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_api_token(&mut self, rec: ApiTokenRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ApiTokenRecord::key_bytes(rec.org, rec.token_id);
        let v = rec.encode();
        self.api_tokens.insert((rec.org, rec.token_id), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_elevation(&mut self, rec: ElevationGrantRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ElevationGrantRecord::key_bytes(rec.elevation_id);
        let v = rec.encode();
        self.elevations.insert(rec.elevation_id, rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_source(&mut self, rec: SourceRecord) -> (Vec<u8>, Vec<u8>) {
        let k = SourceRecord::key_bytes(rec.org, rec.project, rec.source);
        let v = rec.encode();
        self.sources.insert((rec.org, rec.project, rec.source), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_typed_policy(&mut self, rec: TypedSourcePolicyRecord) -> (Vec<u8>, Vec<u8>) {
        let k = TypedSourcePolicyRecord::key_bytes(rec.org, rec.project, rec.source);
        let v = rec.encode();
        self.typed_policies
            .insert((rec.org, rec.project, rec.source), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_restricted_reader(
        &mut self,
        rec: RestrictedReaderGrantRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k =
            RestrictedReaderGrantRecord::key_bytes(rec.org, rec.project, rec.source, rec.principal);
        let v = rec.encode();
        self.restricted_readers
            .insert((rec.org, rec.project, rec.source, rec.principal), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_retention_override(
        &mut self,
        rec: RetentionOverrideRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = RetentionOverrideRecord::key_bytes(rec.org, rec.project, rec.kind);
        let v = rec.encode();
        self.retention_overrides
            .insert((rec.org, rec.project, rec.kind), rec);
        self.note_put(k, v)
    }

    pub(crate) fn put_audit_global_hwm(&mut self, hwm: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        if hwm <= self.audit_global_hwm {
            return None;
        }
        self.audit_global_hwm = hwm;
        let k = vec![KEY_AUDIT_GLOBAL_HWM];
        let v = hwm.to_le_bytes().to_vec();
        Some(self.note_put(k, v))
    }

    pub(crate) fn put_audit_org_hwm(&mut self, org: Id, hwm: u64) -> Option<(Vec<u8>, Vec<u8>)> {
        if hwm <= self.audit_org_hwms.get(&org).copied().unwrap_or(0) {
            return None;
        }
        self.audit_org_hwms.insert(org, hwm);
        let mut k = Vec::with_capacity(17);
        k.push(KEY_AUDIT_ORG_HWM);
        k.extend_from_slice(org.as_bytes());
        let v = hwm.to_le_bytes().to_vec();
        Some(self.note_put(k, v))
    }

    /// Prunes expired sessions and expired elevation grants older than the 365-day audit expiry
    /// window (`O47-1`), returning exact deleted keys for `WriteDelta`.
    pub(crate) fn prune_expired_auth_state(&mut self, now_ns: i64) -> Vec<Vec<u8>> {
        let cutoff = now_ns.saturating_sub(AUDIT_RETENTION_WINDOW_NS);
        let mut deleted = Vec::new();
        let dead_sessions: Vec<(Id, Id)> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.expires_at_ns <= cutoff)
            .map(|(&k, _)| k)
            .collect();
        for (p, sid) in dead_sessions {
            self.sessions.remove(&(p, sid));
            let k = SessionRecord::key_bytes(p, sid);
            self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
            self.touched_keys += 1;
            deleted.push(k);
        }
        let dead_elevations: Vec<Id> = self
            .elevations
            .iter()
            .filter(|(_, e)| e.expires_at_ns <= cutoff)
            .map(|(&k, _)| k)
            .collect();
        for eid in dead_elevations {
            self.elevations.remove(&eid);
            let k = ElevationGrantRecord::key_bytes(eid);
            self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
            self.touched_keys += 1;
            deleted.push(k);
        }
        deleted
    }

    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &BTreeSet<Id>,
        erased_projects: &BTreeSet<(Id, Id)>,
    ) -> usize {
        let mut removed = 0usize;
        let b = self.orgs.len();
        self.orgs.retain(|o, _| !erased_orgs.contains(o));
        removed += b - self.orgs.len();

        let b = self.projects.len();
        self.projects
            .retain(|&(o, p), _| !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p)));
        removed += b - self.projects.len();

        let b = self.teams.len();
        self.teams.retain(|&(o, _), _| !erased_orgs.contains(&o));
        removed += b - self.teams.len();
        for (&(o, _), team) in &mut self.teams {
            let pb = team.projects.len();
            team.projects
                .retain(|&p| !erased_projects.contains(&(o, p)));
            removed += pb - team.projects.len();
        }

        let b = self.memberships.len();
        self.memberships
            .retain(|&(o, _), _| !erased_orgs.contains(&o));
        removed += b - self.memberships.len();

        let b = self.role_grants.len();
        self.role_grants.retain(|&(o, p, _), _| {
            !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p))
        });
        removed += b - self.role_grants.len();

        let b = self.api_tokens.len();
        self.api_tokens.retain(|&(o, _), tok| {
            if erased_orgs.contains(&o) {
                return false;
            }
            if !tok.projects.is_empty() {
                let pb = tok.projects.len();
                tok.projects.retain(|&p| !erased_projects.contains(&(o, p)));
                if tok.projects.is_empty() && pb > 0 {
                    return false;
                }
            }
            true
        });
        removed += b - self.api_tokens.len();

        let b = self.elevations.len();
        self.elevations.retain(|_, elev| {
            elev.orgs.retain(|o| !erased_orgs.contains(o));
            !elev.orgs.is_empty()
        });
        removed += b - self.elevations.len();

        let b = self.sources.len();
        self.sources.retain(|&(o, p, _), _| {
            !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p))
        });
        removed += b - self.sources.len();

        let b = self.typed_policies.len();
        self.typed_policies.retain(|&(o, p, _), _| {
            !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p))
        });
        removed += b - self.typed_policies.len();

        let b = self.restricted_readers.len();
        self.restricted_readers.retain(|&(o, p, _, _), _| {
            !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p))
        });
        removed += b - self.restricted_readers.len();

        let b = self.retention_overrides.len();
        self.retention_overrides.retain(|&(o, p, _), _| {
            !erased_orgs.contains(&o) && p.is_none_or(|proj| !erased_projects.contains(&(o, proj)))
        });
        removed += b - self.retention_overrides.len();

        let b = self.audit_org_hwms.len();
        self.audit_org_hwms.retain(|o, _| !erased_orgs.contains(o));
        removed += b - self.audit_org_hwms.len();

        removed
    }

    /// Returns all live rows in deterministic canonical order for persistence and snapshotting.
    pub fn iter_rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::with_capacity(self.record_count());
        if let Some(b) = &self.bootstrap {
            rows.push((BootstrapRecord::key_bytes(), b.encode()));
        }
        for rec in self.orgs.values() {
            rows.push((OrgRecord::key_bytes(rec.org), rec.encode()));
        }
        for rec in self.projects.values() {
            rows.push((ProjectRecord::key_bytes(rec.org, rec.project), rec.encode()));
        }
        for rec in self.teams.values() {
            rows.push((TeamRecord::key_bytes(rec.org, rec.team), rec.encode()));
        }
        for rec in self.users.values() {
            rows.push((UserRecord::key_bytes(rec.user), rec.encode()));
        }
        for rec in self.memberships.values() {
            rows.push((MembershipRecord::key_bytes(rec.org, rec.user), rec.encode()));
        }
        for rec in self.role_grants.values() {
            rows.push((
                RoleGrantRecord::key_bytes(rec.org, rec.project, rec.principal),
                rec.encode(),
            ));
        }
        for rec in self.sessions.values() {
            rows.push((
                SessionRecord::key_bytes(rec.principal, rec.session_id),
                rec.encode(),
            ));
        }
        for rec in self.totps.values() {
            rows.push((TotpRecord::key_bytes(rec.principal), rec.encode()));
        }
        for rec in self.api_tokens.values() {
            rows.push((
                ApiTokenRecord::key_bytes(rec.org, rec.token_id),
                rec.encode(),
            ));
        }
        for rec in self.elevations.values() {
            rows.push((
                ElevationGrantRecord::key_bytes(rec.elevation_id),
                rec.encode(),
            ));
        }
        for rec in self.sources.values() {
            rows.push((
                SourceRecord::key_bytes(rec.org, rec.project, rec.source),
                rec.encode(),
            ));
        }
        for rec in self.typed_policies.values() {
            rows.push((
                TypedSourcePolicyRecord::key_bytes(rec.org, rec.project, rec.source),
                rec.encode(),
            ));
        }
        for rec in self.restricted_readers.values() {
            rows.push((
                RestrictedReaderGrantRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.source,
                    rec.principal,
                ),
                rec.encode(),
            ));
        }
        for rec in self.retention_overrides.values() {
            rows.push((
                RetentionOverrideRecord::key_bytes(rec.org, rec.project, rec.kind),
                rec.encode(),
            ));
        }
        if self.audit_global_hwm > 0 {
            rows.push((
                vec![KEY_AUDIT_GLOBAL_HWM],
                self.audit_global_hwm.to_le_bytes().to_vec(),
            ));
        }
        for (&org, &hwm) in &self.audit_org_hwms {
            let mut k = Vec::with_capacity(17);
            k.push(KEY_AUDIT_ORG_HWM);
            k.extend_from_slice(org.as_bytes());
            rows.push((k, hwm.to_le_bytes().to_vec()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    pub(crate) fn load_row(&mut self, k: &[u8], v: &[u8]) -> Result<(), CommandError> {
        if v.len() > Self::MAX_VALUE_BYTES {
            return Err(CommandError::Oversized {
                kind: "registry_value",
                len: v.len(),
                limit: Self::MAX_VALUE_BYTES,
            });
        }
        let Some(&tag) = k.first() else {
            return Err(CommandError::InvalidField("empty registry key"));
        };
        match tag {
            KEY_BOOTSTRAP => {
                let rec = BootstrapRecord::decode(v)?;
                if k != BootstrapRecord::key_bytes().as_slice() {
                    return Err(CommandError::InvalidField("bootstrap key mismatch"));
                }
                self.bootstrap = Some(rec);
            }
            KEY_ORG => {
                let rec = OrgRecord::decode(v)?;
                if k != OrgRecord::key_bytes(rec.org).as_slice() {
                    return Err(CommandError::InvalidField("org key mismatch"));
                }
                self.orgs.insert(rec.org, rec);
            }
            KEY_PROJECT => {
                let rec = ProjectRecord::decode(v)?;
                if k != ProjectRecord::key_bytes(rec.org, rec.project).as_slice() {
                    return Err(CommandError::InvalidField("project key mismatch"));
                }
                self.projects.insert((rec.org, rec.project), rec);
            }
            KEY_TEAM => {
                let rec = TeamRecord::decode(v)?;
                if k != TeamRecord::key_bytes(rec.org, rec.team).as_slice() {
                    return Err(CommandError::InvalidField("team key mismatch"));
                }
                self.teams.insert((rec.org, rec.team), rec);
            }
            KEY_USER => {
                let rec = UserRecord::decode(v)?;
                if k != UserRecord::key_bytes(rec.user).as_slice() {
                    return Err(CommandError::InvalidField("user key mismatch"));
                }
                self.users.insert(rec.user, rec);
            }
            KEY_MEMBERSHIP => {
                let rec = MembershipRecord::decode(v)?;
                if k != MembershipRecord::key_bytes(rec.org, rec.user).as_slice() {
                    return Err(CommandError::InvalidField("membership key mismatch"));
                }
                self.memberships.insert((rec.org, rec.user), rec);
            }
            KEY_ROLE_GRANT => {
                let rec = RoleGrantRecord::decode(v)?;
                if k != RoleGrantRecord::key_bytes(rec.org, rec.project, rec.principal).as_slice() {
                    return Err(CommandError::InvalidField("role_grant key mismatch"));
                }
                self.role_grants
                    .insert((rec.org, rec.project, rec.principal), rec);
            }
            KEY_SESSION => {
                let rec = SessionRecord::decode(v)?;
                if k != SessionRecord::key_bytes(rec.principal, rec.session_id).as_slice() {
                    return Err(CommandError::InvalidField("session key mismatch"));
                }
                self.sessions.insert((rec.principal, rec.session_id), rec);
            }
            KEY_TOTP => {
                let rec = TotpRecord::decode(v)?;
                if k != TotpRecord::key_bytes(rec.principal).as_slice() {
                    return Err(CommandError::InvalidField("totp key mismatch"));
                }
                self.totps.insert(rec.principal, rec);
            }
            KEY_API_TOKEN => {
                let rec = ApiTokenRecord::decode(v)?;
                if k != ApiTokenRecord::key_bytes(rec.org, rec.token_id).as_slice() {
                    return Err(CommandError::InvalidField("api_token key mismatch"));
                }
                self.api_tokens.insert((rec.org, rec.token_id), rec);
            }
            KEY_ELEVATION => {
                let rec = ElevationGrantRecord::decode(v)?;
                if k != ElevationGrantRecord::key_bytes(rec.elevation_id).as_slice() {
                    return Err(CommandError::InvalidField("elevation key mismatch"));
                }
                self.elevations.insert(rec.elevation_id, rec);
            }
            KEY_SOURCE => {
                let rec = SourceRecord::decode(v)?;
                if k != SourceRecord::key_bytes(rec.org, rec.project, rec.source).as_slice() {
                    return Err(CommandError::InvalidField("source key mismatch"));
                }
                self.sources.insert((rec.org, rec.project, rec.source), rec);
            }
            KEY_TYPED_POLICY => {
                let rec = TypedSourcePolicyRecord::decode(v)?;
                if k != TypedSourcePolicyRecord::key_bytes(rec.org, rec.project, rec.source)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("typed_policy key mismatch"));
                }
                self.typed_policies
                    .insert((rec.org, rec.project, rec.source), rec);
            }
            KEY_RESTRICTED_READER => {
                let rec = RestrictedReaderGrantRecord::decode(v)?;
                if k != RestrictedReaderGrantRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.source,
                    rec.principal,
                )
                .as_slice()
                {
                    return Err(CommandError::InvalidField("restricted_reader key mismatch"));
                }
                self.restricted_readers
                    .insert((rec.org, rec.project, rec.source, rec.principal), rec);
            }
            KEY_RETENTION => {
                let rec = RetentionOverrideRecord::decode(v)?;
                if k != RetentionOverrideRecord::key_bytes(rec.org, rec.project, rec.kind)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("retention key mismatch"));
                }
                self.retention_overrides
                    .insert((rec.org, rec.project, rec.kind), rec);
            }
            KEY_AUDIT_GLOBAL_HWM => {
                if k.len() != 1 || v.len() != 8 {
                    return Err(CommandError::InvalidField("audit_global_hwm"));
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(v);
                let hwm = u64::from_le_bytes(b);
                if hwm > self.audit_global_hwm {
                    self.audit_global_hwm = hwm;
                }
            }
            KEY_AUDIT_ORG_HWM => {
                if k.len() != 17 || v.len() != 8 {
                    return Err(CommandError::InvalidField("audit_org_hwm"));
                }
                let mut kp = 1usize;
                let org = read_id(k, &mut kp)?;
                let mut b = [0u8; 8];
                b.copy_from_slice(v);
                let hwm = u64::from_le_bytes(b);
                let entry = self.audit_org_hwms.entry(org).or_insert(0);
                if hwm > *entry {
                    *entry = hwm;
                }
            }
            _ => return Err(CommandError::InvalidField("unknown registry key tag")),
        }
        Ok(())
    }
}

impl LedgerTable for RegistryLedger {
    const NAME: &'static str = "registry_ledger";
    const MAX_KEY_BYTES: usize = 80;
    const MAX_VALUE_BYTES: usize = 8192;

    fn record_count(&self) -> usize {
        usize::from(self.bootstrap.is_some())
            + self.orgs.len()
            + self.projects.len()
            + self.teams.len()
            + self.users.len()
            + self.memberships.len()
            + self.role_grants.len()
            + self.sessions.len()
            + self.totps.len()
            + self.api_tokens.len()
            + self.elevations.len()
            + self.sources.len()
            + self.typed_policies.len()
            + self.restricted_readers.len()
            + self.retention_overrides.len()
            + usize::from(self.audit_global_hwm > 0)
            + self.audit_org_hwms.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        let rows = self.iter_rows();
        h.update((rows.len() as u64).to_le_bytes());
        for (k, v) in rows {
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
