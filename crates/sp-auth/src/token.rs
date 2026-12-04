// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Keyed-hash API tokens (`sp_srv_`, `sp_src_`, `sp_pub_`, `sp_boot_`), one-time bootstrap admin
//! token (`C02-5`), server-token `org.admin` prohibition (`O93-1`), write-only public browser keys
//! (`D4-3`), and internal per-org background worker principal derivation (`O1-1`).

use core::fmt;
use std::collections::BTreeSet;

use ring::hmac;
use serde::{Deserialize, Serialize};
use sp_model::{Id, sha256};
use sp_sim::{Rng, Wall};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{base64url_encode, ct_eq, hex_decode, hex_encode, is_exact_https_origin};
use crate::scope::Permission;

const TOKEN_HMAC_DOMAIN: &[u8] = b"soundpost/token/v1\x00";
const WORKER_PRINCIPAL_TAG: &[u8; 13] = b"system:runner";
const WORKER_HASH_DOMAIN: &[u8] = b"soundpost/system-runner/";

/// Maximum lifetime allowed for a server API token (365 days).
pub const MAX_SERVER_TOKEN_TTL_NS: u64 = 365 * 86_400 * 1_000_000_000;

/// Errors returned by token issuance, validation, and parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    /// Raw token does not carry the expected kind prefix or has invalid structure.
    InvalidFormat,
    /// Server tokens may NEVER hold `org.admin` or `instance.admin` (`O93-1`).
    ForbiddenServerTokenPermission(Permission),
    /// Token must bind at least one project and at least one permission.
    EmptyScope,
    /// Token expiry is not in the future or exceeds maximum TTL.
    InvalidExpiry,
    /// Principal ID is a reserved internal worker principal (`O1-1`).
    ReservedWorkerPrincipal,
    /// Browser public key requires at least one exact HTTPS origin without wildcards.
    InvalidBrowserOrigin,
    /// Bootstrap token was already consumed or does not match.
    BootstrapRejected,
    /// Hex digest representation is malformed.
    MalformedDigest,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::InvalidFormat => f.write_str("invalid token format or prefix"),
            TokenError::ForbiddenServerTokenPermission(p) => {
                write!(f, "server token may not hold forbidden permission {p:?}")
            }
            TokenError::EmptyScope => {
                f.write_str("server token requires at least one project and one permission")
            }
            TokenError::InvalidExpiry => f.write_str("invalid token expiration"),
            TokenError::ReservedWorkerPrincipal => {
                f.write_str("internal background worker principal cannot hold an API token")
            }
            TokenError::InvalidBrowserOrigin => {
                f.write_str("public browser key requires exact https:// origins")
            }
            TokenError::BootstrapRejected => {
                f.write_str("bootstrap token is invalid or already consumed")
            }
            TokenError::MalformedDigest => f.write_str("malformed token digest"),
        }
    }
}

impl core::error::Error for TokenError {}

/// Prefix-typed token classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TokenKind {
    /// Server/automation API token (`sp_srv_`). Never holds `org.admin` or `instance.admin`.
    Server,
    /// Private telemetry source ingestion token (`sp_src_`).
    Source,
    /// Public browser write-only key (`sp_pub_`). Never authorizes reads.
    PublicBrowser,
    /// One-time installation bootstrap admin token (`sp_boot_`).
    Bootstrap,
}

impl TokenKind {
    pub const fn prefix(self) -> &'static str {
        match self {
            TokenKind::Server => "sp_srv_",
            TokenKind::Source => "sp_src_",
            TokenKind::PublicBrowser => "sp_pub_",
            TokenKind::Bootstrap => "sp_boot_",
        }
    }

    const fn domain_tag(self) -> &'static [u8] {
        match self {
            TokenKind::Server => b"server",
            TokenKind::Source => b"source",
            TokenKind::PublicBrowser => b"public_browser",
            TokenKind::Bootstrap => b"bootstrap",
        }
    }

    /// Classifies a raw token string by its required prefix.
    pub fn from_raw(raw: &str) -> Option<TokenKind> {
        if raw.starts_with(TokenKind::Server.prefix()) {
            Some(TokenKind::Server)
        } else if raw.starts_with(TokenKind::Source.prefix()) {
            Some(TokenKind::Source)
        } else if raw.starts_with(TokenKind::PublicBrowser.prefix()) {
            Some(TokenKind::PublicBrowser)
        } else if raw.starts_with(TokenKind::Bootstrap.prefix()) {
            Some(TokenKind::Bootstrap)
        } else {
            None
        }
    }
}

/// Installation-level 256-bit HMAC key used to hash bearer tokens before persistence.
/// Zeroized on drop and redacted in `Debug`.
pub struct TokenHashKey([u8; 32]);

impl TokenHashKey {
    pub fn from_bytes(bytes: [u8; 32]) -> TokenHashKey {
        TokenHashKey(bytes)
    }

    pub fn generate(rng: &mut dyn Rng) -> TokenHashKey {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        TokenHashKey(bytes)
    }

    /// Computes a domain-separated HMAC-SHA256 digest for `raw_token` of `kind`.
    pub fn digest(&self, kind: TokenKind, raw_token: &str) -> Result<TokenDigest, TokenError> {
        if !raw_token.starts_with(kind.prefix()) || raw_token.len() <= kind.prefix().len() {
            return Err(TokenError::InvalidFormat);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(TOKEN_HMAC_DOMAIN);
        ctx.update(kind.domain_tag());
        ctx.update(&[0]);
        ctx.update(raw_token.as_bytes());
        let tag = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        Ok(TokenDigest(out))
    }
}

impl Drop for TokenHashKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for TokenHashKey {}

impl fmt::Debug for TokenHashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHashKey([REDACTED])")
    }
}

/// Raw bearer token returned once at issuance time; zeroized on drop and redacted in `Debug`.
pub struct RawToken {
    kind: TokenKind,
    value: String,
}

impl RawToken {
    /// Generates a fresh 256-bit CSPRNG token with the canonical prefix of `kind`.
    pub fn generate(kind: TokenKind, rng: &mut dyn Rng) -> RawToken {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let mut value = String::with_capacity(kind.prefix().len() + 43);
        value.push_str(kind.prefix());
        value.push_str(&base64url_encode(&bytes));
        bytes.zeroize();
        RawToken { kind, value }
    }

    pub fn kind(&self) -> TokenKind {
        self.kind
    }

    /// Exposes the raw secret string once for delivery to the caller (never log).
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl Drop for RawToken {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl ZeroizeOnDrop for RawToken {}

impl fmt::Debug for RawToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawToken({:?}, [REDACTED])", self.kind)
    }
}

/// Keyed HMAC-SHA256 token digest with constant-time equality (`subtle`).
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TokenDigest([u8; 32]);

impl PartialEq for TokenDigest {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl core::hash::Hash for TokenDigest {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

impl TokenDigest {
    pub const fn from_bytes(bytes: [u8; 32]) -> TokenDigest {
        TokenDigest(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<TokenDigest, TokenError> {
        let bytes = hex_decode(s).ok_or(TokenError::MalformedDigest)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| TokenError::MalformedDigest)?;
        Ok(TokenDigest(arr))
    }
}

impl fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenDigest([REDACTED])")
    }
}

/// Persisted server API token record (`sp_srv_`).
///
/// Invariant (`O93-1`): a server token NEVER holds [`Permission::OrgAdmin`] or
/// [`Permission::InstanceAdmin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerTokenRecord {
    pub id: Id,
    pub org: Id,
    pub principal: Id,
    pub projects: BTreeSet<Id>,
    pub permissions: BTreeSet<Permission>,
    /// Narrow project-scoped release/deploy/source-map registration grant (`O93-1`).
    pub release_write: bool,
    pub digest: TokenDigest,
    pub issued_at: Wall,
    pub expires_at: Wall,
    pub revoked: bool,
}

impl ServerTokenRecord {
    /// Issues a new server token after validating `O93-1` (`org.admin` and `instance.admin` forbidden),
    /// non-worker principal (`O1-1`), non-empty scope, and bounded future expiry.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        id: Id,
        org: Id,
        principal: Id,
        projects: impl IntoIterator<Item = Id>,
        permissions: impl IntoIterator<Item = Permission>,
        release_write: bool,
        now: Wall,
        expires_at: Wall,
        hash_key: &TokenHashKey,
        rng: &mut dyn Rng,
    ) -> Result<(RawToken, ServerTokenRecord), TokenError> {
        if is_worker_principal(principal) {
            return Err(TokenError::ReservedWorkerPrincipal);
        }
        let projects: BTreeSet<Id> = projects.into_iter().collect();
        let permissions: BTreeSet<Permission> = permissions.into_iter().collect();
        if projects.is_empty() || (permissions.is_empty() && !release_write) {
            return Err(TokenError::EmptyScope);
        }
        for &perm in &permissions {
            if matches!(perm, Permission::OrgAdmin | Permission::InstanceAdmin) {
                return Err(TokenError::ForbiddenServerTokenPermission(perm));
            }
        }
        if expires_at <= now
            || expires_at.as_nanos().saturating_sub(now.as_nanos()) > MAX_SERVER_TOKEN_TTL_NS
        {
            return Err(TokenError::InvalidExpiry);
        }
        let raw = RawToken::generate(TokenKind::Server, rng);
        let digest = hash_key.digest(TokenKind::Server, raw.expose())?;
        Ok((
            raw,
            ServerTokenRecord {
                id,
                org,
                principal,
                projects,
                permissions,
                release_write,
                digest,
                issued_at: now,
                expires_at,
                revoked: false,
            },
        ))
    }

    /// Reports whether this token is active (not revoked and not expired) at `now`.
    pub fn is_active(&self, now: Wall) -> bool {
        !self.revoked && now < self.expires_at
    }

    /// Marks this token revoked.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Reports whether this token permits `(org, project, action)` at `now`.
    pub fn allows(&self, org: Id, project: Id, action: Permission, now: Wall) -> bool {
        if !self.is_active(now) || self.org != org {
            return false;
        }
        if matches!(action, Permission::OrgAdmin | Permission::InstanceAdmin) {
            return false;
        }
        self.projects.contains(&project) && self.permissions.contains(&action)
    }
}

/// Private telemetry source ingestion token (`sp_src_`).
///
/// Revocable, expiring, scoped strictly to `(org, project, source_id)`, and write-only:
/// source tokens NEVER authorize reads, `raw.read`, `org.admin`, or `instance.admin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceTokenRecord {
    pub id: Id,
    pub org: Id,
    pub project: Id,
    pub source_id: Id,
    pub digest: TokenDigest,
    pub issued_at: Wall,
    pub expires_at: Wall,
    pub revoked: bool,
}

impl SourceTokenRecord {
    /// Issues a revocable, expiring private source token (`sp_src_`).
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        id: Id,
        org: Id,
        project: Id,
        source_id: Id,
        now: Wall,
        expires_at: Wall,
        hash_key: &TokenHashKey,
        rng: &mut dyn Rng,
    ) -> Result<(RawToken, SourceTokenRecord), TokenError> {
        if expires_at <= now
            || expires_at.as_nanos().saturating_sub(now.as_nanos()) > MAX_SERVER_TOKEN_TTL_NS
        {
            return Err(TokenError::InvalidExpiry);
        }
        let raw = RawToken::generate(TokenKind::Source, rng);
        let digest = hash_key.digest(TokenKind::Source, raw.expose())?;
        Ok((
            raw,
            SourceTokenRecord {
                id,
                org,
                project,
                source_id,
                digest,
                issued_at: now,
                expires_at,
                revoked: false,
            },
        ))
    }

    pub fn is_active(&self, now: Wall) -> bool {
        !self.revoked && now < self.expires_at
    }

    /// Private source tokens NEVER authorize any read operation.
    pub const fn can_read(&self) -> bool {
        false
    }

    /// Reports whether this source token authorizes ingestion for `(org, project, source_id)` at `now`.
    pub fn allows_source_ingest(&self, org: Id, project: Id, source_id: Id, now: Wall) -> bool {
        self.is_active(now)
            && self.org == org
            && self.project == project
            && self.source_id == source_id
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

/// One-time bootstrap admin token record (`C02-5`, prefix `sp_boot_`).
/// Production installations have no default password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapTokenRecord {
    digest: TokenDigest,
    consumed: bool,
}

impl BootstrapTokenRecord {
    /// Generates a fresh one-time bootstrap admin token and its keyed digest.
    pub fn generate(
        hash_key: &TokenHashKey,
        rng: &mut dyn Rng,
    ) -> Result<(RawToken, BootstrapTokenRecord), TokenError> {
        let raw = RawToken::generate(TokenKind::Bootstrap, rng);
        let digest = hash_key.digest(TokenKind::Bootstrap, raw.expose())?;
        Ok((
            raw,
            BootstrapTokenRecord {
                digest,
                consumed: false,
            },
        ))
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed
    }

    pub fn digest(&self) -> TokenDigest {
        self.digest
    }

    pub fn from_persisted(digest: TokenDigest, consumed: bool) -> BootstrapTokenRecord {
        BootstrapTokenRecord { digest, consumed }
    }

    /// Verifies `presented` in constant time without consuming it (for pre-KDF checks).
    pub fn matches(&self, presented: &str, hash_key: &TokenHashKey) -> bool {
        if self.consumed {
            return false;
        }
        hash_key
            .digest(TokenKind::Bootstrap, presented)
            .is_ok_and(|d| d == self.digest)
    }

    /// Verifies and atomically consumes the bootstrap token; fails if already consumed or wrong.
    pub fn consume(&mut self, presented: &str, hash_key: &TokenHashKey) -> Result<(), TokenError> {
        if !self.matches(presented, hash_key) {
            return Err(TokenError::BootstrapRejected);
        }
        self.consumed = true;
        Ok(())
    }
}

/// Public browser write-only key (`D4-3`, prefix `sp_pub_`).
///
/// Browser keys are public identifiers with exact HTTPS origin allowlists and rate limits: they
/// authorize browser ingestion ONLY and NEVER confer read access or restricted-raw access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBrowserKeyRecord {
    pub id: Id,
    pub org: Id,
    pub project: Id,
    pub source_id: Id,
    pub allowed_origins: Vec<String>,
    pub rate_limit_per_min: u32,
    pub digest: TokenDigest,
    pub revoked: bool,
}

impl PublicBrowserKeyRecord {
    /// Issues a public browser write-only key bound to `(org, project, source_id)` and exact HTTPS origins.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        id: Id,
        org: Id,
        project: Id,
        source_id: Id,
        allowed_origins: Vec<String>,
        rate_limit_per_min: u32,
        hash_key: &TokenHashKey,
        rng: &mut dyn Rng,
    ) -> Result<(RawToken, PublicBrowserKeyRecord), TokenError> {
        if allowed_origins.is_empty()
            || !allowed_origins.iter().all(|o| is_exact_https_origin(o))
            || rate_limit_per_min == 0
        {
            return Err(TokenError::InvalidBrowserOrigin);
        }
        let raw = RawToken::generate(TokenKind::PublicBrowser, rng);
        let digest = hash_key.digest(TokenKind::PublicBrowser, raw.expose())?;
        Ok((
            raw,
            PublicBrowserKeyRecord {
                id,
                org,
                project,
                source_id,
                allowed_origins,
                rate_limit_per_min,
                digest,
                revoked: false,
            },
        ))
    }

    /// Public browser keys NEVER authorize any read operation.
    pub const fn can_read(&self) -> bool {
        false
    }

    /// Reports whether this browser key allows ingestion from `origin` for `(org, project)`.
    pub fn allows_browser_ingest(&self, org: Id, project: Id, origin: &str) -> bool {
        !self.revoked
            && self.org == org
            && self.project == project
            && is_exact_https_origin(origin)
            && self.allowed_origins.iter().any(|o| o == origin)
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }
}

/// Permissions that an internal per-org background worker principal may hold (`O1-1`).
///
/// Raw reads, artifacts, replay, profiles, instance administration, and deletion paths are outside it.
pub const WORKER_ALLOWED_PERMISSIONS: [Permission; 4] = [
    Permission::TelemetryRead,
    Permission::OrgAdmin,
    Permission::IssuesWrite,
    Permission::PolicyWrite,
];

/// Reports whether `permission` may be granted to an internal background worker (`O1-1`).
pub const fn is_worker_permission_allowed(permission: Permission) -> bool {
    matches!(
        permission,
        Permission::TelemetryRead
            | Permission::OrgAdmin
            | Permission::IssuesWrite
            | Permission::PolicyWrite
    )
}

/// Derives the deterministic per-organization internal background worker principal ID (`O1-1`).
///
/// Matches the Go `SystemPrincipal` layout: 13-byte ASCII `"system:runner"` prefix followed by
/// the first 3 bytes of `SHA-256("soundpost/system-runner/" || org_bytes)`. Always nonzero,
/// non-issuable from HTTP credentials, and audited under its own identity.
pub fn derive_worker_principal(org: Id) -> Id {
    let mut input = Vec::with_capacity(WORKER_HASH_DOMAIN.len() + 16);
    input.extend_from_slice(WORKER_HASH_DOMAIN);
    input.extend_from_slice(org.as_bytes());
    let digest = sha256(&input);
    let mut out = [0u8; 16];
    out[..WORKER_PRINCIPAL_TAG.len()].copy_from_slice(WORKER_PRINCIPAL_TAG);
    out[WORKER_PRINCIPAL_TAG.len()..].copy_from_slice(&digest[..3]);
    Id::from_bytes(out).expect("system:runner prefix is nonzero")
}

/// Reports whether `id` is a derived internal background worker principal of any organization (`O1-1`).
pub fn is_worker_principal(id: Id) -> bool {
    &id.as_bytes()[..WORKER_PRINCIPAL_TAG.len()] == WORKER_PRINCIPAL_TAG
}
