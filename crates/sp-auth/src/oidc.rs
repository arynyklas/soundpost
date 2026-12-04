// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned OIDC Authorization Code flow with PKCE (S256), state/nonce binding & replay protection,
//! per-client-IP and global pending-login caps, trusted-proxy CIDR selection (`O6-4`), JWKS + JWT
//! ID-token verification via `ring::signature` (RS256, ES256, EdDSA), and explicit `provider -> org`
//! mapping (`D4-2`).

use core::fmt;
use core::net::IpAddr;
use core::time::Duration;
use std::collections::BTreeMap;

use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_model::{Id, sha256};
use sp_sim::{Rng, Wall};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::egress::{EgressError, EgressPolicy, IpCidr, unmap_ip};
use crate::encoding::{base64url_decode, base64url_encode, ct_eq, percent_encode};

/// Default maximum live pending OIDC logins across the cluster (`O6-4`).
pub const MAX_PENDING_OIDC: usize = 1024;
/// Default maximum live pending OIDC logins per client source IP (`O6-4`).
pub const MAX_PENDING_OIDC_PER_SOURCE: usize = 16;
/// Default pending OIDC login lifetime (5 minutes).
pub const DEFAULT_PENDING_OIDC_TTL: Duration = Duration::from_secs(300);
/// Default allowed JWT clock skew in seconds.
pub const DEFAULT_JWT_CLOCK_SKEW_SECS: u64 = 30;

/// Errors returned by OIDC discovery, PKCE, state tracking, JWKS/JWT verification, and mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcError {
    /// Discovery JSON is malformed or missing required HTTPS endpoints.
    InvalidDiscovery,
    /// Issuer in discovery or ID token does not match the configured provider issuer.
    IssuerMismatch,
    /// Configured or discovered endpoint URL is invalid or disallowed by HTTPS/egress checks.
    InvalidEndpoint,
    /// Pending OIDC login capacity reached (either global cap or per-source IP cap, `O6-4`).
    PendingCapacityExceeded,
    /// State was unknown, already consumed (replay), expired, or bound to a different browser/provider.
    InvalidState,
    /// Browser binding value is empty.
    EmptyBinding,
    /// JWKS JSON or JWK key material is malformed.
    InvalidJwks,
    /// JWT syntax, header, or claims JSON is malformed.
    MalformedJwt,
    /// JWT `alg` is unsupported (`none`, HS256, etc.) or disagrees with the JWK.
    UnsupportedAlgorithm,
    /// No matching signing JWK was found for the JWT `kid`/`alg`.
    KeyNotFound,
    /// Cryptographic JWT signature verification failed.
    InvalidSignature,
    /// JWT `aud` (or `azp` for multi-audience tokens) does not match `client_id`.
    AudienceMismatch,
    /// JWT `exp` is in the past.
    TokenExpired,
    /// JWT `nbf` is in the future.
    TokenNotYetValid,
    /// JWT `nonce` does not match the pending login nonce.
    NonceMismatch,
    /// JWT `sub` is missing or empty.
    MissingSubject,
    /// JWT `email_verified` is required by policy and not `true`.
    EmailNotVerified,
    /// Verified `(provider, sub)` has no explicit user mapping in the configured organization (`D4-2`).
    UnmappedSubject,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OidcError::InvalidDiscovery => f.write_str("invalid OIDC discovery document"),
            OidcError::IssuerMismatch => f.write_str("OIDC issuer mismatch"),
            OidcError::InvalidEndpoint => f.write_str("invalid OIDC HTTPS endpoint"),
            OidcError::PendingCapacityExceeded => {
                f.write_str("pending OIDC login capacity exceeded")
            }
            OidcError::InvalidState => f.write_str("invalid, expired, or replayed OIDC state"),
            OidcError::EmptyBinding => f.write_str("OIDC browser binding must be non-empty"),
            OidcError::InvalidJwks => f.write_str("invalid JWKS document"),
            OidcError::MalformedJwt => f.write_str("malformed JWT ID token"),
            OidcError::UnsupportedAlgorithm => f.write_str("unsupported JWT signing algorithm"),
            OidcError::KeyNotFound => f.write_str("no matching signing key found in JWKS"),
            OidcError::InvalidSignature => f.write_str("JWT signature verification failed"),
            OidcError::AudienceMismatch => f.write_str("JWT audience mismatch"),
            OidcError::TokenExpired => f.write_str("JWT ID token has expired"),
            OidcError::TokenNotYetValid => f.write_str("JWT ID token is not yet valid"),
            OidcError::NonceMismatch => f.write_str("JWT nonce mismatch"),
            OidcError::MissingSubject => f.write_str("JWT subject claim is missing"),
            OidcError::EmailNotVerified => f.write_str("JWT email_verified must be true"),
            OidcError::UnmappedSubject => {
                f.write_str("OIDC subject has no explicit provider-to-organization mapping")
            }
        }
    }
}

impl core::error::Error for OidcError {}

/// Validated OIDC discovery document (`/.well-known/openid-configuration`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

impl OidcDiscovery {
    /// Parses and validates an OIDC discovery JSON document against `expected_issuer`.
    pub fn parse_and_validate(
        raw_json: &str,
        expected_issuer: &str,
    ) -> Result<OidcDiscovery, OidcError> {
        let doc: OidcDiscovery =
            serde_json::from_str(raw_json).map_err(|_| OidcError::InvalidDiscovery)?;
        if doc.issuer != expected_issuer {
            return Err(OidcError::IssuerMismatch);
        }
        let policy = EgressPolicy::strict_https();
        for url in [
            doc.issuer.as_str(),
            doc.authorization_endpoint.as_str(),
            doc.token_endpoint.as_str(),
            doc.jwks_uri.as_str(),
        ] {
            policy
                .validate_url(url)
                .map_err(|_| OidcError::InvalidEndpoint)?;
        }
        Ok(doc)
    }
}

/// PKCE S256 verifier and challenge pair (RFC 7636).
pub struct PkcePair {
    verifier: String,
    challenge: String,
}

impl PkcePair {
    /// Generates a 256-bit PKCE verifier from `rng` and derives its SHA-256 S256 challenge.
    pub fn generate(rng: &mut dyn Rng) -> PkcePair {
        let mut raw = [0u8; 32];
        rng.fill_bytes(&mut raw);
        let verifier = base64url_encode(&raw);
        raw.zeroize();
        let challenge = pkce_s256_challenge(&verifier);
        PkcePair {
            verifier,
            challenge,
        }
    }

    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    pub const fn method(&self) -> &'static str {
        "S256"
    }
}

impl Drop for PkcePair {
    fn drop(&mut self) {
        self.verifier.zeroize();
    }
}

impl ZeroizeOnDrop for PkcePair {}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .finish()
    }
}

/// Computes `BASE64URL-ENCODE(SHA256(ASCII(verifier)))` using `sha2::Sha256`.
pub fn pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64url_encode(&digest)
}

/// Verifies a PKCE S256 `verifier` against `challenge` in constant time.
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    let derived = pkce_s256_challenge(verifier);
    ct_eq(derived.as_bytes(), challenge.as_bytes())
}

/// Selects the effective client IP from the TCP peer address and optional `X-Forwarded-For` header
/// using an explicit trusted-proxy CIDR allowlist (`O6-4`).
///
/// If the peer address is NOT inside a trusted proxy CIDR, `X-Forwarded-For` is ignored completely.
/// If the peer IS a trusted proxy, `X-Forwarded-For` is walked right-to-left (closest hop first),
/// skipping trusted proxies and returning the rightmost untrusted valid IP.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxySelector {
    trusted_cidrs: Vec<IpCidr>,
}

impl TrustedProxySelector {
    /// Parses a list of CIDR strings into a selector.
    pub fn from_cidrs(cidrs: &[&str]) -> Result<TrustedProxySelector, EgressError> {
        let mut parsed = Vec::with_capacity(cidrs.len());
        for &c in cidrs {
            parsed.push(IpCidr::parse(c)?.normalize());
        }
        Ok(TrustedProxySelector {
            trusted_cidrs: parsed,
        })
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let ip = unmap_ip(ip);
        self.trusted_cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    /// Resolves the client IP to attribute for login throttling and per-source pending OIDC caps.
    pub fn select_client_ip(&self, peer_ip: IpAddr, x_forwarded_for: Option<&str>) -> IpAddr {
        let peer = unmap_ip(peer_ip);
        if !self.is_trusted_proxy(peer) {
            return peer;
        }
        let Some(xff) = x_forwarded_for else {
            return peer;
        };
        let mut last_valid: Option<IpAddr> = None;
        for part in xff.rsplit(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.contains('%') {
                return last_valid.unwrap_or(peer);
            }
            let Ok(parsed) = trimmed.parse::<IpAddr>() else {
                return last_valid.unwrap_or(peer);
            };
            let ip = unmap_ip(parsed);
            last_valid = Some(ip);
            if !self.is_trusted_proxy(ip) {
                return ip;
            }
        }
        last_valid.unwrap_or(peer)
    }
}

/// Explicit configured OIDC provider-to-organization mapping (`D4-2`).
///
/// Soundpost NEVER performs implicit org joins from email domains or arbitrary token claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcProviderMapping {
    pub provider_id: String,
    pub org_id: Id,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub require_email_verified: bool,
    /// Explicit mapping from verified OIDC `sub` to Soundpost user `Id` inside `org_id`.
    pub subject_to_user: BTreeMap<String, Id>,
    /// Optional explicit mapping from verified provider group names to team IDs inside `org_id`.
    pub group_to_teams: BTreeMap<String, Vec<Id>>,
}

/// Resolved identity produced after verifying an ID token against an [`OidcProviderMapping`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedOidcIdentity {
    pub org_id: Id,
    pub user_id: Id,
    pub provider_id: String,
    pub subject: String,
    pub mapped_teams: Vec<Id>,
}

impl OidcProviderMapping {
    /// Resolves a verified ID token strictly through explicit `provider -> org` subject mapping.
    pub fn resolve_identity(
        &self,
        token: &VerifiedIdToken,
    ) -> Result<ResolvedOidcIdentity, OidcError> {
        if token.iss != self.issuer {
            return Err(OidcError::IssuerMismatch);
        }
        if self.require_email_verified && token.email_verified != Some(true) {
            return Err(OidcError::EmailNotVerified);
        }
        let &user_id = self
            .subject_to_user
            .get(&token.sub)
            .ok_or(OidcError::UnmappedSubject)?;
        let mut mapped_teams = Vec::new();
        for group in &token.groups {
            if let Some(teams) = self.group_to_teams.get(group) {
                for &team_id in teams {
                    if !mapped_teams.contains(&team_id) {
                        mapped_teams.push(team_id);
                    }
                }
            }
        }
        Ok(ResolvedOidcIdentity {
            org_id: self.org_id,
            user_id,
            provider_id: self.provider_id.clone(),
            subject: token.sub.clone(),
            mapped_teams,
        })
    }
}

/// Limits for [`PendingOidcStore`] (`O6-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingOidcLimits {
    pub max_global: usize,
    pub max_per_source: usize,
    pub ttl: Duration,
}

impl Default for PendingOidcLimits {
    fn default() -> Self {
        PendingOidcLimits {
            max_global: MAX_PENDING_OIDC,
            max_per_source: MAX_PENDING_OIDC_PER_SOURCE,
            ttl: DEFAULT_PENDING_OIDC_TTL,
        }
    }
}

/// Pending OIDC authorization request stored between `/oidc/start` and `/oidc/callback`.
///
/// Redacts `pkce_verifier` and `nonce` in `Debug` and zeroizes them on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingOidcLogin {
    pub state_digest: [u8; 32],
    pub nonce: String,
    pub pkce_verifier: String,
    pub browser_binding_digest: [u8; 32],
    pub provider_id: String,
    pub org_id: Id,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub source_digest: Option<[u8; 32]>,
    pub expires_at: Wall,
}

impl Drop for PendingOidcLogin {
    fn drop(&mut self) {
        self.pkce_verifier.zeroize();
        self.nonce.zeroize();
    }
}

impl ZeroizeOnDrop for PendingOidcLogin {}

impl fmt::Debug for PendingOidcLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOidcLogin")
            .field("provider_id", &self.provider_id)
            .field("org_id", &self.org_id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("nonce", &"[REDACTED]")
            .field("pkce_verifier", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Output returned to initiate the browser redirect to the OIDC provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartedOidcLogin {
    pub authorization_url: String,
    pub state: String,
    pub nonce: String,
    pub pkce_challenge: String,
    pub expires_at: Wall,
}

fn digest_tagged(tag: &[u8], value: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tag.len() + 1 + value.len());
    buf.extend_from_slice(tag);
    buf.push(0);
    buf.extend_from_slice(value.as_bytes());
    sha256(&buf)
}

/// In-memory pending OIDC login table enforcing global cap, per-source-IP cap (`O6-4`),
/// browser binding, expiry, and single-use state consumption (replay protection).
#[derive(Clone, Debug)]
pub struct PendingOidcStore {
    limits: PendingOidcLimits,
    pending: BTreeMap<[u8; 32], PendingOidcLogin>,
}

impl Default for PendingOidcStore {
    fn default() -> Self {
        Self::new(PendingOidcLimits::default())
    }
}

impl PendingOidcStore {
    pub fn new(limits: PendingOidcLimits) -> PendingOidcStore {
        PendingOidcStore {
            limits,
            pending: BTreeMap::new(),
        }
    }

    /// Removes expired pending logins at `now` and returns how many were removed.
    pub fn sweep_expired(&mut self, now: Wall) -> usize {
        let before = self.pending.len();
        self.pending.retain(|_, v| v.expires_at > now);
        before - self.pending.len()
    }

    pub fn live_count(&self, now: Wall) -> usize {
        self.pending.values().filter(|v| v.expires_at > now).count()
    }

    /// Starts a pending OIDC authorization flow with PKCE S256, state, nonce, and browser binding.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        provider: &OidcProviderMapping,
        discovery: &OidcDiscovery,
        browser_binding: &str,
        client_ip: Option<IpAddr>,
        now: Wall,
        rng: &mut dyn Rng,
    ) -> Result<StartedOidcLogin, OidcError> {
        if browser_binding.is_empty() {
            return Err(OidcError::EmptyBinding);
        }
        if provider.provider_id.is_empty() || provider.client_id.is_empty() {
            return Err(OidcError::InvalidEndpoint);
        }
        if discovery.issuer != provider.issuer {
            return Err(OidcError::IssuerMismatch);
        }
        let policy = EgressPolicy::strict_https();
        for url in [
            provider.redirect_uri.as_str(),
            discovery.authorization_endpoint.as_str(),
            discovery.token_endpoint.as_str(),
            discovery.jwks_uri.as_str(),
        ] {
            policy
                .validate_url(url)
                .map_err(|_| OidcError::InvalidEndpoint)?;
        }

        self.sweep_expired(now);
        if self.pending.len() >= self.limits.max_global {
            return Err(OidcError::PendingCapacityExceeded);
        }
        let source_digest =
            client_ip.map(|ip| digest_tagged(b"oidc-source", &unmap_ip(ip).to_string()));
        if let Some(src) = source_digest {
            let per_src = self
                .pending
                .values()
                .filter(|v| v.source_digest == Some(src))
                .count();
            if per_src >= self.limits.max_per_source {
                return Err(OidcError::PendingCapacityExceeded);
            }
        }

        let mut state_bytes = [0u8; 32];
        rng.fill_bytes(&mut state_bytes);
        let state = base64url_encode(&state_bytes);
        state_bytes.zeroize();

        let mut nonce_bytes = [0u8; 32];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = base64url_encode(&nonce_bytes);
        nonce_bytes.zeroize();

        let pkce = PkcePair::generate(rng);
        let ttl_ns = u64::try_from(self.limits.ttl.as_nanos()).unwrap_or(u64::MAX);
        let expires_at = Wall::from_nanos(now.as_nanos().saturating_add(ttl_ns));
        let state_digest = digest_tagged(b"oidc-state", &state);
        let browser_binding_digest = digest_tagged(b"oidc-binding", browser_binding);

        let record = PendingOidcLogin {
            state_digest,
            nonce: nonce.clone(),
            pkce_verifier: pkce.verifier().to_owned(),
            browser_binding_digest,
            provider_id: provider.provider_id.clone(),
            org_id: provider.org_id,
            issuer: provider.issuer.clone(),
            client_id: provider.client_id.clone(),
            redirect_uri: provider.redirect_uri.clone(),
            source_digest,
            expires_at,
        };
        self.pending.insert(state_digest, record);

        let sep = if discovery.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let authorization_url = format!(
            "{}{sep}response_type=code&scope=openid&client_id={}&redirect_uri={}&state={}&nonce={}&code_challenge={}&code_challenge_method={}",
            discovery.authorization_endpoint,
            percent_encode(&provider.client_id),
            percent_encode(&provider.redirect_uri),
            percent_encode(&state),
            percent_encode(&nonce),
            percent_encode(pkce.challenge()),
            pkce.method(),
        );

        Ok(StartedOidcLogin {
            authorization_url,
            state,
            nonce,
            pkce_challenge: pkce.challenge().to_owned(),
            expires_at,
        })
    }

    /// Atomically consumes a pending OIDC state on callback (single-use -> prevents replay) and
    /// validates expiry, browser binding, and provider/org/client/redirect binding.
    pub fn consume_callback(
        &mut self,
        provider: &OidcProviderMapping,
        state: &str,
        browser_binding: &str,
        now: Wall,
    ) -> Result<PendingOidcLogin, OidcError> {
        let key = digest_tagged(b"oidc-state", state);
        let record = self.pending.remove(&key).ok_or(OidcError::InvalidState)?;
        let binding_digest = digest_tagged(b"oidc-binding", browser_binding);
        if record.expires_at <= now
            || !ct_eq(&record.browser_binding_digest, &binding_digest)
            || record.provider_id != provider.provider_id
            || record.org_id != provider.org_id
            || record.issuer != provider.issuer
            || record.client_id != provider.client_id
            || record.redirect_uri != provider.redirect_uri
        {
            return Err(OidcError::InvalidState);
        }
        Ok(record)
    }
}

/// JSON Web Key Set (`jwks_uri` response).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// One JSON Web Key supporting RS256 (`RSA`), ES256 (`EC` P-256), and EdDSA (`OKP` Ed25519).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    // RSA parameters
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    // EC / OKP parameters
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

impl JwkSet {
    pub fn from_json(raw: &str) -> Result<JwkSet, OidcError> {
        let set: JwkSet = serde_json::from_str(raw).map_err(|_| OidcError::InvalidJwks)?;
        if set.keys.is_empty() {
            return Err(OidcError::InvalidJwks);
        }
        Ok(set)
    }
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct RawIdTokenClaims {
    iss: String,
    sub: String,
    aud: AudClaim,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    groups: Vec<String>,
}

/// Verified OIDC ID-token claims returned by [`verify_id_token`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdToken {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub nonce: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub groups: Vec<String>,
}

/// Parameters required to verify an OIDC ID token.
#[derive(Clone, Copy, Debug)]
pub struct IdTokenValidation<'a> {
    pub expected_issuer: &'a str,
    pub expected_client_id: &'a str,
    pub expected_nonce: &'a str,
    pub require_email_verified: bool,
    pub now: Wall,
    pub clock_skew_secs: u64,
}

/// Verifies a compact JWS OIDC ID token using `jwks` (`RS256`, `ES256`, `EdDSA` via `ring::signature`)
/// and validates `iss`, `aud`/`azp`, `exp`, `nbf`, `nonce`, `sub`, and `email_verified`.
pub fn verify_id_token(
    jwt: &str,
    jwks: &JwkSet,
    validation: &IdTokenValidation<'_>,
) -> Result<VerifiedIdToken, OidcError> {
    let mut segments = jwt.split('.');
    let header_b64 = segments.next().ok_or(OidcError::MalformedJwt)?;
    let payload_b64 = segments.next().ok_or(OidcError::MalformedJwt)?;
    let sig_b64 = segments.next().ok_or(OidcError::MalformedJwt)?;
    if segments.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(OidcError::MalformedJwt);
    }

    let header_bytes = base64url_decode(header_b64).ok_or(OidcError::MalformedJwt)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| OidcError::MalformedJwt)?;

    if !matches!(header.alg.as_str(), "RS256" | "ES256" | "EdDSA") {
        return Err(OidcError::UnsupportedAlgorithm);
    }

    let sig_bytes = base64url_decode(sig_b64).ok_or(OidcError::MalformedJwt)?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    // Select candidate signing keys from JWKS matching `kid` (if present in header) and algorithm/key type.
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| {
            if let Some(ref u) = k.key_use
                && u != "sig"
            {
                return false;
            }
            if let Some(ref alg) = k.alg
                && alg != &header.alg
            {
                return false;
            }
            if let Some(ref want_kid) = header.kid
                && k.kid.as_deref() != Some(want_kid.as_str())
            {
                return false;
            }
            jwk_matches_alg(k, &header.alg)
        })
        .collect();

    if candidates.is_empty() {
        return Err(OidcError::KeyNotFound);
    }

    let mut verified = false;
    for jwk in candidates {
        if verify_jws_with_jwk(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err(OidcError::InvalidSignature);
    }

    let payload_bytes = base64url_decode(payload_b64).ok_or(OidcError::MalformedJwt)?;
    let claims: RawIdTokenClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::MalformedJwt)?;

    if claims.iss != validation.expected_issuer {
        return Err(OidcError::IssuerMismatch);
    }
    if claims.sub.is_empty() {
        return Err(OidcError::MissingSubject);
    }
    let aud_list = match claims.aud {
        AudClaim::Single(s) => vec![s],
        AudClaim::Many(v) => v,
    };
    if !aud_list.iter().any(|a| a == validation.expected_client_id) {
        return Err(OidcError::AudienceMismatch);
    }
    // OIDC Core §3.1.3.7:
    // - If multiple audiences, `azp` MUST be present and equal `client_id`.
    // - If `azp` is present (even with a single audience), it MUST equal `client_id`.
    if aud_list.len() > 1 && claims.azp.as_deref() != Some(validation.expected_client_id) {
        return Err(OidcError::AudienceMismatch);
    }
    if let Some(ref azp) = claims.azp
        && azp != validation.expected_client_id
    {
        return Err(OidcError::AudienceMismatch);
    }

    let now_secs = validation.now.as_nanos() / 1_000_000_000;
    if claims.exp.saturating_add(validation.clock_skew_secs) <= now_secs {
        return Err(OidcError::TokenExpired);
    }
    if let Some(nbf) = claims.nbf
        && nbf > now_secs.saturating_add(validation.clock_skew_secs)
    {
        return Err(OidcError::TokenNotYetValid);
    }

    let nonce = claims.nonce.ok_or(OidcError::NonceMismatch)?;
    if validation.expected_nonce.is_empty()
        || !ct_eq(nonce.as_bytes(), validation.expected_nonce.as_bytes())
    {
        return Err(OidcError::NonceMismatch);
    }

    if validation.require_email_verified && claims.email_verified != Some(true) {
        return Err(OidcError::EmailNotVerified);
    }

    Ok(VerifiedIdToken {
        iss: claims.iss,
        sub: claims.sub,
        aud: aud_list,
        exp: claims.exp,
        nbf: claims.nbf,
        nonce,
        email: claims.email,
        email_verified: claims.email_verified,
        groups: claims.groups,
    })
}

fn jwk_matches_alg(jwk: &Jwk, alg: &str) -> bool {
    match alg {
        "RS256" => jwk.kty == "RSA",
        "ES256" => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-256"),
        "EdDSA" => jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"),
        _ => false,
    }
}

fn verify_jws_with_jwk(alg: &str, jwk: &Jwk, message: &[u8], sig: &[u8]) -> Result<(), OidcError> {
    match alg {
        "RS256" => {
            let n = jwk
                .n
                .as_deref()
                .and_then(base64url_decode)
                .ok_or(OidcError::InvalidJwks)?;
            let e = jwk
                .e
                .as_deref()
                .and_then(base64url_decode)
                .ok_or(OidcError::InvalidJwks)?;
            let key = RsaPublicKeyComponents { n, e };
            key.verify(&RSA_PKCS1_2048_8192_SHA256, message, sig)
                .map_err(|_| OidcError::InvalidSignature)
        }
        "ES256" => {
            let x = jwk
                .x
                .as_deref()
                .and_then(base64url_decode)
                .ok_or(OidcError::InvalidJwks)?;
            let y = jwk
                .y
                .as_deref()
                .and_then(base64url_decode)
                .ok_or(OidcError::InvalidJwks)?;
            if x.len() != 32 || y.len() != 32 {
                return Err(OidcError::InvalidJwks);
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x);
            uncompressed[33..65].copy_from_slice(&y);
            let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed);
            key.verify(message, sig)
                .map_err(|_| OidcError::InvalidSignature)
        }
        "EdDSA" => {
            let x = jwk
                .x
                .as_deref()
                .and_then(base64url_decode)
                .ok_or(OidcError::InvalidJwks)?;
            if x.len() != 32 {
                return Err(OidcError::InvalidJwks);
            }
            let key = UnparsedPublicKey::new(&ED25519, &x);
            key.verify(message, sig)
                .map_err(|_| OidcError::InvalidSignature)
        }
        _ => Err(OidcError::UnsupportedAlgorithm),
    }
}
