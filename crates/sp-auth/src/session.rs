// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Browser sessions, CSRF tokens, rotation/revocation, idle & absolute expiry, `Set-Cookie`
//! header construction, and the per-node sliding-window login/elevation failure throttle (`O47-1`).

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;

use sp_model::{Id, sha256};
use sp_sim::{Clock, Mono, Rng, Wall};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{base64url_encode, ct_eq};

/// Default absolute session lifetime (12 hours).
pub const DEFAULT_SESSION_ABSOLUTE_TTL: Duration = Duration::from_secs(12 * 3600);
/// Default idle session timeout (2 hours).
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_secs(2 * 3600);
/// Default fresh reauthentication window for sensitive actions and elevation (5 minutes).
pub const DEFAULT_FRESH_REAUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Default session cookie name.
pub const DEFAULT_SESSION_COOKIE_NAME: &str = "sp_session";

/// Default throttle sliding window (5 minutes).
pub const DEFAULT_THROTTLE_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Default max failed logins per email address per window.
pub const DEFAULT_THROTTLE_ADDRESS_LIMIT: usize = 10;
/// Default max failed logins per source IP per window.
pub const DEFAULT_THROTTLE_SOURCE_LIMIT: usize = 50;
/// Default max tracked keys per throttle table before saturation refusal.
pub const DEFAULT_THROTTLE_MAX_KEYS: usize = 4096;
/// Default max elevation-start attempts per session per window.
pub const DEFAULT_THROTTLE_ELEVATION_START_LIMIT: usize = 10;
/// Default max elevation-read misses per session per window.
pub const DEFAULT_THROTTLE_ELEVATION_READ_MISS_LIMIT: usize = 30;

/// Errors returned by session and cookie validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// Cookie name or token value contains illegal characters.
    InvalidCookieValue,
    /// Session was revoked.
    Revoked,
    /// Session passed its absolute expiration.
    AbsoluteExpired,
    /// Session passed its idle timeout.
    IdleExpired,
    /// Session token did not match.
    InvalidToken,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::InvalidCookieValue => f.write_str("invalid cookie name or token value"),
            SessionError::Revoked => f.write_str("session revoked"),
            SessionError::AbsoluteExpired => f.write_str("session absolute lifetime expired"),
            SessionError::IdleExpired => f.write_str("session idle timeout expired"),
            SessionError::InvalidToken => f.write_str("invalid session token"),
        }
    }
}

impl core::error::Error for SessionError {}

/// Session timing and cookie policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    pub idle_timeout: Duration,
    pub absolute_timeout: Duration,
    pub fresh_reauth_window: Duration,
    pub cookie_name: String,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            idle_timeout: DEFAULT_SESSION_IDLE_TTL,
            absolute_timeout: DEFAULT_SESSION_ABSOLUTE_TTL,
            fresh_reauth_window: DEFAULT_FRESH_REAUTH_WINDOW,
            cookie_name: DEFAULT_SESSION_COOKIE_NAME.to_owned(),
        }
    }
}

/// Raw bearer session secret; zeroized on drop and redacted in `Debug`.
pub struct SessionToken(String);

impl SessionToken {
    pub fn generate(rng: &mut dyn Rng) -> SessionToken {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let encoded = base64url_encode(&bytes);
        bytes.zeroize();
        SessionToken(encoded)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn digest(&self) -> [u8; 32] {
        session_token_digest(&self.0)
    }
}

impl Drop for SessionToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SessionToken {}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken([REDACTED])")
    }
}

/// Domain-separated SHA-256 digest for random 256-bit session handles.
pub fn session_token_digest(raw_token: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(24 + raw_token.len());
    input.extend_from_slice(b"soundpost/session/v1\x00");
    input.extend_from_slice(raw_token.as_bytes());
    sha256(&input)
}

/// Secrets returned once to the caller upon login or rotation.
pub struct IssuedSession {
    pub id: Id,
    pub user_id: Id,
    pub token: SessionToken,
    pub csrf_token: String,
    pub expires_at: Wall,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("token", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Persisted session state stored by the control group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub id: Id,
    pub user_id: Id,
    pub token_digest: [u8; 32],
    pub csrf_token: String,
    pub created_at: Wall,
    pub last_seen_at: Wall,
    pub reauthenticated_at: Wall,
    pub expires_at: Wall,
    pub revoked: bool,
}

impl SessionRecord {
    /// Issues a brand-new session + CSRF token pair from `rng`.
    pub fn issue(
        id: Id,
        user_id: Id,
        now: Wall,
        cfg: &SessionConfig,
        rng: &mut dyn Rng,
    ) -> (IssuedSession, SessionRecord) {
        let token = SessionToken::generate(rng);
        let mut csrf_bytes = [0u8; 32];
        rng.fill_bytes(&mut csrf_bytes);
        let csrf_token = base64url_encode(&csrf_bytes);
        csrf_bytes.zeroize();
        let ttl_ns = u64::try_from(cfg.absolute_timeout.as_nanos()).unwrap_or(u64::MAX);
        let expires_at = Wall::from_nanos(now.as_nanos().saturating_add(ttl_ns));
        let digest = token.digest();
        let record = SessionRecord {
            id,
            user_id,
            token_digest: digest,
            csrf_token: csrf_token.clone(),
            created_at: now,
            last_seen_at: now,
            reauthenticated_at: now,
            expires_at,
            revoked: false,
        };
        let issued = IssuedSession {
            id,
            user_id,
            token,
            csrf_token,
            expires_at,
        };
        (issued, record)
    }

    /// Rotates this session on login/reauthentication: revokes `self` and issues a fresh session
    /// with a new ID, token, CSRF secret, and fresh `reauthenticated_at`.
    pub fn rotate(
        &mut self,
        new_id: Id,
        now: Wall,
        cfg: &SessionConfig,
        rng: &mut dyn Rng,
    ) -> (IssuedSession, SessionRecord) {
        self.revoked = true;
        Self::issue(new_id, self.user_id, now, cfg, rng)
    }

    /// Revokes this session immediately.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Validates that this session is active (not revoked, within absolute & idle expiry).
    pub fn validate(&self, now: Wall, cfg: &SessionConfig) -> Result<(), SessionError> {
        if self.revoked {
            return Err(SessionError::Revoked);
        }
        if now >= self.expires_at {
            return Err(SessionError::AbsoluteExpired);
        }
        let idle_ns = u64::try_from(cfg.idle_timeout.as_nanos()).unwrap_or(u64::MAX);
        if now.as_nanos().saturating_sub(self.last_seen_at.as_nanos()) >= idle_ns {
            return Err(SessionError::IdleExpired);
        }
        Ok(())
    }

    /// Validates a raw token string against this record in constant time plus liveness checks.
    pub fn verify_token(
        &self,
        raw_token: &str,
        now: Wall,
        cfg: &SessionConfig,
    ) -> Result<(), SessionError> {
        let candidate = session_token_digest(raw_token);
        if !ct_eq(&self.token_digest, &candidate) {
            return Err(SessionError::InvalidToken);
        }
        self.validate(now, cfg)
    }

    /// Advances `last_seen_at` monotonically (does not shorten `last_seen_at` on clock skew).
    pub fn touch(&mut self, now: Wall) {
        if now > self.last_seen_at {
            self.last_seen_at = now;
        }
    }

    /// Reports whether the user reauthenticated within `cfg.fresh_reauth_window`.
    pub fn is_fresh(&self, now: Wall, cfg: &SessionConfig) -> bool {
        if self.validate(now, cfg).is_err() || now < self.reauthenticated_at {
            return false;
        }
        let window_ns = u64::try_from(cfg.fresh_reauth_window.as_nanos()).unwrap_or(u64::MAX);
        now.as_nanos()
            .saturating_sub(self.reauthenticated_at.as_nanos())
            < window_ns
    }

    /// Constant-time CSRF token verification (`subtle`).
    pub fn verify_csrf(&self, presented: &str) -> bool {
        !self.csrf_token.is_empty() && ct_eq(self.csrf_token.as_bytes(), presented.as_bytes())
    }
}

fn is_valid_cookie_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Builds a hardened `Set-Cookie` header value:
/// `<name>=<token>; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=<secs>`.
pub fn build_session_cookie(
    cookie_name: &str,
    token: &str,
    max_age: Duration,
) -> Result<String, SessionError> {
    if !is_valid_cookie_token(cookie_name) || !is_valid_cookie_token(token) {
        return Err(SessionError::InvalidCookieValue);
    }
    Ok(format!(
        "{cookie_name}={token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={}",
        max_age.as_secs()
    ))
}

/// Builds a `Set-Cookie` header that clears the session cookie immediately (`Max-Age=0`).
pub fn build_clear_session_cookie(cookie_name: &str) -> Result<String, SessionError> {
    if !is_valid_cookie_token(cookie_name) {
        return Err(SessionError::InvalidCookieValue);
    }
    Ok(format!(
        "{cookie_name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    ))
}

/// Configuration for [`LoginThrottle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleConfig {
    pub window: Duration,
    pub address_limit: usize,
    pub source_limit: usize,
    pub max_keys: usize,
    pub elevation_start_limit: usize,
    pub elevation_read_miss_limit: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        ThrottleConfig {
            window: DEFAULT_THROTTLE_WINDOW,
            address_limit: DEFAULT_THROTTLE_ADDRESS_LIMIT,
            source_limit: DEFAULT_THROTTLE_SOURCE_LIMIT,
            max_keys: DEFAULT_THROTTLE_MAX_KEYS,
            elevation_start_limit: DEFAULT_THROTTLE_ELEVATION_START_LIMIT,
            elevation_read_miss_limit: DEFAULT_THROTTLE_ELEVATION_READ_MISS_LIMIT,
        }
    }
}

#[derive(Clone, Debug)]
struct ThrottleTable {
    limit: usize,
    max_keys: usize,
    window: Duration,
    entries: BTreeMap<[u8; 32], Vec<Mono>>,
}

impl ThrottleTable {
    fn new(limit: usize, max_keys: usize, window: Duration) -> Self {
        ThrottleTable {
            limit: limit.max(1),
            max_keys: max_keys.max(1),
            window,
            entries: BTreeMap::new(),
        }
    }

    fn prune_key(&mut self, key: &[u8; 32], now: Mono) {
        let window = self.window;
        let remove = match self.entries.get_mut(key) {
            Some(times) => {
                times.retain(|&t| t.plus(window) > now);
                times.is_empty()
            }
            None => false,
        };
        if remove {
            self.entries.remove(key);
        }
    }

    fn prune_all(&mut self, now: Mono) {
        let window = self.window;
        self.entries.retain(|_, times| {
            times.retain(|&t| t.plus(window) > now);
            !times.is_empty()
        });
    }

    fn wait_duration(&mut self, key: [u8; 32], now: Mono) -> Duration {
        if !self.entries.contains_key(&key) {
            return self.saturated_wait(now);
        }
        self.prune_key(&key, now);
        match self.entries.get(&key) {
            Some(times) if times.len() >= self.limit => {
                let unblock_at = times[0].plus(self.window);
                unblock_at.since(now)
            }
            _ => Duration::ZERO,
        }
    }

    /// When the table is full of blocked keys, never evict a blocked key; refuse new keys until
    /// the earliest block expires.
    fn saturated_wait(&mut self, now: Mono) -> Duration {
        if self.entries.len() < self.max_keys {
            return Duration::ZERO;
        }
        self.prune_all(now);
        if self.entries.len() < self.max_keys {
            return Duration::ZERO;
        }
        let mut earliest: Option<Mono> = None;
        for times in self.entries.values() {
            if times.len() < self.limit {
                return Duration::ZERO;
            }
            let exp = times[0].plus(self.window);
            earliest = Some(match earliest {
                Some(cur) => cur.min(exp),
                None => exp,
            });
        }
        earliest.map_or(Duration::ZERO, |e| e.since(now))
    }

    fn make_room(&mut self, now: Mono) -> bool {
        self.prune_all(now);
        if self.entries.len() < self.max_keys {
            return true;
        }
        // Evict the non-blocked key with the oldest most-recent failure; never evict blocked keys.
        let mut victim: Option<([u8; 32], Mono)> = None;
        for (&k, times) in &self.entries {
            if times.len() >= self.limit {
                continue;
            }
            if let Some(&last) = times.last()
                && victim.is_none_or(|(_, best)| last < best)
            {
                victim = Some((k, last));
            }
        }
        if let Some((k, _)) = victim {
            self.entries.remove(&k);
            true
        } else {
            false
        }
    }

    fn record(&mut self, key: [u8; 32], now: Mono) {
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.max_keys && !self.make_room(now) {
                return;
            }
            self.entries.insert(key, Vec::new());
        }
        self.prune_key(&key, now);
        let times = self.entries.entry(key).or_default();
        if times.len() >= self.limit {
            times.remove(0);
        }
        times.push(now);
    }

    fn clear_key(&mut self, key: &[u8; 32]) {
        self.entries.remove(key);
    }
}

fn throttle_key(kind: &str, value: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(kind.len() + 1 + value.len());
    input.extend_from_slice(kind.as_bytes());
    input.push(0);
    input.extend_from_slice(value.as_bytes());
    sha256(&input)
}

fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Per-node sliding-window login and elevation failure throttle (`O47-1`).
///
/// Uses [`Clock::now_mono`] exclusively so NTP wall-clock jumps never bypass or extend blocks.
#[derive(Clone, Debug)]
pub struct LoginThrottle {
    address: ThrottleTable,
    source: ThrottleTable,
    elevation_start: ThrottleTable,
    elevation_read_miss: ThrottleTable,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new(ThrottleConfig::default())
    }
}

impl LoginThrottle {
    pub fn new(cfg: ThrottleConfig) -> LoginThrottle {
        LoginThrottle {
            address: ThrottleTable::new(cfg.address_limit, cfg.max_keys, cfg.window),
            source: ThrottleTable::new(cfg.source_limit, cfg.max_keys, cfg.window),
            elevation_start: ThrottleTable::new(
                cfg.elevation_start_limit,
                cfg.max_keys,
                cfg.window,
            ),
            elevation_read_miss: ThrottleTable::new(
                cfg.elevation_read_miss_limit,
                cfg.max_keys,
                cfg.window,
            ),
        }
    }

    /// Checks whether a login attempt for `(email, source)` is allowed; returns `Err(retry_after)` if throttled.
    pub fn check_login(
        &mut self,
        email: &str,
        source: Option<&str>,
        clock: &dyn Clock,
    ) -> Result<(), Duration> {
        let now = clock.now_mono();
        let mut wait = self
            .address
            .wait_duration(throttle_key("address", &normalize_email(email)), now);
        if let Some(src) = source.filter(|s| !s.is_empty()) {
            let src_wait = self.source.wait_duration(throttle_key("source", src), now);
            if src_wait > wait {
                wait = src_wait;
            }
        }
        if wait.is_zero() { Ok(()) } else { Err(wait) }
    }

    /// Records a failed login attempt for `(email, source)`.
    pub fn record_login_failure(&mut self, email: &str, source: Option<&str>, clock: &dyn Clock) {
        let now = clock.now_mono();
        self.address
            .record(throttle_key("address", &normalize_email(email)), now);
        if let Some(src) = source.filter(|s| !s.is_empty()) {
            self.source.record(throttle_key("source", src), now);
        }
    }

    /// Clears only the email address counter after a successful login (never clears the source IP counter).
    pub fn record_login_success(&mut self, email: &str) {
        self.address
            .clear_key(&throttle_key("address", &normalize_email(email)));
    }

    /// Checks and records an elevation-start attempt for `session_id`.
    pub fn check_and_record_elevation_start(
        &mut self,
        session_id: Id,
        clock: &dyn Clock,
    ) -> Result<(), Duration> {
        let now = clock.now_mono();
        let key = throttle_key("elevation-start", &session_id.to_string());
        let wait = self.elevation_start.wait_duration(key, now);
        if !wait.is_zero() {
            return Err(wait);
        }
        self.elevation_start.record(key, now);
        Ok(())
    }

    /// Checks whether elevation lookup for `session_id` is currently throttled.
    pub fn check_elevation_read(
        &mut self,
        session_id: Id,
        clock: &dyn Clock,
    ) -> Result<(), Duration> {
        let now = clock.now_mono();
        let key = throttle_key("elevation-read", &session_id.to_string());
        let wait = self.elevation_read_miss.wait_duration(key, now);
        if wait.is_zero() { Ok(()) } else { Err(wait) }
    }

    /// Records an elevation lookup miss (guessing defense).
    pub fn record_elevation_read_miss(&mut self, session_id: Id, clock: &dyn Clock) {
        let now = clock.now_mono();
        let key = throttle_key("elevation-read", &session_id.to_string());
        self.elevation_read_miss.record(key, now);
    }
}
