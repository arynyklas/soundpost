// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Runtime and native profile chunk assembly, capability verification, signed pagination
//! cursors, and independently authorized link resolution (`C04-2`, `D10.2-1`).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_auth::{Permission, Scope};
use sp_model::Cause;
use sp_model::{
    Capability, ClockStamp, Cursor, Fault, Id, InvalidReason, LossReport, ProfileChunk,
    ProfileFrame, ProfileInterval, ProfileNativeDomain, ProfileNativeLoss, ProfileSample,
    ProfileStack, Signal,
};

/// Maximum samples/intervals requested in one profile read window.
pub const MAX_WINDOW_SAMPLES: u32 = 8192;
/// Maximum frames in one profile chunk.
pub const MAX_CHUNK_FRAMES: usize = 4096;
/// Maximum stacks in one profile chunk.
pub const MAX_CHUNK_STACKS: usize = 4096;
/// Maximum frames per stack entry.
pub const MAX_STACK_DEPTH: usize = 128;
/// Maximum total frames or stacks in an assembled view.
pub const MAX_VIEW_TABLE: usize = 8192;
/// Maximum native loss records in one view.
pub const MAX_NATIVE_LOSS: usize = 256;
/// Maximum chunks assembled per read.
pub const MAX_CHUNKS_PER_READ: usize = 64;
/// Maximum links resolved per read.
pub const MAX_LINKS_PER_READ: usize = 128;
/// Maximum serialized response size (4 MiB).
pub const MAX_VIEW_BYTES: usize = 4 << 20;
/// Cursor lifetime in seconds (15 minutes).
pub const CURSOR_TTL_SECS: i64 = 15 * 60;

/// Closed partiality reason codes for [`ProfileView::reasons`].
pub const REASON_MISSING_CAPABILITY_OR_PAGE: &str = "missing_capability_or_page";
pub const REASON_MISSING_CHUNK: &str = "missing_chunk";
pub const REASON_COVERAGE_INCOMPLETE: &str = "coverage_incomplete";
pub const REASON_NO_OBSERVATIONS_IN_WINDOW: &str = "no_observations_in_window";

/// Reports whether `reason` is one of the closed profile partiality codes.
pub fn reason_known(reason: &str) -> bool {
    matches!(
        reason,
        REASON_MISSING_CAPABILITY_OR_PAGE
            | REASON_MISSING_CHUNK
            | REASON_COVERAGE_INCOMPLETE
            | REASON_NO_OBSERVATIONS_IN_WINDOW
    )
}

/// Time window and pagination selector for a profile read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileWindow {
    pub start_ns: i64,
    pub end_ns: i64,
    pub max_samples: u32,
    pub cursor: Option<String>,
    pub min_cursors: Vec<Cursor>,
}

/// Capability record paired with its immutable record ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRecord {
    pub id: Id,
    pub value: Capability,
}

/// Correlation strength for a linked replay, trace, or profile (`C04-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkCorrelation {
    Explicit,
    TimeOverlapInference,
}

/// Target link attached to a profile page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileReference {
    pub project_id: Id,
    pub build_id: Id,
    pub kind: String,
    pub id: Id,
    pub correlation: LinkCorrelation,
}

/// Independently authorized resolution result (`C04-2`).
/// Missing and unauthorized targets both return `available = false, reference = None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedReference {
    pub reference: Option<ProfileReference>,
    pub available: bool,
}

/// One scanned page of profile chunks and accompanying metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilePage {
    pub project: Id,
    pub source: Id,
    pub chunks: Vec<ProfileChunk>,
    pub capabilities: Vec<CapabilityRecord>,
    pub loss: Vec<LossReport>,
    pub links: Vec<ProfileReference>,
    pub watermarks: Vec<Cursor>,
    pub complete: bool,
}

/// Assembled, authorized profile view returned to callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileView {
    pub profile_id: Id,
    pub process_id: Id,
    pub project_id: Id,
    pub method: String,
    pub units: String,
    pub clock: ClockStamp,
    pub native_domain: Option<ProfileNativeDomain>,
    pub frames: Vec<ProfileFrame>,
    pub stacks: Vec<ProfileStack>,
    pub samples: Vec<ProfileSample>,
    pub intervals: Vec<ProfileInterval>,
    pub capabilities: Vec<CapabilityRecord>,
    pub loss: Vec<LossReport>,
    pub loss_count: u64,
    pub native_loss: Vec<ProfileNativeLoss>,
    pub truncated: bool,
    pub blocked_ns: Option<u64>,
    pub runnable_ns: Option<u64>,
    pub unknown_ns: Option<u64>,
    pub links: Vec<ResolvedReference>,
    pub watermarks: Vec<Cursor>,
    pub completeness: String,
    pub reasons: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Storage seam for scanning profile pages.
pub trait ProfileScanner: Send + Sync {
    fn scan_profile(
        &self,
        scope: &Scope,
        profile_id: Id,
        window: &ProfileWindow,
    ) -> Result<Vec<ProfilePage>, Fault>;
}

/// Authorization revalidation seam.
pub trait ProfileAuthorizer: Send + Sync {
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault>;
}

/// Independent target link resolver seam (`C04-2`).
pub trait ProfileLinkResolver: Send + Sync {
    fn resolve(
        &self,
        scope: &Scope,
        refs: &[ProfileReference],
    ) -> Result<Vec<ResolvedReference>, Fault>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorToken {
    org: String,
    project: String,
    profile: String,
    fingerprint: String,
    epoch: u64,
    start_ns: i64,
    end_ns: i64,
    offset: u32,
    expires_unix: i64,
}

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Authorized runtime and native profile reader (`C04-2`, `D10.2-1`).
pub struct ProfileService<S, A, L> {
    scanner: S,
    authorizer: A,
    links: L,
    cursor_key: [u8; 32],
}

impl<S, A, L> ProfileService<S, A, L>
where
    S: ProfileScanner,
    A: ProfileAuthorizer,
    L: ProfileLinkResolver,
{
    /// Constructs a profile service with an explicit 32-byte HMAC key for pagination cursors.
    pub fn new(scanner: S, authorizer: A, links: L, cursor_key: [u8; 32]) -> Self {
        Self {
            scanner,
            authorizer,
            links,
            cursor_key,
        }
    }

    fn encode_cursor(&self, token: &CursorToken) -> Result<String, Fault> {
        let mut raw = serde_json::to_vec(token)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        let mac = hmac_sha256(&self.cursor_key, &raw);
        raw.extend_from_slice(&mac);
        Ok(URL_SAFE_NO_PAD.encode(&raw))
    }

    fn decode_cursor(
        &self,
        text: &str,
        scope: &Scope,
        project: Id,
        profile_id: Id,
        window: &ProfileWindow,
        now_unix_secs: i64,
    ) -> Result<CursorToken, Fault> {
        if text.len() > 16_384 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if decoded.len() < 32 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let (body, sig) = decoded.split_at(decoded.len() - 32);
        let expected = hmac_sha256(&self.cursor_key, body);
        if !constant_time_eq_32(sig, &expected) {
            return Err(Fault::from(Cause::NotFound));
        }
        sp_model::validate(body).map_err(|_| Fault::from(Cause::NotFound))?;
        let token: CursorToken =
            serde_json::from_slice(body).map_err(|_| Fault::from(Cause::NotFound))?;
        if token.org != scope.org().to_string()
            || token.project != project.to_string()
            || token.profile != profile_id.to_string()
            || token.fingerprint != scope.fingerprint().to_string()
            || token.epoch != scope.policy_epoch().get()
            || token.start_ns != window.start_ns
            || token.end_ns != window.end_ns
            || token.expires_unix <= now_unix_secs
        {
            return Err(Fault::from(Cause::NotFound));
        }
        Ok(token)
    }

    /// Reads and assembles an authorized profile view for `project` and `profile_id`.
    pub fn read(
        &self,
        scope: &Scope,
        project: Id,
        profile_id: Id,
        window: &ProfileWindow,
        now_unix_secs: i64,
    ) -> Result<ProfileView, Fault> {
        self.authorizer
            .revalidate(scope)
            .map_err(|_| Fault::from(Cause::NotFound))?;
        if !scope.allows(project, Permission::ProfilesRead) {
            return Err(Fault::from(Cause::NotFound));
        }
        if window.end_ns <= window.start_ns
            || window.max_samples == 0
            || window.max_samples > MAX_WINDOW_SAMPLES
            || window.min_cursors.len() > 64
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let mut offset: u32 = 0;
        let mut expires_unix = now_unix_secs.saturating_add(CURSOR_TTL_SECS);
        if let Some(ref raw_cursor) = window.cursor {
            let tok = self.decode_cursor(
                raw_cursor,
                scope,
                project,
                profile_id,
                window,
                now_unix_secs,
            )?;
            offset = tok.offset;
            expires_unix = tok.expires_unix;
        }

        let pages = self
            .scanner
            .scan_profile(scope, profile_id, window)
            .map_err(|_| Fault::from(Cause::NotFound))?;

        let mut chunks: Vec<ProfileChunk> = Vec::new();
        let mut capabilities: Vec<CapabilityRecord> = Vec::new();
        let mut loss: Vec<LossReport> = Vec::new();
        let mut watermarks: Vec<Cursor> = Vec::new();
        let mut refs: Vec<ProfileReference> = Vec::new();
        let mut completeness = "complete".to_owned();
        let mut reasons: Vec<String> = Vec::new();
        let mut approx_bytes: usize = 0;

        for page in pages {
            self.authorizer
                .revalidate(scope)
                .map_err(|_| Fault::from(Cause::NotFound))?;
            if page.project != project {
                return Err(Fault::from(Cause::NotFound));
            }
            if chunks.len() + page.chunks.len() > MAX_CHUNKS_PER_READ {
                return Err(Fault::from(Cause::TooLarge));
            }
            for c in &page.chunks {
                if c.profile_id != profile_id {
                    return Err(Fault::from(Cause::Corrupt));
                }
                approx_bytes += c.frames.len() * 64
                    + c.stacks.len() * 32
                    + c.samples.len() * 48
                    + c.intervals.len() * 48;
                if approx_bytes > MAX_VIEW_BYTES {
                    return Err(Fault::from(Cause::TooLarge));
                }
            }
            if !page.complete || !capabilities_complete(&page) {
                completeness = "partial".to_owned();
                push_unique(&mut reasons, REASON_MISSING_CAPABILITY_OR_PAGE);
            }
            capabilities.extend(page.capabilities);
            loss.extend(page.loss);
            watermarks.extend(page.watermarks);
            refs.extend(page.links);
            chunks.extend(page.chunks);
        }

        if chunks.is_empty() {
            return Err(Fault::from(Cause::NotFound));
        }
        if refs.len() > MAX_LINKS_PER_READ {
            return Err(Fault::from(Cause::TooLarge));
        }

        chunks.sort_by_key(|c| c.sequence.unwrap_or(0));

        let first = &chunks[0];
        let mut view = ProfileView {
            profile_id: first.profile_id,
            process_id: first.process_id,
            project_id: project,
            method: first.method.clone(),
            units: first.units.clone(),
            clock: first.clock.clone(),
            native_domain: first.native_domain,
            frames: Vec::new(),
            stacks: Vec::new(),
            samples: Vec::new(),
            intervals: Vec::new(),
            capabilities,
            loss,
            loss_count: 0,
            native_loss: Vec::new(),
            truncated: false,
            blocked_ns: None,
            runnable_ns: None,
            unknown_ns: None,
            links: Vec::new(),
            watermarks,
            completeness,
            reasons,
            next_cursor: None,
        };

        let mut expected_seq = 1u64;
        let mut total_obs = 0u32;
        for chunk in &chunks {
            if chunk.native_domain.is_some() {
                let seq = chunk.sequence.unwrap_or(0);
                if seq < expected_seq {
                    return Err(Fault::from(Cause::Corrupt));
                }
                if seq != expected_seq {
                    view.completeness = "partial".to_owned();
                    push_unique(&mut view.reasons, REASON_MISSING_CHUNK);
                }
                expected_seq = seq.saturating_add(1);
            }
            let clipped = clip_chunk(chunk, window)?;
            let count = u32::try_from(clipped.samples.len() + clipped.intervals.len())
                .map_err(|_| Fault::from(Cause::TooLarge))?;
            let skip = offset.saturating_sub(total_obs).min(count);
            append_chunk(&mut view, &clipped, skip, window.max_samples)?;
            total_obs = total_obs
                .checked_add(count)
                .ok_or_else(|| Fault::from(Cause::TooLarge))?;
        }

        let last = chunks.last().expect("non-empty chunks");
        if (last.native_domain.is_some() && last.complete != Some(true))
            || view.truncated
            || view.loss_count > 0
            || !view.native_loss.is_empty()
            || !view.loss.is_empty()
        {
            view.completeness = "partial".to_owned();
            push_unique(&mut view.reasons, REASON_COVERAGE_INCOMPLETE);
        }

        let emitted = (view.samples.len() + view.intervals.len()) as u32;
        if offset > total_obs {
            return Err(Fault::from(Cause::NotFound));
        }
        if offset + emitted < total_obs {
            let next = CursorToken {
                org: scope.org().to_string(),
                project: project.to_string(),
                profile: profile_id.to_string(),
                fingerprint: scope.fingerprint().to_string(),
                epoch: scope.policy_epoch().get(),
                start_ns: window.start_ns,
                end_ns: window.end_ns,
                offset: offset + emitted,
                expires_unix,
            };
            view.next_cursor = Some(self.encode_cursor(&next)?);
        }
        if emitted == 0 {
            view.completeness = "partial".to_owned();
            push_unique(&mut view.reasons, REASON_NO_OBSERVATIONS_IN_WINDOW);
        }

        let mut resolved = self
            .links
            .resolve(scope, &refs)
            .map_err(|_| Fault::from(Cause::NotFound))?;
        if resolved.len() != refs.len() {
            return Err(Fault::from(Cause::Corrupt));
        }
        for (i, res) in resolved.iter_mut().enumerate() {
            if !res.available {
                // Missing and unauthorized targets disclose nothing (C04-2).
                res.reference = None;
            } else if res.reference.as_ref() != Some(&refs[i]) {
                return Err(Fault::from(Cause::Corrupt));
            }
        }
        view.links = resolved;

        self.authorizer
            .revalidate(scope)
            .map_err(|_| Fault::from(Cause::NotFound))?;
        Ok(view)
    }
}

fn push_unique(vec: &mut Vec<String>, reason: &str) {
    if !vec.iter().any(|r| r == reason) {
        vec.push(reason.to_owned());
    }
}

/// Checks whether every chunk's primary and native capabilities are present and consistent.
pub fn capabilities_complete(page: &ProfilePage) -> bool {
    let mut found: BTreeMap<Id, &Capability> = BTreeMap::new();
    for rec in &page.capabilities {
        if found.insert(rec.id, &rec.value).is_some() {
            return false;
        }
    }
    for chunk in &page.chunks {
        let Some(primary) = found.get(&chunk.capability_id) else {
            return false;
        };
        if primary.signal != Signal::ProfileChunk || primary.clock_domain != chunk.clock.domain {
            return false;
        }
        let mut methods: BTreeSet<&str> = BTreeSet::new();
        for cid in &chunk.native_capabilities {
            let Some(cap) = found.get(cid) else {
                return false;
            };
            if cap.signal != Signal::ProfileChunk || cap.clock_domain != chunk.clock.domain {
                return false;
            }
            if chunk.native_domain.is_some()
                && (cap.runtime != "native_linux" || !methods.insert(cap.method.as_str()))
            {
                return false;
            }
        }
        if chunk.native_domain.is_some()
            && (methods.len() != 3
                || !methods.contains("native_cpu")
                || !methods.contains("native_offcpu")
                || !methods.contains("native_runqueue_split")
                || primary.method != "native_cpu")
        {
            return false;
        }
    }
    true
}

/// Maps a chunk-local monotonic timestamp into wall nanoseconds using the chunk's own clock.
pub fn mono_to_wall(clock: &ClockStamp, at_mono_ns: u64) -> Option<i64> {
    if at_mono_ns >= clock.mono_ns {
        let delta = i64::try_from(at_mono_ns - clock.mono_ns).ok()?;
        clock.wall_ns.checked_add(delta)
    } else {
        let delta = i64::try_from(clock.mono_ns - at_mono_ns).ok()?;
        clock.wall_ns.checked_sub(delta)
    }
}

/// Clips samples, intervals, and native loss of one chunk to `[window.start_ns, window.end_ns)`.
pub fn clip_chunk(chunk: &ProfileChunk, window: &ProfileWindow) -> Result<ProfileChunk, Fault> {
    let mut out = chunk.clone();
    out.samples.clear();
    out.intervals.clear();
    out.native_loss.clear();

    for s in &chunk.samples {
        let at_wall = if chunk.native_domain.is_some() && s.at_ns >= 0 {
            mono_to_wall(&chunk.clock, s.at_ns as u64).ok_or_else(|| Fault::from(Cause::Corrupt))?
        } else {
            s.at_ns
        };
        if at_wall >= window.start_ns && at_wall < window.end_ns {
            out.samples.push(s.clone());
        }
    }

    for iv in &chunk.intervals {
        if iv.end_ns < iv.start_ns {
            return Err(Fault::from(Cause::Corrupt));
        }
        let (start_w, end_w) =
            if chunk.native_domain.is_some() && iv.start_ns >= 0 && iv.end_ns >= 0 {
                (
                    mono_to_wall(&chunk.clock, iv.start_ns as u64)
                        .ok_or_else(|| Fault::from(Cause::Corrupt))?,
                    mono_to_wall(&chunk.clock, iv.end_ns as u64)
                        .ok_or_else(|| Fault::from(Cause::Corrupt))?,
                )
            } else {
                (iv.start_ns, iv.end_ns)
            };
        if end_w <= window.start_ns || start_w >= window.end_ns {
            continue;
        }
        let mut clipped = iv.clone();
        if start_w < window.start_ns {
            clipped.start_ns = clipped
                .start_ns
                .checked_add(window.start_ns - start_w)
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        }
        if end_w > window.end_ns {
            clipped.end_ns = clipped
                .end_ns
                .checked_sub(end_w - window.end_ns)
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        }
        out.intervals.push(clipped);
    }

    for nl in &chunk.native_loss {
        let at_wall =
            mono_to_wall(&chunk.clock, nl.at_ns).ok_or_else(|| Fault::from(Cause::Corrupt))?;
        if at_wall >= window.start_ns && at_wall < window.end_ns {
            out.native_loss.push(nl.clone());
        }
    }
    Ok(out)
}

fn append_chunk(
    view: &mut ProfileView,
    chunk: &ProfileChunk,
    skip: u32,
    max_samples: u32,
) -> Result<(), Fault> {
    if chunk.frames.len() > MAX_CHUNK_FRAMES
        || chunk.stacks.len() > MAX_CHUNK_STACKS
        || chunk.samples.len() > MAX_WINDOW_SAMPLES as usize
        || chunk.intervals.len() > MAX_WINDOW_SAMPLES as usize
    {
        return Err(Fault::from(Cause::Corrupt));
    }
    if view.profile_id != chunk.profile_id
        || view.process_id != chunk.process_id
        || view.method != chunk.method
        || view.units != chunk.units
        || view.clock != chunk.clock
        || view.native_domain != chunk.native_domain
    {
        return Err(Fault::from(Cause::Corrupt));
    }
    if chunk.native_loss.len() > MAX_NATIVE_LOSS
        || chunk.native_loss.len() > MAX_NATIVE_LOSS - view.native_loss.len()
    {
        return Err(Fault::from(Cause::TooLarge));
    }
    view.native_loss.extend(chunk.native_loss.iter().cloned());
    view.loss_count = view
        .loss_count
        .checked_add(chunk.loss)
        .ok_or_else(|| Fault::from(Cause::Corrupt))?;
    view.truncated = view.truncated || chunk.truncated;

    let mut frame_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut stack_map: BTreeMap<u32, u32> = BTreeMap::new();

    let remap_stack = |old: u32,
                       view: &mut ProfileView,
                       frame_map: &mut BTreeMap<u32, u32>,
                       stack_map: &mut BTreeMap<u32, u32>|
     -> Result<u32, Fault> {
        if let Some(&mapped) = stack_map.get(&old) {
            return Ok(mapped);
        }
        let stack = chunk
            .stacks
            .get(old as usize)
            .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        if stack.frames.len() > MAX_STACK_DEPTH {
            return Err(Fault::from(Cause::Corrupt));
        }
        let mut refs = Vec::with_capacity(stack.frames.len());
        for &f_idx in &stack.frames {
            let frame = chunk
                .frames
                .get(f_idx as usize)
                .ok_or_else(|| Fault::from(Cause::Corrupt))?;
            let mapped_f = if let Some(&nf) = frame_map.get(&f_idx) {
                nf
            } else {
                if view.frames.len() >= MAX_VIEW_TABLE {
                    return Err(Fault::from(Cause::TooLarge));
                }
                let nf = view.frames.len() as u32;
                view.frames.push(frame.clone());
                frame_map.insert(f_idx, nf);
                nf
            };
            refs.push(mapped_f);
        }
        if view.stacks.len() >= MAX_VIEW_TABLE {
            return Err(Fault::from(Cause::TooLarge));
        }
        let ns = view.stacks.len() as u32;
        view.stacks.push(ProfileStack { frames: refs });
        stack_map.insert(old, ns);
        Ok(ns)
    };

    let mut at = 0u32;
    for s in &chunk.samples {
        if s.count == 0 || (s.stack as usize) >= chunk.stacks.len() {
            return Err(Fault::from(Cause::Corrupt));
        }
        if at < skip || (view.samples.len() + view.intervals.len()) as u32 >= max_samples {
            at += 1;
            continue;
        }
        let mapped_stack = remap_stack(s.stack, view, &mut frame_map, &mut stack_map)?;
        let mut owned = s.clone();
        owned.stack = mapped_stack;
        view.samples.push(owned);
        at += 1;
    }

    for iv in &chunk.intervals {
        if iv.end_ns < iv.start_ns || iv.correction {
            return Err(Fault::from(Cause::Corrupt));
        }
        if let Some(st) = iv.stack
            && (st as usize) >= chunk.stacks.len()
        {
            return Err(Fault::from(Cause::Corrupt));
        }
        if at < skip || (view.samples.len() + view.intervals.len()) as u32 >= max_samples {
            at += 1;
            continue;
        }
        let mut owned = iv.clone();
        if let Some(st) = iv.stack {
            owned.stack = Some(remap_stack(st, view, &mut frame_map, &mut stack_map)?);
        }
        let dur =
            u64::try_from(iv.end_ns - iv.start_ns).map_err(|_| Fault::from(Cause::Corrupt))?;
        let slot = match iv.kind.as_str() {
            "blocked" => &mut view.blocked_ns,
            "runnable" => &mut view.runnable_ns,
            "unknown_offcpu" => &mut view.unknown_ns,
            _ => return Err(Fault::from(Cause::Corrupt)),
        };
        let next = slot
            .unwrap_or(0)
            .checked_add(dur)
            .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        *slot = Some(next);
        view.intervals.push(owned);
        at += 1;
    }

    Ok(())
}
