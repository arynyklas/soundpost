// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Closed C04 `ProfileChunk` & `Capability` wire export and non-additive correction application
//! (`C10-2`, `C10-3`, `O38-1`, `R08-1`).
//!
//! Exports sanitized native captures directly into `sp_model::ProfileChunk`,
//! `sp_model::Capability`, `sp_model::LossReport`, `sp_model::WireRecord`, and
//! `sp_model::WireBatch` with ZERO raw stack bytes, ZERO comm/cmdline/env strings, and
//! deterministic frame/stack interning.

use std::collections::{BTreeMap, BTreeSet};

use sp_model::{
    AcquisitionScope, Capability as WireCapability, ClockDomain as WireClockDomain, ClockStamp, Id,
    LossReason, LossReport, ProfileChunk, ProfileFrame, ProfileInterval, ProfileNativeDomain,
    ProfileNativeLoss, ProfileNativeSample, ProfileNativeTask, ProfileSample, ProfileStack,
    RouteSlot, Signal, WIRE_BATCH_VERSION, WireBatch, WirePayload, WireRecord, WireResource,
};

use crate::capability::{CapabilityStatus, NativeCapabilities};
use crate::elf::{ElfSymbolInfo, MappingEpochs, ResolvedFrame};
use crate::types::{
    CallchainContext, FrameReason, Interval, IntervalKind, NativeClockDomain, NativeError, Reason,
    SanitizedEvent, SanitizedPayload, TaskKey,
};

/// Maximum canonical JSON byte size of one exported C04 `ProfileChunk` (192 KiB).
pub const MAX_EXPORT_CHUNK_BYTES: usize = 192 << 10;

/// Maximum native loss entries carried on one `ProfileChunk`.
pub const MAX_NATIVE_LOSS_ENTRIES: usize = 256;

/// Export assembly metadata binding a native capture to its C04/C03 wire envelope.
#[derive(Clone, Debug)]
pub struct ExportRequest {
    pub profile_id: Id,
    pub process_id: Id,
    pub host_id: Id,
    pub boot_id: Id,
    pub build_id: Id,
    pub policy_revision: u64,
    pub start_ns: i64,
    pub end_ns: i64,
    pub clock: ClockStamp,
    pub domain: NativeClockDomain,
    pub capabilities: NativeCapabilities,
    pub capability_ids: [Id; 3],
    pub complete: bool,
    pub truncated: bool,
}

/// Aggregated measured durations after applying non-additive coverage corrections (`C10-3`, `O38-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AggregatedCoverage {
    pub sampled_on_cpu_samples: u64,
    pub blocked_ns: u64,
    pub runnable_delay_ns: u64,
    pub unknown_split_ns: u64,
    pub censored_ns: u64,
    /// Number of intervals invalidated or split by non-additive corrections.
    pub invalidated_intervals: usize,
    /// Count of non-additive corrections observed (NEVER summed into measured time).
    pub correction_count: usize,
}

/// Applies non-additive coverage replacements (`correction == true`) to a stream of correlated
/// intervals before aggregation (`C10-3`, `O38-1`).
///
/// - A domain-wide correction (`task == None`) invalidates every overlapping scheduler interval
///   for all tasks, splitting straddling intervals at the correction edges.
/// - A per-task correction (`task == Some(k)`) invalidates/splits ONLY task `k`'s overlapping
///   scheduler intervals; other tasks' intervals remain intact (`O38-1`).
/// - CPU observations (`SampledOnCpu`) remain independently typed in `native_samples`.
/// - Corrections are NEVER summed as measured elapsed time.
pub fn aggregate_with_corrections(
    intervals: &[Interval],
) -> Result<AggregatedCoverage, NativeError> {
    for iv in intervals {
        iv.validate()?;
    }
    let corrections: Vec<&Interval> = intervals.iter().filter(|iv| iv.correction).collect();
    let mut agg = AggregatedCoverage {
        correction_count: corrections.len(),
        ..AggregatedCoverage::default()
    };

    for iv in intervals {
        if iv.correction {
            // Non-additive coverage replacement: NEVER summed as measured time!
            continue;
        }
        if iv.kind == IntervalKind::SampledOnCpu {
            agg.sampled_on_cpu_samples = agg
                .sampled_on_cpu_samples
                .checked_add(iv.measure.value)
                .ok_or(NativeError::Invalid)?;
            continue;
        }
        // Subtract all applicable corrections from [iv.start_ns, iv.end_ns).
        let mut surviving = vec![(iv.start_ns, iv.end_ns)];
        let mut touched = false;
        for corr in &corrections {
            let applies = match (&corr.task, &iv.task) {
                (None, _) => true,
                (Some(ct), Some(it)) => ct == it,
                (Some(_), None) => false,
            };
            if !applies || corr.end_ns <= corr.start_ns {
                continue;
            }
            let mut next_surviving = Vec::with_capacity(surviving.len() + 1);
            for (s, e) in surviving {
                if corr.end_ns <= s || corr.start_ns >= e {
                    next_surviving.push((s, e));
                } else {
                    touched = true;
                    if corr.start_ns > s {
                        next_surviving.push((s, corr.start_ns));
                    }
                    if corr.end_ns < e {
                        next_surviving.push((corr.end_ns, e));
                    }
                }
            }
            surviving = next_surviving;
        }
        if touched {
            agg.invalidated_intervals += 1;
        }
        let valid_ns: u64 = surviving.iter().map(|(s, e)| e - s).sum();
        let invalidated_ns = (iv.end_ns - iv.start_ns) - valid_ns;
        agg.unknown_split_ns = agg
            .unknown_split_ns
            .checked_add(invalidated_ns)
            .ok_or(NativeError::Invalid)?;
        match iv.kind {
            IntervalKind::Blocked => {
                agg.blocked_ns = agg
                    .blocked_ns
                    .checked_add(valid_ns)
                    .ok_or(NativeError::Invalid)?;
            }
            IntervalKind::RunnableDelay => {
                agg.runnable_delay_ns = agg
                    .runnable_delay_ns
                    .checked_add(valid_ns)
                    .ok_or(NativeError::Invalid)?;
            }
            IntervalKind::UnknownSplit => {
                agg.unknown_split_ns = agg
                    .unknown_split_ns
                    .checked_add(valid_ns)
                    .ok_or(NativeError::Invalid)?;
            }
            IntervalKind::Censored => {
                agg.censored_ns = agg
                    .censored_ns
                    .checked_add(valid_ns)
                    .ok_or(NativeError::Invalid)?;
            }
            IntervalKind::SampledOnCpu => {}
        }
    }
    Ok(agg)
}

#[derive(Default)]
struct FrameStackTable {
    frames: Vec<ProfileFrame>,
    frame_idx: BTreeMap<(String, String, String, u64, Option<String>), u32>,
    stacks: Vec<ProfileStack>,
    stack_idx: BTreeMap<Vec<u32>, u32>,
}

impl FrameStackTable {
    fn intern_frame(&mut self, frame: ProfileFrame) -> u32 {
        let key = (
            frame.module_id.clone(),
            frame.function.clone(),
            frame.artifact_id.clone(),
            frame.offset,
            frame.reason.clone(),
        );
        if let Some(&idx) = self.frame_idx.get(&key) {
            return idx;
        }
        let idx = self.frames.len() as u32;
        self.frames.push(frame);
        self.frame_idx.insert(key, idx);
        idx
    }

    fn intern_stack(&mut self, frame_indices: Vec<u32>) -> u32 {
        if let Some(&idx) = self.stack_idx.get(&frame_indices) {
            return idx;
        }
        let idx = self.stacks.len() as u32;
        self.stacks.push(ProfileStack {
            frames: frame_indices.clone(),
        });
        self.stack_idx.insert(frame_indices, idx);
        idx
    }
}

fn resolved_to_wire_frame(f: ResolvedFrame) -> ProfileFrame {
    match f.module {
        Some(m) => ProfileFrame {
            module_id: m.id,
            function: f.symbol,
            artifact_id: m.build_id,
            offset: f.relative_code_offset,
            reason: f.reason.map(|r| r.as_str().to_owned()),
        },
        None => ProfileFrame {
            module_id: String::new(),
            function: String::new(),
            artifact_id: String::new(),
            offset: 0,
            reason: Some(
                f.reason
                    .unwrap_or(FrameReason::FrameUnresolved)
                    .as_str()
                    .to_owned(),
            ),
        },
    }
}

fn task_to_wire(task: &TaskKey, boot_id: Id) -> ProfileNativeTask {
    ProfileNativeTask {
        boot_id,
        generation: task.generation,
        pid_namespace: task.pid_namespace,
        process_start_ns: task.process_start_ns,
        tgid: task.tgid,
        tid: task.tid,
    }
}

/// Applies non-additive coverage replacements (`correction == true`) to a stream of correlated
/// intervals BEFORE wire export (`C10-3`, `O38-1`).
///
/// - Unions overlapping global (`task == None`) and per-task (`task == Some(k)`) corrections.
/// - Subtracts applicable corrections from every non-correction scheduler interval, splitting
///   straddling intervals at the correction edges.
/// - Subtracts global corrections from per-task correction markers so exported coverage markers
///   never redundantly overlap at the same task identity.
/// - CPU observations (`SampledOnCpu`) remain independently typed.
pub fn replace_scheduler_coverage(
    intervals: &[Interval],
    domain: &NativeClockDomain,
) -> Result<Vec<Interval>, NativeError> {
    if intervals.len() > 8192 {
        return Err(NativeError::ResourceBudget);
    }
    let mut gaps: BTreeMap<Option<TaskKey>, Vec<Interval>> = BTreeMap::new();
    for iv in intervals {
        iv.validate()?;
        if &iv.domain != domain {
            return Err(NativeError::CorrelationClock);
        }
        if iv.correction && iv.end_ns > iv.start_ns {
            gaps.entry(iv.task.clone()).or_default().push(iv.clone());
        }
    }

    fn union_gaps(mut list: Vec<Interval>) -> Vec<Interval> {
        list.sort_by(|a, b| a.start_ns.cmp(&b.start_ns).then(a.end_ns.cmp(&b.end_ns)));
        let mut out: Vec<Interval> = Vec::new();
        for g in list {
            if let Some(prev) = out.last_mut()
                && g.start_ns <= prev.end_ns
            {
                if g.end_ns > prev.end_ns {
                    prev.end_ns = g.end_ns;
                    prev.measure.value = prev.end_ns - prev.start_ns;
                }
                if prev.reason != g.reason {
                    prev.reason = Some(Reason::RecordsLost);
                }
            } else {
                out.push(g);
            }
        }
        out
    }

    fn subtract_gaps(iv: &Interval, gs: &[Interval]) -> Vec<Interval> {
        let mut out = Vec::new();
        let mut at = iv.start_ns;
        for g in gs {
            if g.end_ns <= at || g.start_ns >= iv.end_ns {
                continue;
            }
            if g.start_ns > at {
                let mut piece = iv.clone();
                piece.start_ns = at;
                piece.end_ns = g.start_ns;
                piece.measure.value = piece.end_ns - piece.start_ns;
                out.push(piece);
            }
            if g.end_ns > at {
                at = g.end_ns;
            }
            if at >= iv.end_ns {
                break;
            }
        }
        if at < iv.end_ns {
            let mut piece = iv.clone();
            piece.start_ns = at;
            piece.measure.value = piece.end_ns - piece.start_ns;
            out.push(piece);
        }
        out
    }

    for gs in gaps.values_mut() {
        *gs = union_gaps(core::mem::take(gs));
    }
    let global = gaps.get(&None).cloned().unwrap_or_default();

    let mut out = Vec::new();
    for iv in intervals {
        if iv.correction {
            continue;
        }
        if iv.kind == IntervalKind::SampledOnCpu {
            out.push(iv.clone());
            continue;
        }
        let mut combined = global.clone();
        if let Some(task_gaps) = gaps.get(&iv.task) {
            combined.extend(task_gaps.iter().cloned());
        }
        let merged = union_gaps(combined);
        out.extend(subtract_gaps(iv, &merged));
        if out.len() > 8192 {
            return Err(NativeError::ResourceBudget);
        }
    }

    out.extend(global.iter().cloned());
    for (key, gs) in &gaps {
        if key.is_none() {
            continue;
        }
        for g in gs {
            out.extend(subtract_gaps(g, &global));
        }
        if out.len() > 8192 {
            return Err(NativeError::ResourceBudget);
        }
    }
    Ok(out)
}

/// Assembles sanitized events and correlated intervals into a validated closed C04
/// [`sp_model::ProfileChunk`] plus its three paired [`sp_model::Capability`] records
/// (`native_cpu`, `native_offcpu`, `native_runqueue_split`).
pub fn assemble_wire_profile(
    req: &ExportRequest,
    events: &[SanitizedEvent],
    intervals: &[Interval],
    symbol_tables: &BTreeMap<String, ElfSymbolInfo>,
    capability_expires_ns: i64,
) -> Result<(ProfileChunk, Vec<WireCapability>), NativeError> {
    if req.end_ns < req.start_ns || req.policy_revision == 0 || !req.domain.valid() {
        return Err(NativeError::Invalid);
    }
    req.capabilities.validate()?;
    let mut seen_sequences = BTreeSet::new();
    for ev in events {
        ev.validate()?;
        if ev.domain != req.domain {
            return Err(NativeError::CorrelationClock);
        }
        if !seen_sequences.insert(ev.sequence) {
            return Err(NativeError::Invalid);
        }
    }
    let had_input_correction = intervals.iter().any(|iv| iv.correction);
    let replaced_intervals = replace_scheduler_coverage(intervals, &req.domain)?;

    let epochs = MappingEpochs::from_events(events)?;
    let mut table = FrameStackTable::default();
    let mut samples = Vec::new();
    let mut wire_intervals = Vec::new();
    let mut native_loss = Vec::new();
    let mut total_loss = 0u64;
    let mut any_truncated = req.truncated || had_input_correction;
    let mut had_generation_change = false;
    let mut primary_method: Option<&'static str> = None;
    let mut primary_units: Option<&'static str> = None;

    for ev in events {
        match &ev.payload {
            SanitizedPayload::CpuSample(cpu_sample) => {
                let Some(ref task) = ev.task else {
                    return Err(NativeError::Invalid);
                };
                let proc_key = task.process_key();
                primary_method.get_or_insert(cpu_sample.method.as_str());
                primary_units.get_or_insert(cpu_sample.unit.as_str());
                if cpu_sample.truncated.is_some() {
                    any_truncated = true;
                }
                let mut frame_ids = Vec::with_capacity(cpu_sample.callchain.len() + 1);
                let top = epochs.resolve_ip(&proc_key, ev.time_ns, cpu_sample.ip, symbol_tables);
                frame_ids.push(table.intern_frame(resolved_to_wire_frame(top)));

                let mut chain_ctx = CallchainContext::User;
                for entry in &cpu_sample.callchain {
                    if let Some(c) = entry.context {
                        chain_ctx = c;
                        continue;
                    }
                    if chain_ctx != CallchainContext::User {
                        continue;
                    }
                    if let Some(ip) = entry.ip {
                        if ip == cpu_sample.ip {
                            continue;
                        }
                        if frame_ids.len() >= 128 {
                            any_truncated = true;
                            break;
                        }
                        let rf = epochs.resolve_ip(&proc_key, ev.time_ns, ip, symbol_tables);
                        frame_ids.push(table.intern_frame(resolved_to_wire_frame(rf)));
                    }
                }
                let stack_id = table.intern_stack(frame_ids);
                let truncation = cpu_sample
                    .truncated
                    .map(|r| r.as_str().to_owned())
                    .unwrap_or_else(|| "none".to_owned());
                samples.push(ProfileSample {
                    at_ns: i64::try_from(ev.time_ns).map_err(|_| NativeError::Invalid)?,
                    stack: stack_id,
                    count: 1,
                    thread: format!("tid:{}", task.tid),
                    native: Some(ProfileNativeSample {
                        coverage: req.capabilities.frame_coverage.wire_label().to_owned(),
                        method: cpu_sample.method.as_str().to_owned(),
                        period: cpu_sample.period,
                        requested_hz: cpu_sample.requested_hz,
                        task: task_to_wire(task, req.boot_id),
                        throttle_event_id: cpu_sample.throttle.map(|t| t.event_id),
                        throttle_reason: cpu_sample.throttle.map(|t| t.reason.as_str().to_owned()),
                        throttle_stream_id: cpu_sample.throttle.map(|t| t.stream_id),
                        truncation,
                        unit: cpu_sample.unit.as_str().to_owned(),
                    }),
                });
            }
            SanitizedPayload::Loss(loss) => {
                total_loss = total_loss.saturating_add(loss.count);
                any_truncated = true;
                if native_loss.len() < MAX_NATIVE_LOSS_ENTRIES {
                    native_loss.push(ProfileNativeLoss {
                        at_ns: ev.time_ns,
                        count: loss.count,
                        cpu: ev.cpu,
                        reason: loss.reason.as_str().to_owned(),
                        throttle_event_id: loss.throttle.map(|t| t.event_id),
                        throttle_stream_id: loss.throttle.map(|t| t.stream_id),
                    });
                }
            }
            SanitizedPayload::TargetGeneration(_) => {
                any_truncated = true;
                had_generation_change = true;
            }
            _ => {}
        }
    }

    for iv in &replaced_intervals {
        if iv.kind == IntervalKind::SampledOnCpu {
            // CPU samples are represented in `samples` with full native provenance.
            continue;
        }
        if iv.correction {
            any_truncated = true;
        }
        let stack = if !iv.correction
            && !iv.switch_out_callchain.is_empty()
            && let Some(ref task) = iv.task
        {
            let proc_key = task.process_key();
            let mut ids = Vec::with_capacity(iv.switch_out_callchain.len());
            for entry in &iv.switch_out_callchain {
                if let Some(ip) = entry.ip {
                    let rf = epochs.resolve_ip(&proc_key, iv.start_ns, ip, symbol_tables);
                    ids.push(table.intern_frame(resolved_to_wire_frame(rf)));
                }
            }
            if ids.is_empty() {
                None
            } else {
                Some(table.intern_stack(ids))
            }
        } else {
            None
        };
        wire_intervals.push(ProfileInterval {
            start_ns: i64::try_from(iv.start_ns).map_err(|_| NativeError::Invalid)?,
            end_ns: i64::try_from(iv.end_ns).map_err(|_| NativeError::Invalid)?,
            stack,
            kind: iv.kind.as_str().to_owned(),
            correction: iv.correction,
        });
    }

    let (method, units) = if samples.is_empty() && !wire_intervals.is_empty() {
        ("native_offcpu".to_owned(), "nanoseconds".to_owned())
    } else {
        (
            primary_method.unwrap_or("software_cpu_clock").to_owned(),
            primary_units.unwrap_or("cpu_clock_nanoseconds").to_owned(),
        )
    };

    let chunk = ProfileChunk {
        profile_id: req.profile_id,
        process_id: req.process_id,
        capability_id: req.capability_ids[0],
        method,
        units,
        requested_interval_ns: Some(1_000_000_000 / 99),
        start_ns: req.start_ns,
        end_ns: req.end_ns,
        clock: req.clock.clone(),
        frames: table.frames,
        stacks: table.stacks,
        samples,
        intervals: wire_intervals,
        loss: total_loss,
        truncated: any_truncated,
        native_domain: Some(ProfileNativeDomain {
            host_id: req.host_id,
            boot_id: req.boot_id,
        }),
        policy_revision: Some(req.policy_revision),
        sequence: Some(1),
        complete: Some(
            req.complete
                && total_loss == 0
                && !any_truncated
                && !had_input_correction
                && !had_generation_change,
        ),
        native_capabilities: req.capability_ids.to_vec(),
        native_loss,
    };
    chunk.validate().map_err(|_| NativeError::Invalid)?;

    let wire_caps = build_native_wire_capabilities(
        &req.capabilities,
        req.build_id,
        req.clock.domain.clone(),
        capability_expires_ns,
    )?;

    Ok((chunk, wire_caps))
}

/// Converts a [`NativeCapabilities`] probe into the three closed C04 [`sp_model::Capability`]
/// records (`native_cpu`, `native_offcpu`, `native_runqueue_split`).
pub fn build_native_wire_capabilities(
    caps: &NativeCapabilities,
    build_id: Id,
    clock_domain: WireClockDomain,
    expires_ns: i64,
) -> Result<Vec<WireCapability>, NativeError> {
    caps.validate()?;
    let default_reason = caps
        .reasons
        .first()
        .map(|r| r.as_str())
        .unwrap_or("coverage_unmeasured");
    let os = if caps.os.is_empty() {
        "linux"
    } else {
        caps.os.as_str()
    };
    let arch = if caps.arch.is_empty() {
        "unknown"
    } else {
        caps.arch.as_str()
    };
    let statuses = [caps.cpu, caps.off_cpu, caps.runqueue_split];
    let methods = ["native_cpu", "native_offcpu", "native_runqueue_split"];
    let mut out = Vec::with_capacity(3);
    for (i, (status, method)) in statuses.into_iter().zip(methods).enumerate() {
        let scope = match caps.acquisition_scope.as_deref() {
            Some("system_wide_scheduler_read_operator_authorized")
                if i > 0 && status == CapabilityStatus::Supported =>
            {
                Some(AcquisitionScope::SystemWideSchedulerReadOperatorAuthorized)
            }
            Some(_) => Some(AcquisitionScope::TargetOnly),
            None => None,
        };
        let reason_code = match status {
            CapabilityStatus::Denied => Reason::PermissionDenied.as_str().to_owned(),
            CapabilityStatus::Unsupported => {
                if let Some(r) = caps.reasons.iter().find(|r| {
                    matches!(
                        r,
                        Reason::TracefsUnavailable
                            | Reason::PlatformUnsupported
                            | Reason::EventUnavailable
                    )
                }) {
                    r.as_str().to_owned()
                } else if i == 2 {
                    Reason::AcquisitionPending.as_str().to_owned()
                } else {
                    Reason::EventUnavailable.as_str().to_owned()
                }
            }
            CapabilityStatus::Supported | CapabilityStatus::Error => default_reason.to_owned(),
        };
        let cap = WireCapability {
            runtime: "native_linux".to_owned(),
            version: "1".to_owned(),
            build_id,
            os: os.to_owned(),
            arch: arch.to_owned(),
            signal: Signal::ProfileChunk,
            method: method.to_owned(),
            status: status.to_wire(),
            reason_code,
            frame_coverage: caps.frame_coverage.wire_label().to_owned(),
            thread_coverage: caps.thread_coverage.wire_label().to_owned(),
            clock_domain: clock_domain.clone(),
            expires_ns,
            acquisition_scope: scope,
        };
        cap.validate().map_err(|_| NativeError::Invalid)?;
        out.push(cap);
    }
    Ok(out)
}

/// Splits a large [`ProfileChunk`] into independently valid chunks bounded by
/// [`MAX_EXPORT_CHUNK_BYTES`], reindexing only referenced frames and stacks.
pub fn split_profile_chunk(chunk: &ProfileChunk) -> Result<Vec<ProfileChunk>, NativeError> {
    chunk.validate().map_err(|_| NativeError::Invalid)?;
    if chunk.native_loss.len() > MAX_NATIVE_LOSS_ENTRIES {
        return Err(NativeError::ResourceBudget);
    }
    let mut out = Vec::new();
    let base_seq = chunk.sequence.unwrap_or(1);

    let make_empty = |seq_offset: usize| -> ProfileChunk {
        let mut v = chunk.clone();
        v.frames.clear();
        v.stacks.clear();
        v.samples.clear();
        v.intervals.clear();
        v.native_loss.clear();
        v.sequence = Some(base_seq + seq_offset as u64);
        v.complete = Some(false);
        if seq_offset > 0 {
            v.loss = 0;
        }
        v
    };

    let mut current = make_empty(0);
    let mut frame_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut stack_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut approx_bytes: usize = 4096;

    let add_stack = |cur: &mut ProfileChunk,
                     fmap: &mut BTreeMap<u32, u32>,
                     smap: &mut BTreeMap<u32, u32>,
                     old: u32|
     -> Result<u32, NativeError> {
        if let Some(&mapped) = smap.get(&old) {
            return Ok(mapped);
        }
        let stack = chunk.stacks.get(old as usize).ok_or(NativeError::Invalid)?;
        let mut refs = Vec::with_capacity(stack.frames.len());
        for &f in &stack.frames {
            let mapped_f = if let Some(&nf) = fmap.get(&f) {
                nf
            } else {
                let frame = chunk.frames.get(f as usize).ok_or(NativeError::Invalid)?;
                let nf = cur.frames.len() as u32;
                cur.frames.push(frame.clone());
                fmap.insert(f, nf);
                nf
            };
            refs.push(mapped_f);
        }
        let ns = cur.stacks.len() as u32;
        cur.stacks.push(ProfileStack { frames: refs });
        smap.insert(old, ns);
        Ok(ns)
    };

    let mut flush = |cur: &mut ProfileChunk,
                     fmap: &mut BTreeMap<u32, u32>,
                     smap: &mut BTreeMap<u32, u32>,
                     size: &mut usize| {
        let finished = core::mem::replace(cur, make_empty(out.len() + 1));
        out.push(finished);
        fmap.clear();
        smap.clear();
        *size = 4096;
    };

    for s in &chunk.samples {
        let stack = chunk
            .stacks
            .get(s.stack as usize)
            .ok_or(NativeError::Invalid)?;
        let mut cost = 1024usize;
        for &f in &stack.frames {
            let row = chunk.frames.get(f as usize).ok_or(NativeError::Invalid)?;
            cost += 256
                + row.module_id.len()
                + row.function.len()
                + row.artifact_id.len()
                + row.reason.as_ref().map_or(0, String::len);
        }
        if cost > MAX_EXPORT_CHUNK_BYTES - 4096 {
            return Err(NativeError::ResourceBudget);
        }
        if approx_bytes + cost > MAX_EXPORT_CHUNK_BYTES {
            flush(
                &mut current,
                &mut frame_map,
                &mut stack_map,
                &mut approx_bytes,
            );
        }
        let new_stack = add_stack(&mut current, &mut frame_map, &mut stack_map, s.stack)?;
        let mut sc = s.clone();
        sc.stack = new_stack;
        current.samples.push(sc);
        approx_bytes += cost;
    }

    for iv in &chunk.intervals {
        let cost = match iv.stack {
            Some(st) => {
                let stack = chunk.stacks.get(st as usize).ok_or(NativeError::Invalid)?;
                1024 + stack.frames.len() * 1024
            }
            None => 512,
        };
        if cost > MAX_EXPORT_CHUNK_BYTES - 4096 {
            return Err(NativeError::ResourceBudget);
        }
        if approx_bytes + cost > MAX_EXPORT_CHUNK_BYTES {
            flush(
                &mut current,
                &mut frame_map,
                &mut stack_map,
                &mut approx_bytes,
            );
        }
        let mut ivc = iv.clone();
        if let Some(st) = iv.stack {
            ivc.stack = Some(add_stack(&mut current, &mut frame_map, &mut stack_map, st)?);
        }
        current.intervals.push(ivc);
        approx_bytes += cost;
    }

    for loss in &chunk.native_loss {
        if approx_bytes + 512 > MAX_EXPORT_CHUNK_BYTES {
            flush(
                &mut current,
                &mut frame_map,
                &mut stack_map,
                &mut approx_bytes,
            );
        }
        current.native_loss.push(loss.clone());
        approx_bytes += 512;
    }

    if !current.samples.is_empty()
        || !current.intervals.is_empty()
        || !current.native_loss.is_empty()
        || out.is_empty()
    {
        out.push(current);
    }

    if let Some(last) = out.last_mut() {
        last.complete = chunk.complete;
    }
    for part in &out {
        part.validate().map_err(|_| NativeError::Invalid)?;
    }
    Ok(out)
}

/// Wraps exported profile chunks, capabilities, and optional loss reports into a validated
/// C03 [`sp_model::WireBatch`].
#[allow(clippy::too_many_arguments)]
pub fn build_profile_wire_batch(
    project: Id,
    source: Id,
    producer: Id,
    batch_id: Id,
    policy_revision: u64,
    route_slot: RouteSlot,
    observed_at_ns: i64,
    resource: WireResource,
    chunk: ProfileChunk,
    capabilities: Vec<WireCapability>,
    capability_record_ids: &[Id],
    profile_record_id: Id,
    loss_record_id: Option<Id>,
) -> Result<WireBatch, NativeError> {
    let mut records = Vec::new();
    let loss_count = chunk.loss;
    let start_ns = chunk.start_ns;
    let end_ns = chunk.end_ns;
    records.push(WireRecord {
        id: profile_record_id,
        kind: Signal::ProfileChunk,
        observed_at_ns,
        resource: resource.clone(),
        payload: WirePayload::ProfileChunk(chunk),
    });
    for (i, cap) in capabilities.into_iter().enumerate() {
        let rec_id = capability_record_ids
            .get(i)
            .copied()
            .ok_or(NativeError::Invalid)?;
        records.push(WireRecord {
            id: rec_id,
            kind: Signal::Capability,
            observed_at_ns,
            resource: resource.clone(),
            payload: WirePayload::Capability(cap),
        });
    }
    if loss_count > 0
        && let Some(lid) = loss_record_id
    {
        records.push(WireRecord {
            id: lid,
            kind: Signal::Loss,
            observed_at_ns,
            resource,
            payload: WirePayload::Loss(LossReport {
                source,
                producer,
                producer_epoch: policy_revision,
                start_ns,
                end_ns,
                signal: Signal::ProfileChunk,
                reason: LossReason::CollectorOverflow,
                count: loss_count,
                last_acked_cursor: None,
                queue_limit_bytes: 0,
                queue_limit_records: 0,
            }),
        });
    }
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project,
        source,
        producer,
        id: batch_id,
        policy_revision,
        route_slot,
        records,
    };
    batch.validate().map_err(|_| NativeError::Invalid)?;
    Ok(batch)
}
