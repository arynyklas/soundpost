// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pinned per-kernel Linux scheduler `prev_state` bitmask tables and tracefs format parser
//! (`C10-2`).
//!
//! Only Linux 6.1 LTS (`6.1.*`) and Linux 6.6 LTS (`6.6.*`) have pinned `sched_switch`
//! `prev_state` tables. Unpinned kernels explicitly classify `prev_state` as unknown/unsupported
//! rather than guessing bit meanings.

use crate::types::NativeError;

/// Pinned kernel family for scheduler state interpretation (`C10-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PinnedKernel {
    Linux6_1,
    Linux6_6,
    Unsupported,
}

impl PinnedKernel {
    /// Identifies a pinned LTS kernel from `/proc/sys/kernel/osrelease`.
    pub fn from_osrelease(release: &str) -> Self {
        let trimmed = release.trim();
        if trimmed.starts_with("6.1.") {
            PinnedKernel::Linux6_1
        } else if trimmed.starts_with("6.6.") {
            PinnedKernel::Linux6_6
        } else {
            PinnedKernel::Unsupported
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            PinnedKernel::Linux6_1 => "6.1",
            PinnedKernel::Linux6_6 => "6.6",
            PinnedKernel::Unsupported => "unsupported",
        }
    }

    pub const fn is_supported(self) -> bool {
        matches!(self, PinnedKernel::Linux6_1 | PinnedKernel::Linux6_6)
    }
}

/// Linux 6.1 LTS & 6.6 LTS `TASK_REPORT` bitmask constants for `sched:sched_switch::prev_state`.
/// Independently derived from kernel tracepoint `prev_state` ABI documentation (zero GPL code).
pub const TASK_RUNNING: u64 = 0x0000;
pub const TASK_INTERRUPTIBLE: u64 = 0x0001;
pub const TASK_UNINTERRUPTIBLE: u64 = 0x0002;
pub const TASK_STOPPED: u64 = 0x0004;
pub const TASK_TRACED: u64 = 0x0008;
pub const EXIT_DEAD: u64 = 0x0010;
pub const EXIT_ZOMBIE: u64 = 0x0020;
pub const TASK_PARKED: u64 = 0x0040;
pub const TASK_DEAD: u64 = 0x0080;
/// `TASK_REPORT_MAX` (0x100) indicates preemption on Linux 6.1 and 6.6 `sched_switch`.
pub const TASK_REPORT_PREEMPTED: u64 = 0x0100;
/// Full valid mask of `TASK_REPORT` bits (`0x01ff`) on Linux 6.1 and 6.6.
pub const TASK_REPORT_MASK: u64 = 0x01ff;

/// Classification of a `sched_switch` `prev_state` word under a [`PinnedKernel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrevStateClassification {
    pub preempted: bool,
    pub runnable: bool,
    pub unknown: bool,
}

/// Interprets `prev_state` through the pinned per-kernel table (`C10-2`).
///
/// - On Linux 6.1 LTS and Linux 6.6 LTS:
///   - `0x0100` (`TASK_REPORT_PREEMPTED`) -> `preempted = true, runnable = true, unknown = false`
///   - `0x0000` (`TASK_RUNNING`) -> `preempted = false, runnable = true, unknown = false`
///   - Any non-zero subset of `0x00ff` -> `preempted = false, runnable = false, unknown = false` (blocked)
///   - Any bit outside `0x01ff`, or `0x0100` combined with lower bits -> `unknown = true`
/// - On any unpinned kernel -> `unknown = true` (explicitly unsupported, never guessed).
pub const fn classify_prev_state(kernel: PinnedKernel, state: u64) -> PrevStateClassification {
    match kernel {
        PinnedKernel::Linux6_1 | PinnedKernel::Linux6_6 => {
            if state == TASK_REPORT_PREEMPTED {
                PrevStateClassification {
                    preempted: true,
                    runnable: true,
                    unknown: false,
                }
            } else if (state & !TASK_REPORT_MASK) != 0
                || ((state & TASK_REPORT_PREEMPTED) != 0 && state != TASK_REPORT_PREEMPTED)
            {
                PrevStateClassification {
                    preempted: false,
                    runnable: false,
                    unknown: true,
                }
            } else if state == TASK_RUNNING {
                PrevStateClassification {
                    preempted: false,
                    runnable: true,
                    unknown: false,
                }
            } else {
                PrevStateClassification {
                    preempted: false,
                    runnable: false,
                    unknown: false,
                }
            }
        }
        PinnedKernel::Unsupported => PrevStateClassification {
            preempted: false,
            runnable: false,
            unknown: true,
        },
    }
}

/// Scheduler tracepoint event kinds used for off-CPU + runqueue-delay correlation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchedulerKind {
    SchedSwitch,
    SchedWakeup,
    SchedWakeupNew,
}

impl SchedulerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SchedulerKind::SchedSwitch => "sched_switch",
            SchedulerKind::SchedWakeup => "sched_wakeup",
            SchedulerKind::SchedWakeupNew => "sched_wakeup_new",
        }
    }

    pub const ALL: [SchedulerKind; 3] = [
        SchedulerKind::SchedSwitch,
        SchedulerKind::SchedWakeup,
        SchedulerKind::SchedWakeupNew,
    ];
}

/// Numeric byte offset and width inside a tracepoint raw record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumericField {
    pub offset: usize,
    pub size: usize,
}

/// Validated numeric-only field layout parsed from tracefs `events/sched/<event>/format`.
/// Contains ZERO command strings (`comm`) or tenant selectors (`C10-2`, `D10.2-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumericLayout {
    pub kind: SchedulerKind,
    pub prev_pid: NumericField,
    pub next_pid: NumericField,
    pub prev_state: NumericField,
    pub wakeup_pid: NumericField,
    pub target_cpu: NumericField,
    pub raw_size: usize,
    pub kernel: PinnedKernel,
    pub event_id: u64,
    pub max_frames: u16,
}

const ZERO_FIELD: NumericField = NumericField { offset: 0, size: 0 };

/// Parses a tracefs `format` file for `sched_switch`, `sched_wakeup`, or `sched_wakeup_new`,
/// strictly validating the pinned little-endian 64-bit Linux 6.1/6.6 field offsets, sizes,
/// signedness, and event ID while ignoring `comm` string fields (`C10-2`).
pub fn parse_trace_format(
    kind: SchedulerKind,
    kernel: PinnedKernel,
    metadata: &[u8],
) -> Result<NumericLayout, NativeError> {
    if metadata.is_empty() || metadata.len() > 65_536 || !cfg!(target_endian = "little") {
        return Err(NativeError::Invalid);
    }
    let text = core::str::from_utf8(metadata).map_err(|_| NativeError::Invalid)?;

    let (expected_fields, raw_size): (&[(&str, &str, usize, usize)], usize) = match kind {
        SchedulerKind::SchedSwitch => (
            &[
                ("prev_pid", "pid_t", 24, 4),
                ("prev_state", "long", 32, 8),
                ("next_pid", "pid_t", 56, 4),
            ],
            60,
        ),
        SchedulerKind::SchedWakeup | SchedulerKind::SchedWakeupNew => {
            (&[("pid", "pid_t", 24, 4), ("target_cpu", "int", 32, 4)], 36)
        }
    };

    let mut layout = NumericLayout {
        kind,
        prev_pid: ZERO_FIELD,
        next_pid: ZERO_FIELD,
        prev_state: ZERO_FIELD,
        wakeup_pid: ZERO_FIELD,
        target_cpu: ZERO_FIELD,
        raw_size,
        kernel,
        event_id: 0,
        max_frames: 127,
    };

    let mut seen_name = false;
    let mut seen_fields = [false; 3];

    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("name:") {
            if seen_name || rest.trim() != kind.as_str() {
                return Err(NativeError::Invalid);
            }
            seen_name = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("ID:") {
            let id: u64 = rest.trim().parse().map_err(|_| NativeError::Invalid)?;
            if id == 0 || id > u32::MAX as u64 || layout.event_id != 0 {
                return Err(NativeError::Invalid);
            }
            layout.event_id = id;
            continue;
        }
        let Some(field_rest) = line.strip_prefix("field:") else {
            continue;
        };
        let parts: Vec<&str> = field_rest.split(';').collect();
        if parts.len() < 4 {
            return Err(NativeError::Invalid);
        }
        let decl: Vec<&str> = parts[0].split_whitespace().collect();
        if decl.len() < 2 {
            return Err(NativeError::Invalid);
        }
        let field_name = decl[decl.len() - 1];
        let Some((idx, &(_, want_type, want_off, want_size))) = expected_fields
            .iter()
            .enumerate()
            .find(|(_, spec)| spec.0 == field_name)
        else {
            // Non-allowlisted fields (such as prev_comm/next_comm/comm) are intentionally skipped.
            continue;
        };
        let field_type = decl[..decl.len() - 1].join(" ");
        if seen_fields[idx] || field_type != want_type {
            return Err(NativeError::Invalid);
        }
        seen_fields[idx] = true;

        let off: usize = parts[1]
            .trim()
            .strip_prefix("offset:")
            .ok_or(NativeError::Invalid)?
            .trim()
            .parse()
            .map_err(|_| NativeError::Invalid)?;
        let size: usize = parts[2]
            .trim()
            .strip_prefix("size:")
            .ok_or(NativeError::Invalid)?
            .trim()
            .parse()
            .map_err(|_| NativeError::Invalid)?;
        let signed: i32 = parts[3]
            .trim()
            .strip_prefix("signed:")
            .ok_or(NativeError::Invalid)?
            .trim()
            .parse()
            .map_err(|_| NativeError::Invalid)?;

        if off != want_off || size != want_size || signed != 1 {
            return Err(NativeError::Invalid);
        }
        let nf = NumericField { offset: off, size };
        match field_name {
            "prev_pid" => layout.prev_pid = nf,
            "next_pid" => layout.next_pid = nf,
            "prev_state" => layout.prev_state = nf,
            "pid" => layout.wakeup_pid = nf,
            "target_cpu" => layout.target_cpu = nf,
            _ => {}
        }
    }

    if !seen_name || layout.event_id == 0 || !(0..expected_fields.len()).all(|i| seen_fields[i]) {
        return Err(NativeError::Invalid);
    }
    Ok(layout)
}
