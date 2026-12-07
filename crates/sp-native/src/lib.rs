// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Native Linux CPU and off-CPU profiling acquisition contracts, independently authored
//! `perf_event` ring parser, per-session correlator, narrow privileged helper, host collectors,
//! and standalone node agent (`plan6` Tasks 6.1–6.4).
//!
//! # Architecture
//!
//! - **Pure sans-IO cores** (zero ambient I/O, zero `unsafe`):
//!   - [`types`]: closed sanitized numeric event union & field disposition boundary (`C10-2`, `D10.2-1`, `R08-1`).
//!   - [`capability`]: typed capability records, permission-failure reasons, `perf_event_paranoid`
//!     level-3 enforcement probing (`O79-1`), browser deployment flag (`O6-5`), and runtime/browser
//!     supplement coverage (`D10.3-1`, `R09-1`).
//!   - [`budget`]: exact 64 MiB native memory cap, pinned 8 KiB correlator slot charge (`O52-1`),
//!     and FD accounting (`C10-1`, `O40-1`, `O53-1`).
//!   - [`kernel_table`]: pinned Linux 6.1 LTS & Linux 6.6 LTS scheduler `prev_state` tables and
//!     tracefs format parser (`C10-2`).
//!   - [`correlate`]: per-session CPU/off-CPU correlator (`C10-3`, `O38-1`, `O39-1`, `O80-1`).
//!   - [`elf`]: zero-unsafe ELF64 GNU build-ID & `.symtab`/`.dynsym` reader + sideband
//!     `PERF_RECORD_MMAP2` reconciliation & pure ring record decoders.
//!   - [`reorder`]: deterministic timestamp reorder buffer.
//!   - [`export`]: closed C04 `ProfileChunk` & `Capability` export + non-additive correction
//!     aggregation.
//! - **Audited minimal Linux FFI** (`#[allow(unsafe_code)]` with `// SAFETY:` on every `unsafe`):
//!   - [`syscall`]: `perf_event_open`, `ioctl`, `prctl(PR_SET_THP_DISABLE)`, `pidfd_open`, `ppoll`.
//!   - [`perf_ring`]: `mmap` ring buffer with atomic Acquire/Release `data_head`/`data_tail`.
//!   - [`seccomp`]: `deploy/seccomp/soundpost-perf.json` contract validator (`rseq`, `O98-1`).
//! - **Safe Linux acquisition, policy, helper, host & agent**:
//!   - [`policy_linux`], [`sched_linux`], [`helper_linux`], [`host`], [`agent`].

pub mod agent;
pub mod budget;
pub mod capability;
pub mod correlate;
pub mod elf;
pub mod export;
pub mod helper_linux;
pub mod host;
pub mod kernel_table;
pub mod perf_ring;
pub mod policy_linux;
pub mod reorder;
pub mod sched_linux;
pub mod seccomp;
pub mod syscall;
pub mod types;

/// Crate identifier.
pub const CRATE_NAME: &str = "sp-native";
