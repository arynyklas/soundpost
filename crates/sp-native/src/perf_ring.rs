// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Independently authored Linux `perf_event` mmap ring buffer consumer with atomic acquire/release
//! `data_head`/`data_tail` barriers (`C10-2`, `D10.2-1`, `R08-1`).
//!
//! Zero `tools/perf` GPL code. The metadata page is strictly separated from the ring data area and
//! is NEVER interpreted as sample payload. Records are borrowed in place via [`KernelRecordView`]
//! without copying raw ring bytes; `data_tail` is published with `Ordering::Release` ONLY after
//! the consumer callback completes.

#![allow(unsafe_code)]

use crate::types::NativeError;

/// Byte offset of `perf_event_mmap_page::data_head` (u64) in Linux ABI.
pub const MMAP_PAGE_DATA_HEAD_OFFSET: usize = 1024;
/// Byte offset of `perf_event_mmap_page::data_tail` (u64) in Linux ABI.
pub const MMAP_PAGE_DATA_TAIL_OFFSET: usize = 1032;
/// Byte offset of `perf_event_mmap_page::data_offset` (u64) in Linux ABI.
pub const MMAP_PAGE_DATA_OFFSET_OFFSET: usize = 1040;
/// Byte offset of `perf_event_mmap_page::data_size` (u64) in Linux ABI.
pub const MMAP_PAGE_DATA_SIZE_OFFSET: usize = 1048;

/// Validates the kernel-initialized perf mmap layout: the data area must start exactly one page
/// past the metadata page, have the exact requested `ring_bytes`, and end exactly at `mapping_len`.
pub const fn ring_layout_ok(
    data_offset: u64,
    data_size: u64,
    mapping_len: usize,
    page_size: usize,
    ring_bytes: u64,
) -> bool {
    data_offset == page_size as u64
        && data_size == ring_bytes
        && data_offset.saturating_add(data_size) == mapping_len as u64
}

#[cfg(target_os = "linux")]
mod linux_ring {
    use super::*;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    use crate::elf::{KernelRecordView, PERF_RECORD_LOST, PERF_RECORD_MMAP2, decode_cpu_record};
    use crate::syscall::{
        PERF_FLAG_FD_CLOEXEC, PerfEventAttr, page_size, perf_event_open, perf_ioctl_disable,
        perf_ioctl_enable, ppoll_hangup,
    };
    use crate::types::{NativeClockDomain, SamplingMethod, SanitizedEvent, TaskKey};

    /// Maximum records swept per sideband pass.
    pub const SIDEBAND_SWEEP_MAX: usize = 4096;

    /// Owned Linux `perf_event` file descriptor and its paired `mmap` ring buffer.
    pub struct PerfRing {
        fd: OwnedFd,
        base: NonNull<u8>,
        mapping_len: usize,
        data_offset: usize,
        data_len: usize,
        task: Option<TaskKey>,
        method: SamplingMethod,
        max_frames: u16,
        approved_builds: Vec<String>,
        at: u64,
        side_taken: u64,
        closed: bool,
    }

    // SAFETY: `PerfRing` owns its file descriptor and mmap mapping exclusively; no interior
    // shared mutable aliasing exists across threads because all mutations require `&mut self`.
    unsafe impl Send for PerfRing {}

    impl PerfRing {
        /// Opens a task-scoped CPU perf ring (`PERF_COUNT_SW_CPU_CLOCK` or explicit
        /// `PERF_COUNT_HW_CPU_CYCLES`, NO silent fallback) and maps `page_size + ring_bytes`.
        pub fn open_thread_cpu(
            task: TaskKey,
            ring_bytes: u64,
            max_frames: u16,
            method: SamplingMethod,
            approved_builds: Vec<String>,
        ) -> Result<Self, NativeError> {
            if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
                return Err(NativeError::PlatformUnsupported);
            }
            let attr = PerfEventAttr::for_cpu(method, max_frames)?;
            let fd = perf_event_open(&attr, task.tid as i32, -1, -1, PERF_FLAG_FD_CLOEXEC)
                .map_err(|errno| {
                    let (status, reason) = crate::capability::classify_perf_errno(errno);
                    NativeError::Capability { status, reason }
                })?;
            Self::map_fd(
                fd,
                ring_bytes,
                Some(task),
                method,
                max_frames,
                approved_builds,
            )
        }

        /// Opens a per-CPU scheduler tracepoint perf ring and maps `page_size + ring_bytes`.
        pub fn open_scheduler_cpu(
            cpu: u32,
            tracepoint_id: u64,
            ring_bytes: u64,
            max_frames: u16,
        ) -> Result<Self, NativeError> {
            if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
                return Err(NativeError::PlatformUnsupported);
            }
            let attr = PerfEventAttr::for_scheduler(tracepoint_id, max_frames)?;
            let fd = perf_event_open(&attr, -1, cpu as i32, -1, PERF_FLAG_FD_CLOEXEC).map_err(
                |errno| {
                    let (status, reason) = crate::capability::classify_perf_errno(errno);
                    NativeError::Capability { status, reason }
                },
            )?;
            Self::map_fd(
                fd,
                ring_bytes,
                None,
                SamplingMethod::SoftwareCpuClock,
                max_frames,
                Vec::new(),
            )
        }

        fn map_fd(
            fd: OwnedFd,
            ring_bytes: u64,
            task: Option<TaskKey>,
            method: SamplingMethod,
            max_frames: u16,
            approved_builds: Vec<String>,
        ) -> Result<Self, NativeError> {
            let pg = page_size();
            let ring_usize =
                usize::try_from(ring_bytes).map_err(|_| NativeError::ResourceBudget)?;
            if ring_usize < pg || !ring_usize.is_power_of_two() {
                return Err(NativeError::Invalid);
            }
            let mapping_len = pg
                .checked_add(ring_usize)
                .ok_or(NativeError::ResourceBudget)?;

            // SAFETY: `fd` is a valid perf_event descriptor; `mapping_len` is `page_size + 2^k * page_size`
            // as required by `perf_event_open(2)` for `PROT_READ | PROT_WRITE, MAP_SHARED`.
            let ptr = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    mapping_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED || ptr.is_null() {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOMEM);
                return Err(if errno == libc::EPERM || errno == libc::ENOMEM {
                    NativeError::ResourceBudget
                } else {
                    NativeError::AcquisitionFailed
                });
            }
            let base = NonNull::new(ptr.cast::<u8>()).ok_or(NativeError::AcquisitionFailed)?;

            // SAFETY: `mapping_len >= pg >= 4096 > 1056`, so offsets 1040 and 1048 are 8-byte
            // aligned and within the mapped metadata page initialized by the kernel on mmap.
            let (data_offset, data_size) = unsafe {
                let off_ptr = base
                    .as_ptr()
                    .add(MMAP_PAGE_DATA_OFFSET_OFFSET)
                    .cast::<u64>();
                let sz_ptr = base.as_ptr().add(MMAP_PAGE_DATA_SIZE_OFFSET).cast::<u64>();
                (
                    core::ptr::read_volatile(off_ptr),
                    core::ptr::read_volatile(sz_ptr),
                )
            };
            if !ring_layout_ok(data_offset, data_size, mapping_len, pg, ring_bytes) {
                // SAFETY: `ptr` and `mapping_len` came directly from the successful `mmap` above.
                unsafe {
                    libc::munmap(base.as_ptr().cast::<libc::c_void>(), mapping_len);
                }
                return Err(NativeError::RingMalformed);
            }

            Ok(Self {
                fd,
                base,
                mapping_len,
                data_offset: data_offset as usize,
                data_len: data_size as usize,
                task,
                method,
                max_frames,
                approved_builds,
                at: 0,
                side_taken: 0,
                closed: false,
            })
        }

        pub fn enable(&mut self) -> Result<(), NativeError> {
            if self.closed {
                return Err(NativeError::AcquisitionClosed);
            }
            perf_ioctl_enable(self.fd.as_fd()).map_err(|_| NativeError::EventUnavailable)
        }

        pub fn disable(&mut self) -> Result<(), NativeError> {
            if self.closed {
                return Ok(());
            }
            perf_ioctl_disable(self.fd.as_fd()).map_err(|_| NativeError::AcquisitionFailed)
        }

        /// Checks whether the task bound to a task-scoped perf ring has exited (`POLLHUP`).
        pub fn exited(&self) -> Result<bool, NativeError> {
            if self.closed {
                return Err(NativeError::AcquisitionClosed);
            }
            ppoll_hangup(self.fd.as_fd()).map_err(|_| NativeError::AcquisitionFailed)
        }

        /// Reads `data_head` with `Ordering::Acquire` so no ring payload read reorders before it.
        pub fn head(&self) -> u64 {
            // SAFETY: Offset 1024 in the metadata page is 8-byte aligned and remains mapped for
            // `&self`'s lifetime; kernel writes `data_head` monotonically with release semantics.
            unsafe {
                let p = self
                    .base
                    .as_ptr()
                    .add(MMAP_PAGE_DATA_HEAD_OFFSET)
                    .cast::<AtomicU64>();
                (*p).load(Ordering::Acquire)
            }
        }

        /// Reads `data_tail` atomically.
        pub fn tail(&self) -> u64 {
            // SAFETY: Offset 1032 in the metadata page is 8-byte aligned and remains mapped for
            // `&self`'s lifetime.
            unsafe {
                let p = self
                    .base
                    .as_ptr()
                    .add(MMAP_PAGE_DATA_TAIL_OFFSET)
                    .cast::<AtomicU64>();
                (*p).load(Ordering::Acquire)
            }
        }

        /// Publishes `new_tail` to `data_tail` with `Ordering::Release` after all payload reads.
        fn store_tail(&self, new_tail: u64) {
            // SAFETY: Offset 1032 in the metadata page is 8-byte aligned and writable (`PROT_WRITE`).
            // Single consumer holds `&mut self`, ensuring serialized tail publication.
            unsafe {
                let p = self
                    .base
                    .as_ptr()
                    .add(MMAP_PAGE_DATA_TAIL_OFFSET)
                    .cast::<AtomicU64>();
                (*p).store(new_tail, Ordering::Release);
            }
        }

        fn data_slice(&self) -> &[u8] {
            // SAFETY: `ring_layout_ok` verified `data_offset + data_len == mapping_len`, so
            // `[data_offset .. mapping_len)` lies strictly within the valid mmap region and never
            // overlaps the metadata page. Only bytes in `[tail, head)` are read after Acquire.
            unsafe {
                core::slice::from_raw_parts(self.base.as_ptr().add(self.data_offset), self.data_len)
            }
        }

        fn view_at(
            &self,
            at: u64,
            head: u64,
        ) -> Result<(KernelRecordView<'_>, usize), NativeError> {
            let available = head.wrapping_sub(at);
            if available < 8 {
                return Err(NativeError::RingMalformed);
            }
            let data = self.data_slice();
            let off = (at as usize) % data.len();
            let hdr = if off + 8 <= data.len() {
                KernelRecordView {
                    first: &data[off..off + 8],
                    second: &[],
                }
            } else {
                let first_len = data.len() - off;
                KernelRecordView {
                    first: &data[off..],
                    second: &data[..8 - first_len],
                }
            };
            let size = usize::from(hdr.u16_at(6).ok_or(NativeError::RingMalformed)?);
            if size < 8 || (size as u64) > available || size > data.len() {
                return Err(NativeError::RingMalformed);
            }
            let end = off + size;
            let view = if end <= data.len() {
                KernelRecordView {
                    first: &data[off..end],
                    second: &[],
                }
            } else {
                KernelRecordView {
                    first: &data[off..],
                    second: &data[..end - data.len()],
                }
            };
            Ok((view, size))
        }

        /// Consumes at most one record from the ring, handing a borrowed [`KernelRecordView`] to
        /// `emit`. Returns `Ok(true)` if a record was consumed, `Ok(false)` if the ring was empty.
        pub fn consume<F>(&mut self, mut emit: F) -> Result<bool, NativeError>
        where
            F: FnMut(KernelRecordView<'_>) -> Result<(), NativeError>,
        {
            if self.closed {
                return Err(NativeError::AcquisitionClosed);
            }
            let head = self.head();
            let tail = self.tail();
            let available = head.wrapping_sub(tail);
            if available > self.data_len as u64 {
                return Err(NativeError::RingOverwrite);
            }
            if available == 0 {
                return Ok(false);
            }
            let size = {
                let (view, size) = self.view_at(tail, head)?;
                emit(view)?;
                size
            };
            self.at = tail;
            self.store_tail(tail.wrapping_add(size as u64));
            Ok(true)
        }

        /// Consumes one CPU ring record and decodes it into a [`SanitizedEvent`] (skipping
        /// sideband records already handed out by [`Self::sweep_sideband`]).
        pub fn drain_cpu_event(
            &mut self,
            domain: &NativeClockDomain,
        ) -> Result<Option<SanitizedEvent>, NativeError> {
            let task = self.task.clone().ok_or(NativeError::Invalid)?;
            let method = self.method;
            let max_frames = self.max_frames;
            let builds = self.approved_builds.clone();
            let side_taken = self.side_taken;
            let cur_tail = self.tail();

            let mut decoded: Option<SanitizedEvent> = None;
            let mut new_side_taken = side_taken;

            let consumed = self.consume(|view| {
                let rec_type = view.u32_at(0).unwrap_or(0);
                if matches!(rec_type, PERF_RECORD_MMAP2 | PERF_RECORD_LOST) {
                    if cur_tail < side_taken {
                        return Ok(());
                    }
                    new_side_taken = cur_tail.wrapping_add(view.len() as u64);
                }
                decoded = decode_cpu_record(view, &task, domain, method, max_frames, &builds)?;
                Ok(())
            })?;
            if consumed {
                self.side_taken = self.side_taken.max(new_side_taken);
            }
            Ok(decoded)
        }

        /// Sweeps all already-written `PERF_RECORD_MMAP2` and `PERF_RECORD_LOST` sideband records
        /// ahead of the consumer tail without advancing `data_tail`.
        pub fn sweep_sideband(
            &mut self,
            domain: &NativeClockDomain,
        ) -> Result<(Vec<SanitizedEvent>, bool), NativeError> {
            if self.closed {
                return Err(NativeError::AcquisitionClosed);
            }
            let task = self.task.clone().ok_or(NativeError::Invalid)?;
            let head = self.head();
            let tail = self.tail();
            if head.wrapping_sub(tail) > self.data_len as u64 {
                return Err(NativeError::RingOverwrite);
            }
            let mut at = self.side_taken.max(tail);
            let mut events = Vec::new();
            let mut full = false;
            while at < head {
                let (view, size) = self.view_at(at, head)?;
                let rec_type = view.u32_at(0).unwrap_or(0);
                if matches!(rec_type, PERF_RECORD_MMAP2 | PERF_RECORD_LOST)
                    && let Some(ev) = decode_cpu_record(
                        view,
                        &task,
                        domain,
                        self.method,
                        self.max_frames,
                        &self.approved_builds,
                    )?
                {
                    if events.len() >= SIDEBAND_SWEEP_MAX {
                        full = true;
                        self.side_taken = self.side_taken.max(at);
                        return Ok((events, full));
                    }
                    events.push(ev);
                }
                at = at.wrapping_add(size as u64);
            }
            self.side_taken = self.side_taken.max(head);
            Ok((events, full))
        }

        pub fn task(&self) -> Option<&TaskKey> {
            self.task.as_ref()
        }

        pub fn fd_raw(&self) -> i32 {
            self.fd.as_raw_fd()
        }
    }

    impl Drop for PerfRing {
        fn drop(&mut self) {
            if self.closed {
                return;
            }
            self.closed = true;
            let _ = perf_ioctl_disable(self.fd.as_fd());
            // SAFETY: `self.base` and `self.mapping_len` are the exact region returned by `mmap`,
            // unmapped exactly once here during `Drop` before `OwnedFd` closes.
            unsafe {
                libc::munmap(self.base.as_ptr().cast::<libc::c_void>(), self.mapping_len);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_ring::*;
