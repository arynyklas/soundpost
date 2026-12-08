// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Minimal audited Linux FFI syscall wrappers for `perf_event_open`, `ioctl`, `prctl`
//! (`PR_SET_THP_DISABLE`), `pidfd_open`, `pidfd_send_signal`, `ppoll`, `clock_gettime`,
//! `SO_PEERCRED`, and `O_NOFOLLOW` opens (`C10-2`, `O53-1`).
//!
//! Independently authored Apache-2.0 code from `perf_event_open(2)` and Linux UAPI ABI
//! documentation — zero `tools/perf` GPL code.
//!
//! Every `unsafe` block is minimal and paired with an explicit `// SAFETY:` invariant.

#![allow(unsafe_code)]

use crate::types::{MAX_CALLCHAIN_FRAMES, NativeError, SamplingMethod};

/// `PERF_FLAG_FD_CLOEXEC`: the only `perf_event_open` flags value permitted by
/// `deploy/seccomp/soundpost-perf.json` (`args: [{index: 4, value: 8, op: SCMP_CMP_EQ}]`).
pub const PERF_FLAG_FD_CLOEXEC: u64 = 8;

/// `PERF_EVENT_IOC_ENABLE` (`_IO('$', 0)`).
pub const PERF_EVENT_IOC_ENABLE: u64 = 0x2400;

/// `PERF_EVENT_IOC_DISABLE` (`_IO('$', 1)`).
pub const PERF_EVENT_IOC_DISABLE: u64 = 0x2401;

/// `PR_SET_THP_DISABLE` (`41`) — the only `prctl` option permitted by
/// `deploy/seccomp/soundpost-perf.json` (`O53-1`).
pub const PR_SET_THP_DISABLE: i32 = 41;

/// `PERF_FORMAT_TOTAL_TIME_ENABLED` (`1 << 0`).
pub const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1;

/// `PERF_TYPE_HARDWARE` (`0`), `PERF_TYPE_SOFTWARE` (`1`), `PERF_TYPE_TRACEPOINT` (`2`).
pub const PERF_TYPE_HARDWARE: u32 = 0;
pub const PERF_TYPE_SOFTWARE: u32 = 1;
pub const PERF_TYPE_TRACEPOINT: u32 = 2;

/// `PERF_COUNT_HW_CPU_CYCLES` (`0`) and `PERF_COUNT_SW_CPU_CLOCK` (`0`).
pub const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
pub const PERF_COUNT_SW_CPU_CLOCK: u64 = 0;

/// CPU sample type: `IP | TID | TIME | CALLCHAIN | CPU | PERIOD`.
pub const CPU_SAMPLE_TYPE: u64 = 1 | 2 | 4 | 32 | 128 | 256;

/// Scheduler tracepoint sample type: `TID | TIME | CALLCHAIN | CPU | RAW`.
pub const SCHED_SAMPLE_TYPE: u64 = 2 | 4 | 32 | 128 | 1024;

/// `CLOCK_MONOTONIC` (`1`).
pub const CLOCK_MONOTONIC_ID: i32 = 1;

/// Independently authored Linux `perf_event_attr` VER5 (112 bytes) for 64-bit little-endian
/// `x86_64`/`aarch64`. Never enables `PERF_SAMPLE_STACK_USER`, `PERF_SAMPLE_REGS_USER`,
/// `PERF_SAMPLE_REGS_INTR`, `mmap_data`, or `inherit`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerfEventAttr {
    pub type_: u32,
    pub size: u32,
    pub config: u64,
    pub sample_period_or_freq: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: u64,
    pub wakeup_events: u32,
    pub bp_type: u32,
    pub config1: u64,
    pub config2: u64,
    pub branch_sample_type: u64,
    pub sample_regs_user: u64,
    pub sample_stack_user: u32,
    pub clockid: i32,
    pub sample_regs_intr: u64,
    pub aux_watermark: u32,
    pub sample_max_stack: u16,
    pub reserved_2: u16,
}

const _: () = assert!(core::mem::size_of::<PerfEventAttr>() == 112);

impl PerfEventAttr {
    /// Builds the VER5 attribute for task-scoped CPU sampling (`PERF_COUNT_SW_CPU_CLOCK` or
    /// explicit `PERF_COUNT_HW_CPU_CYCLES` with NO silent fallback).
    pub fn for_cpu(method: SamplingMethod, max_frames: u16) -> Result<Self, NativeError> {
        if max_frames == 0 || usize::from(max_frames) > MAX_CALLCHAIN_FRAMES {
            return Err(NativeError::Invalid);
        }
        let (type_, config) = match method {
            SamplingMethod::SoftwareCpuClock => (PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK),
            SamplingMethod::HardwareCycles => (PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES),
        };
        // Flags: disabled(0), exclude_kernel(5), exclude_hv(6), comm(8), freq(9), task(10),
        // mmap(13), sample_id_all(18), exclude_callchain_kernel(21), mmap2(23), comm_exec(24),
        // use_clockid(25), build_id(34). Zero stack/register capture, zero mmap_data, zero inherit.
        let flags: u64 = 1
            | (1 << 5)
            | (1 << 6)
            | (1 << 8)
            | (1 << 9)
            | (1 << 10)
            | (1 << 13)
            | (1 << 18)
            | (1 << 21)
            | (1 << 23)
            | (1 << 24)
            | (1 << 25)
            | (1 << 34);
        Ok(Self {
            type_,
            size: core::mem::size_of::<Self>() as u32,
            config,
            sample_period_or_freq: 99,
            sample_type: CPU_SAMPLE_TYPE,
            read_format: 0,
            flags,
            wakeup_events: 1,
            clockid: CLOCK_MONOTONIC_ID,
            sample_max_stack: max_frames.min(127),
            ..Self::default()
        })
    }

    /// Builds the VER5 attribute for a per-CPU scheduler tracepoint ring (`sched_switch`,
    /// `sched_wakeup`, `sched_wakeup_new`) stamped with `CLOCK_MONOTONIC`.
    pub fn for_scheduler(tracepoint_id: u64, max_frames: u16) -> Result<Self, NativeError> {
        if tracepoint_id == 0 || max_frames == 0 || usize::from(max_frames) > MAX_CALLCHAIN_FRAMES {
            return Err(NativeError::Invalid);
        }
        // Flags: disabled(0), sample_id_all(18), exclude_callchain_kernel(21), comm_exec(24),
        // use_clockid(25).
        let flags: u64 = 1 | (1 << 18) | (1 << 21) | (1 << 24) | (1 << 25);
        Ok(Self {
            type_: PERF_TYPE_TRACEPOINT,
            size: core::mem::size_of::<Self>() as u32,
            config: tracepoint_id,
            sample_period_or_freq: 1,
            sample_type: SCHED_SAMPLE_TYPE,
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED,
            flags,
            wakeup_events: 1,
            clockid: CLOCK_MONOTONIC_ID,
            sample_max_stack: max_frames.min(127),
            ..Self::default()
        })
    }

    /// Builds a minimal disabled probe attribute (`VER0` compatible size 112) that acquires zero
    /// samples and allocates zero rings.
    pub fn for_probe(type_: u32, config: u64) -> Self {
        if type_ == PERF_TYPE_TRACEPOINT {
            Self {
                type_,
                size: core::mem::size_of::<Self>() as u32,
                config,
                sample_period_or_freq: 1,
                sample_type: 4, // TIME
                flags: 1,       // disabled
                ..Self::default()
            }
        } else {
            Self {
                type_,
                size: core::mem::size_of::<Self>() as u32,
                config,
                sample_period_or_freq: 99,
                sample_type: 1 | 2 | 4 | 32,
                flags: 1 | (1 << 5) | (1 << 6) | (1 << 10),
                ..Self::default()
            }
        }
    }
}

/// Authenticated Unix domain peer credentials from `SO_PEERCRED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredential {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

/// Filesystem statistics returned by `statfs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStat {
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub avail_bytes: u64,
    pub files: u64,
    pub files_free: u64,
    pub fs_type: i64,
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::path::Path;

    fn last_errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    /// Invokes `perf_event_open(2)` with `PERF_FLAG_FD_CLOEXEC`.
    pub fn perf_event_open(
        attr: &PerfEventAttr,
        pid: i32,
        cpu: i32,
        group_fd: i32,
        flags: u64,
    ) -> Result<OwnedFd, i32> {
        // SAFETY: `attr` is a valid `#[repr(C)]` `PerfEventAttr` with `size == 112` matching
        // Linux UAPI `perf_event_attr` VER5; `SYS_perf_event_open` reads `attr` synchronously and
        // returns a fresh file descriptor or -1 with errno.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                attr as *const PerfEventAttr,
                pid as libc::c_long,
                cpu as libc::c_long,
                group_fd as libc::c_long,
                flags as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        // SAFETY: Kernel returned a newly opened, unowned file descriptor `>= 0`.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    }

    /// Enables a perf event descriptor (`PERF_EVENT_IOC_ENABLE`).
    pub fn perf_ioctl_enable(fd: BorrowedFd<'_>) -> Result<(), i32> {
        // SAFETY: `fd` is a borrowed open perf_event descriptor; `PERF_EVENT_IOC_ENABLE` takes
        // integer flag 0 and no pointer argument.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_ENABLE as libc::Ioctl, 0) };
        if rc < 0 { Err(last_errno()) } else { Ok(()) }
    }

    /// Disables a perf event descriptor (`PERF_EVENT_IOC_DISABLE`).
    pub fn perf_ioctl_disable(fd: BorrowedFd<'_>) -> Result<(), i32> {
        // SAFETY: `fd` is a borrowed open perf_event descriptor; `PERF_EVENT_IOC_DISABLE` takes
        // integer flag 0 and no pointer argument.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), PERF_EVENT_IOC_DISABLE as libc::Ioctl, 0) };
        if rc < 0 { Err(last_errno()) } else { Ok(()) }
    }

    /// Disables Transparent Huge Pages for this process via `prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0)`
    /// (`O53-1`). Requires no privilege and matches `deploy/seccomp/soundpost-perf.json`.
    pub fn disable_transparent_huge_pages() -> Result<(), i32> {
        // SAFETY: `PR_SET_THP_DISABLE` (41) takes only scalar integer arguments (1, 0, 0, 0) and
        // mutates only the current process's mm THP-disable flag.
        let rc = unsafe { libc::prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) };
        if rc < 0 { Err(last_errno()) } else { Ok(()) }
    }

    /// Opens a pidfd for `pid` with flags = 0 (`deploy/seccomp/soundpost-perf.json`).
    pub fn pidfd_open(pid: u32) -> Result<OwnedFd, i32> {
        // SAFETY: `SYS_pidfd_open` takes scalar `(pid, flags=0)` and returns a new fd or -1.
        let rc = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0i64) };
        if rc < 0 {
            return Err(last_errno());
        }
        // SAFETY: Kernel returned a newly opened, unowned pidfd `>= 0`.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    }

    /// Sends signal 0 through `pidfd` to verify process liveness without signalling it
    /// (`deploy/seccomp/soundpost-perf.json`).
    pub fn pidfd_check_alive(pidfd: BorrowedFd<'_>) -> Result<(), i32> {
        // SAFETY: `SYS_pidfd_send_signal` with `sig == 0`, `info == NULL`, `flags == 0` performs
        // only an existence check on the referenced pidfd.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd() as libc::c_long,
                0i64,
                0i64,
                0i64,
            )
        };
        if rc < 0 { Err(last_errno()) } else { Ok(()) }
    }

    /// Zero-timeout `ppoll` on a single descriptor checking `POLLHUP` (task-exit liveness check
    /// matching `deploy/seccomp/soundpost-perf.json`: `nfds == 1`, `sigmask == NULL`).
    pub fn ppoll_hangup(fd: BorrowedFd<'_>) -> Result<bool, i32> {
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            // SAFETY: `pfd` points to 1 valid `pollfd`, `ts` is a valid zero `timespec`, and
            // `sigmask` is NULL.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_ppoll,
                    &mut pfd as *mut libc::pollfd,
                    1usize,
                    &ts as *const libc::timespec,
                    core::ptr::null::<libc::sigset_t>(),
                    0usize,
                )
            };
            if rc >= 0 {
                return Ok(rc > 0 && (pfd.revents & libc::POLLHUP) != 0);
            }
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
    }

    /// Reads `CLOCK_MONOTONIC` in nanoseconds.
    pub fn clock_monotonic_ns() -> Result<u64, i32> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid writable `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc < 0 {
            return Err(last_errno());
        }
        if ts.tv_sec < 0 || ts.tv_nsec < 0 {
            return Err(libc::EINVAL);
        }
        Ok((ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64))
    }

    /// Reads `SO_PEERCRED` from a connected Unix domain socket.
    pub fn peer_credentials(fd: BorrowedFd<'_>) -> Result<PeerCredential, i32> {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid writable buffers matching `SO_PEERCRED`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc < 0 || len as usize != core::mem::size_of::<libc::ucred>() {
            return Err(last_errno());
        }
        Ok(PeerCredential {
            uid: cred.uid,
            gid: cred.gid,
            pid: cred.pid,
        })
    }

    /// Reads `RLIMIT_NOFILE` soft limit.
    pub fn get_nofile_limit() -> Result<u64, i32> {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `lim` is a valid writable `libc::rlimit`.
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(lim.rlim_cur)
        }
    }

    /// Returns the OS memory page size in bytes.
    pub fn page_size() -> usize {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only process constant query.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz <= 0 { 4096 } else { sz as usize }
    }

    /// Returns the effective UID of this process.
    pub fn geteuid() -> u32 {
        // SAFETY: `geteuid()` has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Returns the effective GID of this process.
    pub fn getegid() -> u32 {
        // SAFETY: `getegid()` has no preconditions and cannot fail.
        unsafe { libc::getegid() }
    }

    /// Returns the kernel thread ID (`gettid`) of the calling thread.
    pub fn gettid() -> u32 {
        // SAFETY: `SYS_gettid` takes no arguments and always returns the calling thread's TID.
        unsafe { libc::syscall(libc::SYS_gettid) as u32 }
    }

    /// Opens `path` with `O_RDONLY | O_CLOEXEC` via `openat(AT_FDCWD, ...)` so the syscall matches
    /// `deploy/seccomp/soundpost-perf.json` (`openat` allowlisted, legacy `open` denied).
    pub fn open_readonly_cloexec(path: &Path) -> Result<File, i32> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        // SAFETY: `AT_FDCWD` is valid, `cpath` is NUL-terminated; `openat` returns a fresh fd or -1.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a newly opened unowned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Reads at most `limit` bytes from `path` using `openat(AT_FDCWD, ...)` (`O_RDONLY | O_CLOEXEC`).
    /// Returns `Err(EFBIG)` if the file exceeds `limit` bytes.
    pub fn read_file_openat(path: &Path, limit: usize) -> Result<Vec<u8>, i32> {
        use std::io::Read;
        let mut f = open_readonly_cloexec(path)?;
        let mut buf = Vec::new();
        (&mut f)
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        if buf.len() > limit {
            return Err(libc::EFBIG);
        }
        Ok(buf)
    }

    /// Reads at most `limit` UTF-8 bytes from `path` using `openat(AT_FDCWD, ...)`.
    pub fn read_to_string_openat(path: &Path, limit: usize) -> Result<String, i32> {
        let bytes = read_file_openat(path, limit)?;
        String::from_utf8(bytes).map_err(|_| libc::EINVAL)
    }

    /// Lists non-`.` / non-`..` entry names of directory `path` using `openat` + `getdents64`
    /// directly (zero legacy `open` syscalls on musl, matching `deploy/seccomp/soundpost-perf.json`).
    pub fn read_dir_names_openat(path: &Path, max_entries: usize) -> Result<Vec<String>, i32> {
        let dir_fd = open_dir_nofollow_cloexec(path)?;
        let mut names = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: `dir_fd` is an open directory fd and `buf` is valid writable memory of `buf.len()` bytes.
            let nread = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    dir_fd.as_raw_fd() as libc::c_long,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if nread < 0 {
                return Err(last_errno());
            }
            if nread == 0 {
                break;
            }
            let nread = nread as usize;
            let mut offset = 0usize;
            while offset < nread {
                // linux_dirent64: d_ino(8), d_off(8), d_reclen(2), d_type(1), d_name[...]
                if offset + 19 > nread {
                    return Err(libc::EIO);
                }
                let reclen = usize::from(u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]));
                if reclen < 20 || offset + reclen > nread {
                    return Err(libc::EIO);
                }
                let name_slice = &buf[offset + 19..offset + reclen];
                let nul = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                if let Ok(name) = core::str::from_utf8(&name_slice[..nul])
                    && !name.is_empty()
                    && name != "."
                    && name != ".."
                {
                    names.push(name.to_owned());
                    if names.len() > max_entries {
                        return Err(libc::EFBIG);
                    }
                }
                offset += reclen;
            }
        }
        Ok(names)
    }

    /// Opens `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` via `openat(AT_FDCWD, ...)` so the
    /// syscall matches `deploy/seccomp/soundpost-perf.json` (`openat` allowlisted, legacy `open`
    /// denied).
    pub fn open_readonly_nofollow_cloexec(path: &Path) -> Result<File, i32> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        // SAFETY: `AT_FDCWD` is valid, `cpath` is NUL-terminated; `openat` returns a fresh fd or -1.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a newly opened unowned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Opens a directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` via
    /// `openat(AT_FDCWD, ...)` matching `deploy/seccomp/soundpost-perf.json`.
    pub fn open_dir_nofollow_cloexec(path: &Path) -> Result<OwnedFd, i32> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        // SAFETY: `AT_FDCWD` is valid, `cpath` is NUL-terminated; `openat` returns a fresh dir fd or -1.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a newly opened unowned directory descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Opens a file relative to `dirfd` with `O_RDONLY | O_CLOEXEC` and optional `O_NOFOLLOW` /
    /// `O_DIRECTORY`.
    pub fn openat_readonly(
        dirfd: BorrowedFd<'_>,
        name: &str,
        nofollow: bool,
        directory: bool,
    ) -> Result<File, i32> {
        let cname = CString::new(name).map_err(|_| libc::EINVAL)?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC;
        if nofollow {
            flags |= libc::O_NOFOLLOW;
        }
        if directory {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: `dirfd` is a valid borrowed directory fd and `cname` is NUL-terminated.
        let fd = unsafe { libc::openat(dirfd.as_raw_fd(), cname.as_ptr(), flags) };
        if fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fd` is a newly opened unowned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Calls `statfs(2)` on `path` and returns normalized byte/inode counts plus filesystem magic.
    pub fn statfs_path(path: &Path) -> Result<FsStat, i32> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        let mut st: libc::statfs = {
            // SAFETY: `libc::statfs` is a C POD struct valid when zero-initialized.
            unsafe { core::mem::zeroed() }
        };
        // SAFETY: `cpath` is NUL-terminated and `st` is valid writable memory.
        let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
        if rc < 0 {
            return Err(last_errno());
        }
        let unit = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize.max(0) as u64
        };
        Ok(FsStat {
            size_bytes: st.f_blocks.saturating_mul(unit),
            free_bytes: st.f_bfree.saturating_mul(unit),
            avail_bytes: st.f_bavail.saturating_mul(unit),
            files: st.f_files,
            files_free: st.f_ffree,
            fs_type: st.f_type as i64,
        })
    }

    /// Checks whether `path` is mounted on `CGROUP2_SUPER_MAGIC` (`0x63677270`).
    #[allow(clippy::unnecessary_cast)]
    pub fn is_cgroup2_mount(path: &Path) -> Result<bool, i32> {
        let st = statfs_path(path)?;
        Ok(st.fs_type == libc::CGROUP2_SUPER_MAGIC as i64)
    }

    /// Returns the supplementary GIDs of the current process.
    pub fn supplementary_gids() -> Vec<u32> {
        // SAFETY: Passing 0 queries the required group list length without writing memory.
        let n = unsafe { libc::getgroups(0, core::ptr::null_mut()) };
        if n <= 0 {
            return Vec::new();
        }
        let mut buf = vec![0 as libc::gid_t; n as usize];
        // SAFETY: `buf` has length `n` matching the count passed to `getgroups`.
        let got = unsafe { libc::getgroups(n, buf.as_mut_ptr()) };
        if got <= 0 {
            return Vec::new();
        }
        buf.truncate(got as usize);
        buf
    }

    /// Sets process umask and returns the previous value.
    pub fn set_umask(mask: u32) -> u32 {
        // SAFETY: `umask` is a scalar process attribute call and cannot fail.
        unsafe { libc::umask(mask as libc::mode_t) }
    }

    /// Calls `fstat(2)` on an open file and returns `(dev, ino, uid, mode, size)`.
    pub fn fstat_meta(file: &File) -> Result<(u64, u64, u32, u32, i64), i32> {
        let mut st: libc::stat = {
            // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
            unsafe { core::mem::zeroed() }
        };
        // SAFETY: `file` is open and `st` is valid writable memory.
        let rc = unsafe { libc::fstat(file.as_raw_fd(), &mut st) };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok((st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_size))
    }

    /// Calls `SYS_newfstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW)` directly and returns
    /// `(dev, ino, uid, mode)`. Invoking `SYS_newfstatat` via `libc::syscall` prevents musl's
    /// `fstatat` wrapper on x86_64 from lowering `AT_FDCWD + AT_SYMLINK_NOFOLLOW` back to legacy
    /// `SYS_lstat`, keeping `lstat` blocked under `deploy/seccomp/soundpost-perf.json`.
    pub fn lstat_meta(path: &Path) -> Result<(u64, u64, u32, u32), i32> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        let mut st: libc::stat = {
            // SAFETY: `libc::stat` is a C POD struct valid when zero-initialized.
            unsafe { core::mem::zeroed() }
        };
        // SAFETY: `AT_FDCWD` is valid, `cpath` is NUL-terminated, and `st` matches Linux x86_64 /
        // aarch64 `struct stat` ABI for `SYS_newfstatat`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_newfstatat,
                libc::AT_FDCWD as libc::c_long,
                cpath.as_ptr(),
                &mut st as *mut libc::stat,
                libc::AT_SYMLINK_NOFOLLOW as libc::c_long,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        Ok((st.st_dev, st.st_ino, st.st_uid, st.st_mode))
    }

    static SHUTDOWN_PIPE_WR: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        let fd = SHUTDOWN_PIPE_WR.load(core::sync::atomic::Ordering::Acquire);
        if fd >= 0 {
            let b = 1u8;
            // SAFETY: `write(2)` is async-signal-safe per POSIX `signal-safety(7)` and `fd` is a
            // non-blocking pipe write end kept alive until `SIG_DFL` is restored.
            let _ = unsafe { libc::write(fd, (&b as *const u8).cast::<libc::c_void>(), 1) };
        }
    }

    /// Guard holding the write end of the shutdown self-pipe and restoring `SIG_DFL` on drop.
    pub struct ShutdownSignalGuard {
        _write_fd: OwnedFd,
    }

    impl Drop for ShutdownSignalGuard {
        fn drop(&mut self) {
            let mut dfl: libc::sigaction = {
                // SAFETY: `libc::sigaction` is a C POD struct valid when zero-initialized.
                unsafe { core::mem::zeroed() }
            };
            dfl.sa_sigaction = libc::SIG_DFL;
            // SAFETY: Restoring `SIG_DFL` before clearing the pipe fd prevents any subsequent
            // signal handler invocation from observing a closed write fd.
            unsafe {
                libc::sigaction(libc::SIGINT, &dfl, core::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &dfl, core::ptr::null_mut());
            }
            SHUTDOWN_PIPE_WR.store(-1, core::sync::atomic::Ordering::Release);
        }
    }

    /// Installs async-signal-safe `SIGINT`/`SIGTERM` handlers backed by a `pipe2` self-pipe,
    /// returning `(read_fd, guard)` (zero `socketpair`, matching `deploy/seccomp/soundpost-perf.json`).
    pub fn install_shutdown_signal_pipe() -> Result<(OwnedFd, ShutdownSignalGuard), i32> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element output array for `pipe2`.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc < 0 {
            return Err(last_errno());
        }
        // SAFETY: `pipe2` succeeded and returned two freshly opened unowned file descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        SHUTDOWN_PIPE_WR.store(write_fd.as_raw_fd(), core::sync::atomic::Ordering::Release);

        let mut act: libc::sigaction = {
            // SAFETY: `libc::sigaction` is a C POD struct valid when zero-initialized.
            unsafe { core::mem::zeroed() }
        };
        act.sa_sigaction = handle_shutdown_signal as *const () as usize;
        act.sa_flags = libc::SA_RESTART;
        // SAFETY: `handle_shutdown_signal` has `extern "C" fn(c_int)` signature and performs only
        // atomic load + async-signal-safe `write(2)`.
        unsafe {
            if libc::sigaction(libc::SIGINT, &act, core::ptr::null_mut()) < 0
                || libc::sigaction(libc::SIGTERM, &act, core::ptr::null_mut()) < 0
            {
                let err = last_errno();
                SHUTDOWN_PIPE_WR.store(-1, core::sync::atomic::Ordering::Release);
                return Err(err);
            }
        }
        Ok((
            read_fd,
            ShutdownSignalGuard {
                _write_fd: write_fd,
            },
        ))
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::*;

#[cfg(not(target_os = "linux"))]
pub fn disable_transparent_huge_pages() -> Result<(), i32> {
    // Non-Linux platforms have no Linux THP prctl; report ENOSYS (38).
    Err(38)
}
