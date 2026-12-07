// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Linux seccomp-BPF, resource limits, inherited FD cleanup, and stage-mode exec
//! for `soundpost-symbolicate` (`C07-1`, `D9-5`).
//!
//! This is the ONLY module in the crate permitted to use `unsafe` for direct Linux
//! kernel syscalls (`setrlimit`, `prctl`, `seccomp`, `fcntl`/`close`, `close_range`,
//! `execve`, and sandbox qualification probes).

#![allow(unsafe_code)]

use std::ffi::CString;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::path::Path;

use sp_artifacts::symbolicate::{CGROUP_MEMORY_BYTES, CGROUP_PIDS_MAX, ProbeKind};

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_SET_MODE_FILTER: libc::c_long = 1;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_long = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
const SYS_CLOSE_RANGE: libc::c_long = 436; // identical on x86_64 and aarch64

#[cfg(target_arch = "x86_64")]
const SANDBOX_AUDIT_ARCH: u32 = 0xc000_003e;

#[cfg(target_arch = "aarch64")]
const SANDBOX_AUDIT_ARCH: u32 = 0xc000_00b7;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn close_inherited_descriptors() -> Result<(), String> {
    let entries =
        std::fs::read_dir("/proc/self/fd").map_err(|e| format!("read /proc/self/fd: {e}"))?;
    let mut to_close = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(fd) = name.parse::<libc::c_int>() else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        // SAFETY: `fcntl(F_GETFD)` queries descriptor flags on a valid integer fd;
        // invalid/already-closed fds safely return -1 with EBADF.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || (flags & libc::FD_CLOEXEC) != 0 {
            continue;
        }
        to_close.push(fd);
    }
    for fd in to_close {
        // SAFETY: `fd >= 3` was listed as an inherited non-CLOEXEC descriptor; closing it
        // removes parent-leaked descriptors before installing seccomp.
        let rc = unsafe { libc::close(fd) };
        if rc != 0 {
            return Err(format!("close inherited fd {fd} failed"));
        }
    }
    Ok(())
}

fn verify_memory_boundary() -> Result<(), String> {
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
    let mut current = "";
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            current = rest.trim();
        }
    }
    if current.is_empty() || !current.starts_with('/') || current.contains("..") {
        return Err("unavailable cgroup v2 membership".to_owned());
    }
    let root = Path::new("/sys/fs/cgroup").join(current.trim_start_matches('/'));
    for (name, expected) in [
        ("memory.max", CGROUP_MEMORY_BYTES.to_string()),
        ("memory.swap.max", "0".to_owned()),
        ("pids.max", CGROUP_PIDS_MAX.to_string()),
    ] {
        let val = std::fs::read_to_string(root.join(name))
            .map_err(|_| "required OS resource boundary unavailable".to_owned())?;
        if val.trim() != expected {
            return Err("required OS resource boundary unavailable".to_owned());
        }
    }
    Ok(())
}

#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

fn set_rlimit(resource: RlimitResource, limit: libc::rlim_t) -> Result<(), String> {
    let rlim = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    // SAFETY: `setrlimit` takes a valid resource enum and pointer to a stack-allocated `rlimit`.
    let rc = unsafe { libc::setrlimit(resource, &rlim) };
    if rc != 0 {
        return Err(format!("setrlimit({resource:?}, {limit}) failed"));
    }
    Ok(())
}

/// Closes inherited FDs `>= 3`, verifies cgroup v2 memory boundary when configured via
/// `SP_SYMBOLICATE_VERIFY_CGROUP=1`, sets `RLIMIT_CPU=5`, `RLIMIT_CORE=0`, `RLIMIT_FSIZE=0`,
/// `RLIMIT_NOFILE=64`, enables `PR_SET_NO_NEW_PRIVS`, and installs the strict seccomp-BPF
/// syscall allowlist with `SECCOMP_FILTER_FLAG_TSYNC`.
pub fn install_sandbox() -> Result<(), String> {
    close_inherited_descriptors()?;

    if std::env::var_os("SP_SYMBOLICATE_VERIFY_CGROUP").as_deref() == Some("1".as_ref()) {
        verify_memory_boundary()?;
    }

    set_rlimit(libc::RLIMIT_CPU, 5)?;
    set_rlimit(libc::RLIMIT_CORE, 0)?;
    set_rlimit(libc::RLIMIT_FSIZE, 0)?;
    set_rlimit(libc::RLIMIT_NOFILE, 64)?;

    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes only scalar integers and is
    // required to install a seccomp filter as an unprivileged process.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err("prctl(PR_SET_NO_NEW_PRIVS) failed".to_owned());
    }

    // SAFETY: `getpid()` has no preconditions and returns the current process TGID.
    let my_pid = unsafe { libc::getpid() } as u32;

    let ld = BPF_LD | BPF_W | BPF_ABS;
    let jump = BPF_JMP | BPF_JEQ | BPF_K;
    let jset = BPF_JMP | BPF_JSET | BPF_K;
    let ret = BPF_RET | BPF_K;
    let deny_eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    let mut filters: Vec<SockFilter> = Vec::with_capacity(96);

    // 1. Validate architecture (seccomp_data.arch @ offset 4); mismatch kills process.
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 4,
    });
    filters.push(SockFilter {
        code: jump,
        jt: 1,
        jf: 0,
        k: SANDBOX_AUDIT_ARCH,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. Load syscall number (seccomp_data.nr @ offset 0).
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 0,
    });

    // 3. Strict allowlist: NO open/openat/stat/readlink, NO socket/connect, NO fork/vfork/clone/execve,
    //    NO ptrace/mount/unshare/setns/prctl/seccomp.
    let allowed: &[libc::c_long] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getrandom,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_set_robust_list,
        libc::SYS_sched_getaffinity,
        libc::SYS_restart_syscall,
        libc::SYS_rseq,
    ];
    for &nr in allowed {
        filters.push(SockFilter {
            code: jump,
            jt: 0,
            jf: 1,
            k: nr as u32,
        });
        filters.push(SockFilter {
            code: ret,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }

    // 4. tgkill: allow only signaling our own TGID (args[0] @ offset 16).
    filters.push(SockFilter {
        code: jump,
        jt: 0,
        jf: 4,
        k: libc::SYS_tgkill as u32,
    });
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 16,
    });
    filters.push(SockFilter {
        code: jump,
        jt: 0,
        jf: 1,
        k: my_pid,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: deny_eperm,
    });

    // 5. mmap: forbid PROT_EXEC (args[2] @ offset 32) and MAP_HUGETLB (args[3] @ offset 40).
    filters.push(SockFilter {
        code: jump,
        jt: 0,
        jf: 6,
        k: libc::SYS_mmap as u32,
    });
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 32,
    });
    filters.push(SockFilter {
        code: jset,
        jt: 3,
        jf: 0,
        k: libc::PROT_EXEC as u32,
    });
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 40,
    });
    filters.push(SockFilter {
        code: jset,
        jt: 1,
        jf: 0,
        k: libc::MAP_HUGETLB as u32,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: deny_eperm,
    });

    // 6. mprotect: forbid PROT_EXEC (args[2] @ offset 32).
    filters.push(SockFilter {
        code: jump,
        jt: 0,
        jf: 4,
        k: libc::SYS_mprotect as u32,
    });
    filters.push(SockFilter {
        code: ld,
        jt: 0,
        jf: 0,
        k: 32,
    });
    filters.push(SockFilter {
        code: jset,
        jt: 1,
        jf: 0,
        k: libc::PROT_EXEC as u32,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: deny_eperm,
    });

    // 7. Default deny everything else with EPERM.
    filters.push(SockFilter {
        code: ret,
        jt: 0,
        jf: 0,
        k: deny_eperm,
    });

    let prog = SockFprog {
        len: u16::try_from(filters.len()).map_err(|_| "BPF filter too long".to_owned())?,
        filter: filters.as_ptr(),
    };

    // SAFETY: `prog` points to the live `filters` slice for the duration of `SYS_seccomp`,
    // which synchronously copies the BPF program into the kernel and attaches it across all
    // threads (`SECCOMP_FILTER_FLAG_TSYNC`).
    let res = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const SockFprog,
        )
    };
    if res != 0 {
        return Err(format!(
            "seccomp install failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Executes a real forbidden operation inside the active seccomp sandbox to verify enforcement.
/// Returns `true` when the kernel actively refused the operation with `EPERM`.
pub fn probe_operation(kind: ProbeKind) -> bool {
    match kind {
        ProbeKind::File => {
            let path = CString::new("/etc/passwd").expect("valid cstr");
            // SAFETY: `path` is a NUL-terminated static path; `open` is intercepted by seccomp.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
            if fd >= 0 {
                // SAFETY: `fd` is a valid open descriptor returned by `open`.
                unsafe { libc::close(fd) };
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::Network => {
            // SAFETY: `socket` takes only scalar arguments and is intercepted by seccomp.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if fd >= 0 {
                // SAFETY: `fd` is a valid open descriptor returned by `socket`.
                unsafe { libc::close(fd) };
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::Exec => {
            let path = CString::new("/soundpost-denied-probe").expect("valid cstr");
            let argv = [path.as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null::<libc::c_char>()];
            // SAFETY: `path`, `argv`, and `envp` are valid NUL-terminated arrays; `execve`
            // is intercepted by seccomp and returns -1 with EPERM.
            let rc = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::Fork => {
            // SAFETY: `fork` is intercepted by seccomp and returns -1 with EPERM; if it ever
            // succeeded in the child (pid == 0), exit immediately without returning.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // SAFETY: immediate child termination if sandbox unexpectedly failed.
                unsafe { libc::_exit(99) };
            }
            pid < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::MmapExec => {
            // SAFETY: anonymous mapping request with `PROT_EXEC` is intercepted by our BPF
            // argument filter and returns `MAP_FAILED` with EPERM.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED {
                // SAFETY: `ptr` is a valid 4096-byte mapping returned by `mmap`.
                unsafe { libc::munmap(ptr, 4096) };
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::MprotectExec => {
            // SAFETY: anonymous RW mapping is allowed by the BPF filter so we can probe
            // `mprotect(..., PROT_EXEC)` independently of `mmap`.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return false;
            }
            // SAFETY: `ptr` is a valid 4096-byte mapping; `mprotect` with `PROT_EXEC` is
            // intercepted by our BPF filter and returns -1 with EPERM.
            let rc = unsafe { libc::mprotect(ptr, 4096, libc::PROT_READ | libc::PROT_EXEC) };
            let err = std::io::Error::last_os_error().raw_os_error();
            // SAFETY: `ptr` is a valid 4096-byte mapping returned by `mmap`.
            unsafe { libc::munmap(ptr, 4096) };
            rc < 0 && err == Some(libc::EPERM)
        }
        ProbeKind::MmapHugetlb => {
            // SAFETY: anonymous mapping request with `MAP_HUGETLB` is intercepted by our BPF
            // argument filter and returns `MAP_FAILED` with EPERM.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    2 << 20,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED {
                // SAFETY: `ptr` is a valid 2 MiB mapping returned by `mmap`.
                unsafe { libc::munmap(ptr, 2 << 20) };
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::TgkillOther => {
            // SAFETY: `tgkill(1, 1, 0)` passes only scalar arguments; our BPF filter restricts
            // `tgkill` to our own TGID and denies PID 1 with EPERM.
            let rc = unsafe { libc::syscall(libc::SYS_tgkill, 1isize, 1isize, 0isize) };
            rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::Ptrace => {
            // SAFETY: `ptrace(PTRACE_TRACEME, 0, 0, 0)` passes only scalar arguments; our BPF
            // allowlist denies `ptrace` with EPERM.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_ptrace,
                    libc::PTRACE_TRACEME as libc::c_long,
                    0isize,
                    0isize,
                    0isize,
                )
            };
            rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::CloneProcess => {
            // SAFETY: `clone(SIGCHLD, 0, ...)` without `CLONE_THREAD` is denied by our BPF
            // allowlist with EPERM; if a child were ever created (rc == 0), exit immediately.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_clone,
                    libc::SIGCHLD as libc::c_ulong,
                    0usize,
                    0usize,
                    0usize,
                    0usize,
                )
            };
            if rc == 0 {
                // SAFETY: immediate child termination if sandbox unexpectedly failed.
                unsafe { libc::_exit(99) };
            }
            rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        ProbeKind::AllowedMmapRw => {
            // SAFETY: verifies non-exec `mmap(PROT_READ | PROT_WRITE)` and `mprotect(PROT_READ)`
            // remain allowed by our conditional BPF jump offsets.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return false;
            }
            // SAFETY: `ptr` is a valid 4096-byte mapping; `mprotect(PROT_READ)` is allowed.
            let rc = unsafe { libc::mprotect(ptr, 4096, libc::PROT_READ) };
            // SAFETY: `ptr` is a valid 4096-byte mapping returned by `mmap`.
            unsafe { libc::munmap(ptr, 4096) };
            rc == 0
        }
        ProbeKind::Memory => {
            let mut blocks: Vec<Vec<u8>> = Vec::new();
            loop {
                let mut block = vec![0u8; 1 << 20];
                let mut i = 0;
                while i < block.len() {
                    block[i] = 1;
                    i += 4096;
                }
                blocks.push(block);
                std::hint::black_box(&blocks);
            }
        }
        ProbeKind::Cpu | ProbeKind::Timeout => {
            let mut n: u64 = 1;
            loop {
                n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                std::hint::black_box(n);
            }
        }
    }
}

fn mark_close_on_exec() -> Result<(), String> {
    // SAFETY: `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` marks all fds >= 3 close-on-exec
    // without touching stdio (0, 1, 2).
    let rc = unsafe {
        libc::syscall(
            SYS_CLOSE_RANGE,
            3usize,
            u32::MAX as usize,
            CLOSE_RANGE_CLOEXEC as usize,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let entries =
        std::fs::read_dir("/proc/self/fd").map_err(|e| format!("read /proc/self/fd: {e}"))?;
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(fd) = name.parse::<libc::c_int>() else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` sets close-on-exec on each fd >= 3.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(())
}

/// Stage mode (`--stage-worker-v1` / `--stage-probe-v1`): blocks on FD 3 waiting for `'G'`
/// from the parent (after cgroup attachment), closes FD 3, marks all FDs `>= 3` close-on-exec,
/// and `execve("/proc/self/exe", ...)` into `--worker-v1` or `--probe-v1`.
pub fn stage_exec(probe: bool) -> i32 {
    // SAFETY: FD 3 is the parent-provided release pipe in stage mode. Taking ownership via
    // `File::from_raw_fd(3)` closes it cleanly before `execve`.
    let mut release = unsafe { std::fs::File::from_raw_fd(3) };
    let mut byte = [0u8; 1];
    if release.read_exact(&mut byte).is_err() || byte[0] != b'G' {
        return 70;
    }
    drop(release);
    if mark_close_on_exec().is_err() {
        return 70;
    }

    let exe = CString::new("/proc/self/exe").expect("valid cstr");
    let arg0 = std::env::args()
        .next()
        .and_then(|s| CString::new(s).ok())
        .unwrap_or_else(|| CString::new("soundpost-symbolicate").expect("valid cstr"));
    let arg1 = CString::new(if probe { "--probe-v1" } else { "--worker-v1" }).expect("valid cstr");
    let argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];

    let env_cstrings: Vec<CString> = std::env::vars()
        .filter_map(|(k, v)| CString::new(format!("{k}={v}")).ok())
        .collect();
    let mut envp: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    // SAFETY: `exe`, `argv`, and `envp` are valid NUL-terminated C string arrays; `execve`
    // replaces the current process image with the worker/probe vector.
    unsafe {
        libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }
    70
}
