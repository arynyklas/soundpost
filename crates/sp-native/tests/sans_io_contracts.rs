// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO contract, privacy canary, `sp-sim` deterministic simulation, and mutation-guard
//! tests for `sp-native` (`C10-1`, `C10-2`, `C10-3`, `O6-5`, `O38-1`, `O39-1`, `O40-1`, `O52-1`,
//! `O79-1`, `O80-1`, `D10.2-1`, `D10.3-1`, `R08-1`, `R09-1`).

use std::collections::BTreeMap;

use sp_model::{ClockDomain as WireClockDomain, ClockStamp, Id, Labels, RouteSlot, WireResource};
use sp_native::budget::{
    AcceptanceAdmission, CORRELATION_SLOT_BYTES, CaptureConfig, HostTopology, MAX_MEMORY_BYTES,
    MAX_SESSION_FDS, MemoryUsage, ResourceBudget, capture_charge, correlator_slot_capacity,
    evaluate_acceptance_admission, profile_admission_headroom,
};
use sp_native::capability::{
    BrowserProfilingDeploymentConfig, CapabilityStatus, Coverage, NativeCapabilities,
    PermissionFailureReason, SupplementCapability, SupplementKind, classify_perf_errno,
    classify_tracefs_failure, probe_paranoid_level3,
};
use sp_native::correlate::{
    CPU_IDENTITY_RECHECK_NS, Correlator, REORDER_WINDOW_NS, SCHEDULER_IDENTITY_RECHECK_NS,
    SCHEDULER_PROGRESS_INTERVAL_NS, timing_constants_ordered,
};
use sp_native::elf::{
    KernelRecordView, MappingEpochs, PERF_MISC_COMM_EXEC, PERF_MISC_MMAP_BUILD_ID, PERF_MISC_USER,
    PERF_RECORD_COMM, PERF_RECORD_MMAP2, PERF_RECORD_SAMPLE, decode_cpu_record,
    decode_scheduler_record, diff_entries, module_identity, read_elf_build_id, read_elf_symbols,
};
use sp_native::export::{
    ExportRequest, aggregate_with_corrections, assemble_wire_profile, build_profile_wire_batch,
    split_profile_chunk,
};
use sp_native::kernel_table::{
    PinnedKernel, SchedulerKind, TASK_INTERRUPTIBLE, TASK_REPORT_PREEMPTED, TASK_RUNNING,
    TASK_UNINTERRUPTIBLE, classify_prev_state, parse_trace_format,
};
use sp_native::policy_linux::{
    CaptureRequest, IdentityRecheckCadence, OperatorPolicy, StartAuthorization, authorize_local,
    nspid_proves, parse_online_cpus_list, parse_proc_stat_starttime_ticks, same_file,
    same_metadata, same_process,
};
use sp_native::reorder::ReorderBuffer;
use sp_native::syscall::PeerCredential;
use sp_native::types::{
    CallchainEntry, CaptureMode, CpuSample, Disposition, FIELD_DISPOSITIONS, FrameReason, Interval,
    LossEvent, MappingUpdate, Measure, NativeClockDomain, NativeError, ProcessKey, Reason,
    SamplingMethod, SanitizedEvent, SanitizedPayload, SchedulerSwitch, SchedulerWakeup, Target,
    TaskKey, Unit, validate_targets,
};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Rng, Seed, SimClock, SimRng};

fn test_domain() -> NativeClockDomain {
    NativeClockDomain {
        host_id: "host-0001".to_owned(),
        boot_id: "boot-0001".to_owned(),
    }
}

fn task_key(tid: u32, generation: u64) -> TaskKey {
    TaskKey {
        boot_id: "boot-0001".to_owned(),
        pid_namespace: 4026531836,
        tgid: 1000,
        tid,
        process_start_ns: 5_000_000_000,
        generation,
    }
}

fn sched_switch_format_61() -> &'static [u8] {
    br#"name: sched_switch
ID: 319
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:char prev_comm[16];	offset:8;	size:16;	signed:1;
	field:pid_t prev_pid;	offset:24;	size:4;	signed:1;
	field:int prev_prio;	offset:28;	size:4;	signed:1;
	field:long prev_state;	offset:32;	size:8;	signed:1;
	field:char next_comm[16];	offset:40;	size:16;	signed:1;
	field:pid_t next_pid;	offset:56;	size:4;	signed:1;
	field:int next_prio;	offset:60;	size:4;	signed:1;
"#
}

fn sched_wakeup_format_66() -> &'static [u8] {
    br#"name: sched_wakeup
ID: 330
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:char comm[16];	offset:8;	size:16;	signed:1;
	field:pid_t pid;	offset:24;	size:4;	signed:1;
	field:int prio;	offset:28;	size:4;	signed:1;
	field:int target_cpu;	offset:32;	size:4;	signed:1;
"#
}

/// Builds a valid synthetic little-endian ELF64 image containing a `PT_LOAD` executable segment,
/// a `PT_NOTE` GNU build-ID, and a `.symtab` + `.strtab` pair.
fn build_synthetic_elf64(
    build_id_bytes: &[u8],
    sym_name: &str,
    sym_vaddr: u64,
    sym_size: u64,
) -> Vec<u8> {
    let mut img = vec![0u8; 4096];
    // ELF header
    img[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    img[40..48].copy_from_slice(&1024u64.to_le_bytes()); // e_shoff = 1024
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum = 3 (null, symtab, strtab)

    // PHDR 0: PT_LOAD (PF_X | PF_R) offset=0x200 vaddr=0x400000 filesz=0x200
    let ph0 = 64;
    img[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
    img[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
    img[ph0 + 8..ph0 + 16].copy_from_slice(&0x200u64.to_le_bytes());
    img[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    img[ph0 + 32..ph0 + 40].copy_from_slice(&0x200u64.to_le_bytes());

    // Note data at offset 0x180
    let note_off = 0x180usize;
    let desc_aligned = (build_id_bytes.len() + 3) & !3;
    let note_len = 12 + 4 + desc_aligned;
    img[note_off..note_off + 4].copy_from_slice(&4u32.to_le_bytes()); // namesz
    img[note_off + 4..note_off + 8].copy_from_slice(&(build_id_bytes.len() as u32).to_le_bytes());
    img[note_off + 8..note_off + 12].copy_from_slice(&3u32.to_le_bytes()); // NT_GNU_BUILD_ID
    img[note_off + 12..note_off + 16].copy_from_slice(b"GNU\0");
    img[note_off + 16..note_off + 16 + build_id_bytes.len()].copy_from_slice(build_id_bytes);

    // PHDR 1: PT_NOTE
    let ph1 = 64 + 56;
    img[ph1..ph1 + 4].copy_from_slice(&4u32.to_le_bytes());
    img[ph1 + 8..ph1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
    img[ph1 + 32..ph1 + 40].copy_from_slice(&(note_len as u64).to_le_bytes());

    // .strtab at 0x600: "\0<sym_name>\0"
    let str_off = 0x600usize;
    img[str_off] = 0;
    img[str_off + 1..str_off + 1 + sym_name.len()].copy_from_slice(sym_name.as_bytes());
    img[str_off + 1 + sym_name.len()] = 0;
    let str_len = 1 + sym_name.len() + 1;

    // .symtab at 0x700: 2 entries (null + STT_FUNC)
    let sym_off = 0x700usize;
    let e1 = sym_off + 24;
    img[e1..e1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1
    img[e1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC (2)
    img[e1 + 6..e1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = 1
    img[e1 + 8..e1 + 16].copy_from_slice(&sym_vaddr.to_le_bytes());
    img[e1 + 16..e1 + 24].copy_from_slice(&sym_size.to_le_bytes());

    // Section 1: SHT_SYMTAB (type=2), link=2, entsize=24
    let sh1 = 1024 + 64;
    img[sh1 + 4..sh1 + 8].copy_from_slice(&2u32.to_le_bytes());
    img[sh1 + 24..sh1 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
    img[sh1 + 32..sh1 + 40].copy_from_slice(&48u64.to_le_bytes());
    img[sh1 + 40..sh1 + 44].copy_from_slice(&2u32.to_le_bytes());
    img[sh1 + 56..sh1 + 64].copy_from_slice(&24u64.to_le_bytes());

    // Section 2: SHT_STRTAB (type=3)
    let sh2 = 1024 + 128;
    img[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
    img[sh2 + 24..sh2 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
    img[sh2 + 32..sh2 + 40].copy_from_slice(&(str_len as u64).to_le_bytes());

    img
}

// obligation: C10-1
// obligation: O40-1
// pending Task 6.5: O52-1
// obligation: O53-1
#[test]
fn memory_cap_8kib_slot_charge_and_refusal_over_cap() {
    assert_eq!(MAX_MEMORY_BYTES, 64 << 20);
    assert_eq!(CORRELATION_SLOT_BYTES, 8 << 10);
    assert_eq!(MAX_SESSION_FDS, 256);

    let cfg = CaptureConfig::default_for(1);
    assert!(cfg.validate().is_ok());

    // Fitting capture yields exact remainder for correlator using 8 KiB slot charge.
    let usage = MemoryUsage {
        helper_rss: 6 << 20,
        export_rss: 8 << 20,
    };
    let rem =
        profile_admission_headroom(&cfg, true, 1, 4, 4096, usage).expect("4-CPU fits in 64 MiB");
    let slots = correlator_slot_capacity(4, rem, cfg.max_memory).unwrap();
    assert!(slots > 100);

    // Over-cap capture (e.g. 80 CPUs in off-CPU mode: 241 rings * 260 KiB > 64 MiB) is refused
    // with ResourceBudget -> "resource_limit"; NEVER silently omits CPUs!
    let err = profile_admission_headroom(&cfg, true, 1, 80, 4096, usage).unwrap_err();
    assert_eq!(err, NativeError::ResourceBudget);
    assert_eq!(err.helper_error_code(), "resource_limit");

    // FD limit refusal: 256 CPUs * 3 = 768 rings exceeds MAX_SESSION_FDS.
    let mut budget = ResourceBudget::new();
    let fd_err = budget
        .reserve(
            CaptureMode::CpuOffCpu,
            1,
            &cfg,
            HostTopology {
                cpus: 100,
                fd_limit: 1024,
                open_fds: 8,
                page_bytes: 4096,
                lock_bytes: 0,
            },
            MemoryUsage::default(),
        )
        .unwrap_err();
    assert_eq!(fd_err, NativeError::ResourceBudget);

    // Acceptance harness yields its own admission instead of reducing 8 KiB slot charge (`O52-1`).
    let admitted = evaluate_acceptance_admission(&cfg, true, 1, 4, 4096, usage, 100);
    assert!(matches!(
        admitted,
        AcceptanceAdmission::Admitted {
            slot_charge_bytes: CORRELATION_SLOT_BYTES,
            ..
        }
    ));
    let yielded = evaluate_acceptance_admission(
        &cfg,
        true,
        1,
        4,
        4096,
        MemoryUsage {
            helper_rss: 30 << 20,
            export_rss: 30 << 20,
        },
        100,
    );
    assert_eq!(
        yielded,
        AcceptanceAdmission::Yielded {
            reason: "resource_limit",
            slot_charge_bytes: CORRELATION_SLOT_BYTES,
        }
    );

    // Exact capture_charge matches rings*(ring+page) + overhead + helper_rss + export_rss (`O53-1`).
    let charge = capture_charge(false, 2, 4, &cfg, 4096, usage).unwrap();
    let expected = 2 * (cfg.ring_bytes + 4096)
        + (1 << 20)
        + 2 * (256 << 10)
        + usage.helper_rss
        + usage.export_rss;
    assert_eq!(charge, expected);
}

// obligation: C10-2
// obligation: D10.2-1
// obligation: R08-1
#[test]
fn privacy_canary_zero_leaked_comm_cmdline_env_path_or_stack_bytes() {
    const CANARY_COMM: &[u8] = b"CANARY_COMM_777";
    const CANARY_PATH: &[u8] = b"/srv/secret/CANARY_PATH_888/libsecret.so";
    const CANARY_ENV: &str = "CANARY_SECRET_ENV=999";

    // Verify field disposition table explicitly documents temporary-read vs never-read vs persisted.
    assert!(
        FIELD_DISPOSITIONS
            .iter()
            .any(|d| d.disposition == Disposition::TemporaryReadOnly)
    );
    assert!(
        FIELD_DISPOSITIONS
            .iter()
            .any(|d| d.disposition == Disposition::NeverRead && d.field.contains("cmdline"))
    );
    assert!(
        FIELD_DISPOSITIONS
            .iter()
            .any(|d| d.disposition == Disposition::PersistedOrTransmitted)
    );

    let domain = test_domain();
    let task = task_key(1001, 7);
    let build_id = "0123456789abcdef0123456789abcdef01234567";

    // 1. /proc/<pid>/stat with canary comm containing parens and spaces.
    let stat_line = format!(
        "1001 (CANARY_COMM_777 ) {CANARY_ENV}) S 1 1 1 0 -1 4194304 10 0 0 0 1 1 0 0 20 0 1 0 12345 10000 100"
    );
    let ticks = parse_proc_stat_starttime_ticks(stat_line.as_bytes(), 1001).unwrap();
    assert_eq!(ticks, 12345);

    // 2. PERF_RECORD_COMM carrying canary comm (non-exec): dropped silently, zero bytes exported.
    let mut comm_rec = vec![0u8; 48];
    comm_rec[0..4].copy_from_slice(&PERF_RECORD_COMM.to_le_bytes());
    comm_rec[4..6].copy_from_slice(&0u16.to_le_bytes());
    comm_rec[6..8].copy_from_slice(&48u16.to_le_bytes());
    comm_rec[16..16 + CANARY_COMM.len()].copy_from_slice(CANARY_COMM);
    let comm_out = decode_cpu_record(
        KernelRecordView::from_slice(&comm_rec),
        &task,
        &domain,
        SamplingMethod::SoftwareCpuClock,
        127,
        &[build_id.to_owned()],
    )
    .unwrap();
    assert!(comm_out.is_none());

    // With PERF_MISC_COMM_EXEC set, returns TargetIdentity without copying comm.
    comm_rec[4..6].copy_from_slice(&PERF_MISC_COMM_EXEC.to_le_bytes());
    assert_eq!(
        decode_cpu_record(
            KernelRecordView::from_slice(&comm_rec),
            &task,
            &domain,
            SamplingMethod::SoftwareCpuClock,
            127,
            &[build_id.to_owned()],
        )
        .unwrap_err(),
        NativeError::TargetIdentity
    );

    // 3. PERF_RECORD_MMAP2 carrying canary filename path + approved GNU build ID.
    let path_padded = ((CANARY_PATH.len() + 1) + 7) & !7;
    let total_len = 72 + path_padded + 24;
    let mut mmap_rec = vec![0u8; total_len];
    mmap_rec[0..4].copy_from_slice(&PERF_RECORD_MMAP2.to_le_bytes());
    mmap_rec[4..6].copy_from_slice(&(PERF_MISC_USER | PERF_MISC_MMAP_BUILD_ID).to_le_bytes());
    mmap_rec[6..8].copy_from_slice(&(total_len as u16).to_le_bytes());
    mmap_rec[8..12].copy_from_slice(&task.tgid.to_le_bytes());
    mmap_rec[12..16].copy_from_slice(&task.tid.to_le_bytes());
    mmap_rec[16..24].copy_from_slice(&0x400000u64.to_le_bytes()); // addr
    mmap_rec[24..32].copy_from_slice(&0x2000u64.to_le_bytes()); // len
    mmap_rec[32..40].copy_from_slice(&0x200u64.to_le_bytes()); // pgoff
    mmap_rec[40] = 20; // build_id_size
    let bid_raw = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67,
    ];
    mmap_rec[44..64].copy_from_slice(&bid_raw);
    mmap_rec[64..68].copy_from_slice(&4u32.to_le_bytes()); // PROT_EXEC
    mmap_rec[72..72 + CANARY_PATH.len()].copy_from_slice(CANARY_PATH);
    let trailer = total_len - 24;
    mmap_rec[trailer..trailer + 4].copy_from_slice(&task.tgid.to_le_bytes());
    mmap_rec[trailer + 4..trailer + 8].copy_from_slice(&task.tid.to_le_bytes());
    mmap_rec[trailer + 8..trailer + 16].copy_from_slice(&1_000_000u64.to_le_bytes()); // time
    mmap_rec[trailer + 16..trailer + 20].copy_from_slice(&0u32.to_le_bytes()); // cpu

    let mut mmap_ev = decode_cpu_record(
        KernelRecordView::from_slice(&mmap_rec),
        &task,
        &domain,
        SamplingMethod::SoftwareCpuClock,
        127,
        &[build_id.to_owned()],
    )
    .unwrap()
    .expect("exec mmap2 emits mapping update");
    mmap_ev.sequence = 1;
    mmap_ev.validate().unwrap();
    let mmap_json = serde_json::to_string(&mmap_ev).unwrap();
    assert!(!mmap_json.contains("CANARY_PATH_888"));
    assert!(!mmap_json.contains("libsecret.so"));
    assert!(mmap_json.contains(build_id));

    // 4. sched_switch carrying canary prev_comm & next_comm in raw tracepoint payload.
    let layout = parse_trace_format(
        SchedulerKind::SchedSwitch,
        PinnedKernel::Linux6_6,
        sched_switch_format_61(),
    )
    .unwrap();
    let mut sw_rec = vec![0u8; 44 + 64]; // count=0 callchain, 64B raw payload
    let sw_len = sw_rec.len() as u16;
    sw_rec[0..4].copy_from_slice(&PERF_RECORD_SAMPLE.to_le_bytes());
    sw_rec[6..8].copy_from_slice(&sw_len.to_le_bytes());
    sw_rec[16..24].copy_from_slice(&2_000_000u64.to_le_bytes()); // time
    sw_rec[24..28].copy_from_slice(&0u32.to_le_bytes()); // cpu
    sw_rec[32..40].copy_from_slice(&0u64.to_le_bytes()); // nr=0
    sw_rec[40..44].copy_from_slice(&64u32.to_le_bytes()); // raw_size=64
    let raw = 44;
    sw_rec[raw + 8..raw + 8 + CANARY_COMM.len()].copy_from_slice(CANARY_COMM); // prev_comm
    sw_rec[raw + 24..raw + 28].copy_from_slice(&task.tid.to_le_bytes()); // prev_pid
    sw_rec[raw + 32..raw + 40].copy_from_slice(&TASK_INTERRUPTIBLE.to_le_bytes()); // prev_state
    sw_rec[raw + 40..raw + 40 + CANARY_COMM.len()].copy_from_slice(CANARY_COMM); // next_comm
    sw_rec[raw + 56..raw + 60].copy_from_slice(&9999u32.to_le_bytes()); // foreign next_pid

    let mut sw_ev = decode_scheduler_record(
        KernelRecordView::from_slice(&sw_rec),
        &layout,
        &domain,
        std::slice::from_ref(&task),
    )
    .unwrap()
    .expect("authorized prev emits switch");
    sw_ev.sequence = 2;
    sw_ev.validate().unwrap();
    let sw_json = serde_json::to_string(&sw_ev).unwrap();
    assert!(!sw_json.contains("CANARY_COMM_777"));
    assert!(!sw_json.contains("CANARY"));

    // 5. Foreign-only sched_switch is filtered out BEFORE buffering (`O39-1`).
    sw_rec[raw + 24..raw + 28].copy_from_slice(&8888u32.to_le_bytes());
    let foreign_out = decode_scheduler_record(
        KernelRecordView::from_slice(&sw_rec),
        &layout,
        &domain,
        std::slice::from_ref(&task),
    )
    .unwrap();
    assert!(foreign_out.is_none());

    // 6. Exported C04 ProfileChunk + WireBatch JSON contains ZERO canary bytes.
    let req = ExportRequest {
        profile_id: "00000000000000000000000000000010".parse().unwrap(),
        process_id: "00000000000000000000000000000011".parse().unwrap(),
        host_id: "00000000000000000000000000000012".parse().unwrap(),
        boot_id: "00000000000000000000000000000013".parse().unwrap(),
        build_id: "00000000000000000000000000000014".parse().unwrap(),
        policy_revision: 1,
        start_ns: 1_000_000,
        end_ns: 3_000_000,
        clock: ClockStamp {
            wall_ns: 1_700_000_000_000_000_000,
            mono_ns: 3_000_000,
            domain: WireClockDomain::BootMonotonic {
                host: "00000000000000000000000000000012".parse().unwrap(),
                boot: "00000000000000000000000000000013".parse().unwrap(),
            },
            uncertainty_ns: 0,
        },
        domain: domain.clone(),
        capabilities: NativeCapabilities::unsupported_platform("linux", "x86_64"),
        capability_ids: [
            "00000000000000000000000000000021".parse().unwrap(),
            "00000000000000000000000000000022".parse().unwrap(),
            "00000000000000000000000000000023".parse().unwrap(),
        ],
        complete: true,
        truncated: false,
    };
    let cpu_ev = SanitizedEvent {
        time_ns: 1_500_000,
        cpu: 0,
        sequence: 3,
        domain: domain.clone(),
        task: Some(task.clone()),
        payload: SanitizedPayload::CpuSample(CpuSample {
            ip: 0x400010,
            callchain: vec![CallchainEntry::from_ip(0x400010)],
            method: SamplingMethod::SoftwareCpuClock,
            unit: Unit::CpuClockNanoseconds,
            requested_hz: 99,
            period: 10_101_010,
            truncated: None,
            throttle: None,
        }),
    };
    let (chunk, caps) = assemble_wire_profile(
        &req,
        &[mmap_ev, sw_ev, cpu_ev],
        &[],
        &BTreeMap::new(),
        9_000_000,
    )
    .unwrap();
    let chunks = split_profile_chunk(&chunk).unwrap();
    assert_eq!(chunks.len(), 1);
    let batch = build_profile_wire_batch(
        "00000000000000000000000000000001".parse().unwrap(),
        "00000000000000000000000000000002".parse().unwrap(),
        "00000000000000000000000000000003".parse().unwrap(),
        "00000000000000000000000000000004".parse().unwrap(),
        1,
        RouteSlot::new(0).unwrap(),
        1_000_000,
        WireResource {
            service_id: "00000000000000000000000000000005".parse().unwrap(),
            environment_id: "00000000000000000000000000000006".parse().unwrap(),
            build_id: "00000000000000000000000000000014".parse().unwrap(),
            instance_pseudonym: "host-pseudo".to_owned(),
            labels: Labels::new(Vec::new()).unwrap(),
        },
        chunks[0].clone(),
        caps,
        &req.capability_ids,
        "00000000000000000000000000000030".parse().unwrap(),
        None,
    )
    .unwrap();
    let canonical = String::from_utf8(batch.encode_canonical_json().unwrap()).unwrap();
    assert!(!canonical.contains("CANARY"));
    assert!(!canonical.contains("libsecret"));
}

// obligation: C10-2
#[test]
fn pinned_kernel_tables_for_linux_61_and_66_and_unknown_for_unpinned() {
    assert_eq!(
        PinnedKernel::from_osrelease("6.1.0-54-amd64\n"),
        PinnedKernel::Linux6_1
    );
    assert_eq!(
        PinnedKernel::from_osrelease("6.6.162\n"),
        PinnedKernel::Linux6_6
    );
    assert_eq!(
        PinnedKernel::from_osrelease("6.12.118+deb13-amd64"),
        PinnedKernel::Unsupported
    );
    assert_eq!(
        PinnedKernel::from_osrelease("5.15.0"),
        PinnedKernel::Unsupported
    );

    for k in [PinnedKernel::Linux6_1, PinnedKernel::Linux6_6] {
        let p = classify_prev_state(k, TASK_REPORT_PREEMPTED);
        assert!(p.preempted && p.runnable && !p.unknown);

        let r = classify_prev_state(k, TASK_RUNNING);
        assert!(!r.preempted && r.runnable && !r.unknown);

        let b1 = classify_prev_state(k, TASK_INTERRUPTIBLE);
        assert!(!b1.preempted && !b1.runnable && !b1.unknown);

        let b2 = classify_prev_state(k, TASK_UNINTERRUPTIBLE);
        assert!(!b2.preempted && !b2.runnable && !b2.unknown);

        // Out-of-mask bits or preempted combined with lower bits -> unknown.
        assert!(classify_prev_state(k, 0x0200).unknown);
        assert!(classify_prev_state(k, TASK_REPORT_PREEMPTED | TASK_INTERRUPTIBLE).unknown);
    }

    // Unpinned kernels MUST report unknown for every state.
    assert!(classify_prev_state(PinnedKernel::Unsupported, TASK_RUNNING).unknown);
    assert!(classify_prev_state(PinnedKernel::Unsupported, TASK_INTERRUPTIBLE).unknown);
    assert!(classify_prev_state(PinnedKernel::Unsupported, TASK_REPORT_PREEMPTED).unknown);

    // Tracefs format parser accepts valid 6.1/6.6 formats and rejects corrupted offsets.
    let sw = parse_trace_format(
        SchedulerKind::SchedSwitch,
        PinnedKernel::Linux6_1,
        sched_switch_format_61(),
    )
    .unwrap();
    assert_eq!(sw.event_id, 319);
    assert_eq!(sw.prev_pid.offset, 24);
    assert_eq!(sw.prev_state.offset, 32);
    assert_eq!(sw.next_pid.offset, 56);

    let wu = parse_trace_format(
        SchedulerKind::SchedWakeup,
        PinnedKernel::Linux6_6,
        sched_wakeup_format_66(),
    )
    .unwrap();
    assert_eq!(wu.event_id, 330);
    assert_eq!(wu.wakeup_pid.offset, 24);
    assert_eq!(wu.target_cpu.offset, 32);

    let bad_offset =
        String::from_utf8_lossy(sched_switch_format_61()).replace("offset:56", "offset:60");
    assert!(
        parse_trace_format(
            SchedulerKind::SchedSwitch,
            PinnedKernel::Linux6_1,
            bad_offset.as_bytes()
        )
        .is_err()
    );
}

// obligation: C10-3
// obligation: O38-1
#[test]
fn correlator_evidence_complete_intervals_per_task_vs_domain_corrections() {
    let cfg = CaptureConfig::default_for(1);
    let domain = test_domain();
    let t1 = task_key(101, 1);
    let t2 = task_key(102, 1);

    let mut corr = Correlator::new(cfg);
    corr.configure(domain.clone(), &[0, 1], 4 << 20).unwrap();

    // t1 switches out blocked at 10ms, woken at 30ms, switches in at 45ms.
    // t2 switches in at 20ms WITHOUT any retained switch-out (`O38-1`): MUST produce a per-task
    // correction for t2 ONLY while keeping t1's retained wait completely intact!
    let evs = vec![
        SanitizedEvent {
            time_ns: 10_000_000,
            cpu: 0,
            sequence: 1,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
                previous: Some(t1.clone()),
                next: None,
                previous_state: TASK_INTERRUPTIBLE,
                previous_state_unknown: false,
                preempted: false,
                switch_out_callchain: vec![CallchainEntry::from_ip(0x401000)],
                missing_callchain: None,
            }),
        },
        SanitizedEvent {
            time_ns: 20_000_000,
            cpu: 1,
            sequence: 2,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
                previous: None,
                next: Some(t2.clone()),
                previous_state: 0,
                previous_state_unknown: false,
                preempted: false,
                switch_out_callchain: Vec::new(),
                missing_callchain: None,
            }),
        },
        SanitizedEvent {
            time_ns: 30_000_000,
            cpu: 1,
            sequence: 3,
            domain: domain.clone(),
            task: Some(t1.clone()),
            payload: SanitizedPayload::SchedulerWakeup(SchedulerWakeup {
                target: t1.clone(),
                target_cpu: 0,
            }),
        },
        SanitizedEvent {
            time_ns: 35_000_000,
            cpu: 1,
            sequence: 4,
            domain: domain.clone(),
            task: Some(t2.clone()),
            payload: SanitizedPayload::CpuSample(CpuSample {
                ip: 0x402000,
                callchain: vec![CallchainEntry::from_ip(0x402000)],
                method: SamplingMethod::SoftwareCpuClock,
                unit: Unit::CpuClockNanoseconds,
                requested_hz: 99,
                period: 10_101_010,
                truncated: None,
                throttle: None,
            }),
        },
        SanitizedEvent {
            time_ns: 45_000_000,
            cpu: 0,
            sequence: 5,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
                previous: None,
                next: Some(t1.clone()),
                previous_state: 0,
                previous_state_unknown: false,
                preempted: false,
                switch_out_callchain: Vec::new(),
                missing_callchain: None,
            }),
        },
    ];

    for ev in evs {
        let (corrs, res) = corr.consume(ev);
        assert!(corrs.is_empty());
        res.unwrap();
    }

    // Without progress proofs on ALL CPUs, advance drains nothing.
    corr.report_progress(0, 200_000_000).unwrap();
    assert!(corr.advance(100_000_000).unwrap().is_empty());

    // Once CPU 1 also proves progress through 200ms, safe = 200ms - 100ms = 100ms.
    corr.report_progress(1, 200_000_000).unwrap();
    let intervals = corr.advance(100_000_000).unwrap();
    for iv in &intervals {
        iv.validate().unwrap();
    }

    // Must contain:
    // 1. Per-task correction ONLY for t2 [0, 20ms) (`O38-1`)
    let t2_corr: Vec<&Interval> = intervals
        .iter()
        .filter(|iv| iv.correction && iv.task.as_ref() == Some(&t2))
        .collect();
    assert_eq!(t2_corr.len(), 1);
    assert_eq!(t2_corr[0].start_ns, 0);
    assert_eq!(t2_corr[0].end_ns, 20_000_000);

    // 2. t1's blocked (10ms..30ms = 20ms) and runnable_delay (30ms..45ms = 15ms) intact!
    let agg = aggregate_with_corrections(&intervals).unwrap();
    assert_eq!(agg.blocked_ns, 20_000_000);
    assert_eq!(agg.runnable_delay_ns, 15_000_000);
    assert_eq!(agg.sampled_on_cpu_samples, 1);
    assert_eq!(agg.correction_count, 1);
    // Correction was NEVER summed into blocked/runnable/unknown measured time!
    assert_eq!(agg.unknown_split_ns, 0);

    // Now inject explicit loss evidence -> invalidates the WHOLE domain (`task == None`).
    let loss_ev = SanitizedEvent {
        time_ns: 120_000_000,
        cpu: 0,
        sequence: 6,
        domain: domain.clone(),
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 3,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    let (_, res) = corr.consume(loss_ev);
    res.unwrap();
    corr.report_progress(0, 250_000_000).unwrap();
    corr.report_progress(1, 250_000_000).unwrap();
    let loss_out = corr.finalize(250_000_000).unwrap();
    assert_eq!(loss_out.len(), 1);
    assert!(loss_out[0].correction);
    assert!(loss_out[0].task.is_none()); // Domain-wide!
    assert_eq!(loss_out[0].reason, Some(Reason::RecordsLost));

    // Combining prior intervals with the domain-wide correction [0, 120ms) invalidates t1's
    // overlapping scheduler intervals into unknown_split_ns without summing the 120ms correction!
    let mut combined = intervals;
    combined.extend(loss_out);
    let after = aggregate_with_corrections(&combined).unwrap();
    assert_eq!(after.blocked_ns, 0);
    assert_eq!(after.runnable_delay_ns, 0);
    assert_eq!(after.unknown_split_ns, 35_000_000); // exact sum of invalidated 20ms + 15ms
    assert_eq!(after.sampled_on_cpu_samples, 1); // CPU observations remain independent
}

// obligation: O39-1
// obligation: O80-1
#[test]
fn duplicate_validation_guards_and_timing_constant_ordering_pinned() {
    // 1. Timing constants and exact ordering invariants (`O39-1`, `O80-1`).
    assert_eq!(SCHEDULER_IDENTITY_RECHECK_NS, 10_000_000);
    assert_eq!(CPU_IDENTITY_RECHECK_NS, 100_000_000);
    assert_eq!(SCHEDULER_PROGRESS_INTERVAL_NS, 10_000_000);
    assert_eq!(REORDER_WINDOW_NS, 100_000_000);
    assert!(timing_constants_ordered());
    const { assert!(SCHEDULER_IDENTITY_RECHECK_NS < CPU_IDENTITY_RECHECK_NS) };
    const { assert!(SCHEDULER_PROGRESS_INTERVAL_NS < REORDER_WINDOW_NS) };

    // 2. IdentityRecheckCadence exact boundary tests (`O39-1`, `O80-1`).
    let mut cad = IdentityRecheckCadence::new();
    assert!(cad.needs_scheduler_recheck(0));
    assert!(cad.needs_cpu_recheck(0));
    cad.record_recheck_success(1_000_000_000);
    assert_eq!(cad.proven_through_ns(), 1_000_000_000);
    // 1 ns before 10 ms -> no recheck; at exactly 10 ms -> scheduler recheck required.
    assert!(!cad.needs_scheduler_recheck(1_000_000_000 + SCHEDULER_IDENTITY_RECHECK_NS - 1));
    assert!(cad.needs_scheduler_recheck(1_000_000_000 + SCHEDULER_IDENTITY_RECHECK_NS));
    // 1 ns before 100 ms -> no CPU recheck; at exactly 100 ms -> CPU recheck required.
    assert!(!cad.needs_cpu_recheck(1_000_000_000 + CPU_IDENTITY_RECHECK_NS - 1));
    assert!(cad.needs_cpu_recheck(1_000_000_000 + CPU_IDENTITY_RECHECK_NS));

    // 3. Direct tests for duplicate validation guards (`O80-1`):
    //    - same_file / same_metadata / same_process TOCTOU guards
    assert!(same_file((1, 2), (1, 2)));
    assert!(!same_file((1, 2), (1, 3)));
    assert!(!same_file((1, 2), (2, 2)));
    assert!(same_metadata(b"0::/a", b"0::/a"));
    assert!(!same_metadata(b"0::/a", b"0::/b"));
    let t = Target {
        cgroup_id: 7,
        pid_namespace: 4026531836,
        tgid: 42,
        process_start_ns: 900,
        allowed_build_ids: vec!["abcd".to_owned()],
    };
    let mut t_diff = t.clone();
    t_diff.process_start_ns = 901;
    assert!(same_process(&t, &t));
    assert!(!same_process(&t, &t_diff));

    //    - nspid_proves guard
    assert!(nspid_proves(&[42], 42, 100, 100));
    assert!(!nspid_proves(&[42], 42, 100, 200));
    assert!(nspid_proves(&[42, 1], 42, 100, 200));
    assert!(!nspid_proves(&[42, 1], 42, 100, 100));
    assert!(!nspid_proves(&[43], 42, 100, 100));
    assert!(!nspid_proves(&[], 42, 100, 100));

    //    - Target + CaptureConfig + Interval duplicate boundary checks
    assert!(validate_targets(&[]).is_err());
    assert!(validate_targets(&vec![t.clone(); 65]).is_err());
    let mut bad_cfg = CaptureConfig::default_for(1);
    bad_cfg.ring_bytes = 6000; // non-power-of-two
    assert_eq!(bad_cfg.validate(), Err(NativeError::Invalid));
    bad_cfg.ring_bytes = 256 << 10;
    bad_cfg.max_memory = MAX_MEMORY_BYTES + 1;
    assert_eq!(bad_cfg.validate(), Err(NativeError::ResourceBudget));

    //    - Correlator::consume independently rejects cross-domain, unknown CPU, and late events
    //      while returning a domain-wide correction.
    let mut corr = Correlator::new(CaptureConfig::default_for(1));
    corr.configure(test_domain(), &[0], 1 << 20).unwrap();
    let cross_domain_ev = SanitizedEvent {
        time_ns: 50_000_000,
        cpu: 0,
        sequence: 1,
        domain: NativeClockDomain {
            host_id: "host-0001".to_owned(),
            boot_id: "boot-OTHER".to_owned(),
        },
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 1,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    let (corrs, err) = corr.consume(cross_domain_ev);
    assert_eq!(err, Err(NativeError::CorrelationClock));
    assert_eq!(corrs.len(), 1);
    assert!(corrs[0].correction && corrs[0].reason == Some(Reason::ClockUncertain));

    let unknown_cpu_ev = SanitizedEvent {
        time_ns: 60_000_000,
        cpu: 9,
        sequence: 2,
        domain: test_domain(),
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 1,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    let (corrs2, err2) = corr.consume(unknown_cpu_ev);
    assert_eq!(err2, Err(NativeError::Invalid));
    assert_eq!(corrs2.len(), 1);
    assert!(corrs2[0].correction);

    //    - Measure::checked_add refuses mixing incompatible units
    let m1 = Measure::new(Unit::Nanoseconds, 10);
    let m2 = Measure::new(Unit::NativeSamples, 1);
    assert!(m1.checked_add(m2).is_err());
    assert_eq!(
        m1.checked_add(Measure::new(Unit::Nanoseconds, 5))
            .unwrap()
            .value,
        15
    );
    assert!(parse_online_cpus_list("0-3,8").unwrap() == vec![0, 1, 2, 3, 8]);
    assert!(parse_online_cpus_list("3-1").is_err());
}

// obligation: O6-5
// pending Task 6.5: O79-1
// obligation: D10.2-1
// obligation: D10.3-1
// obligation: R09-1
#[test]
fn capability_records_paranoid_level3_browser_flag_and_runtime_supplements() {
    // 1. Permission failure classification (`D10.2-1`): tracefs EACCES != ENOENT.
    assert_eq!(
        classify_tracefs_failure(true),
        (
            CapabilityStatus::Denied,
            Reason::PermissionDenied,
            PermissionFailureReason::TracefsDacDenied
        )
    );
    assert_eq!(
        classify_tracefs_failure(false),
        (
            CapabilityStatus::Unsupported,
            Reason::TracefsUnavailable,
            PermissionFailureReason::TracefsAbsent
        )
    );
    assert_eq!(
        classify_perf_errno(1), // EPERM
        (CapabilityStatus::Denied, Reason::PermissionDenied)
    );
    assert_eq!(
        classify_perf_errno(38), // ENOSYS
        (CapabilityStatus::Unsupported, Reason::EventUnavailable)
    );

    // 2. perf_event_paranoid level 3 enforcement probe (`O79-1`):
    //    Unenforced -> `not_exercised`, NEVER `passed`!
    let lvl1 = probe_paranoid_level3(Some(1), Some(false));
    assert_eq!(lvl1.as_outcome_str(), "not_exercised");
    assert!(!lvl1.is_enforced());

    let lvl3_unenforced = probe_paranoid_level3(Some(3), Some(false));
    assert_eq!(lvl3_unenforced.as_outcome_str(), "not_exercised");

    let lvl3_enforced = probe_paranoid_level3(Some(3), Some(true));
    assert_eq!(lvl3_enforced.as_outcome_str(), "enforced");
    assert!(lvl3_enforced.is_enforced());

    let unreadable = probe_paranoid_level3(None, None);
    assert_eq!(unreadable.as_outcome_str(), "not_exercised");

    // 3. Browser profiling is deployment-flag-only and has NO signed-policy flag (`O6-5`).
    let signed_policy_with_browser_flag = r#"{
        "installation": "inst-1",
        "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "uid": 1000,
        "revision": 1,
        "allowlist": [],
        "browser_profiling": true
    }"#;
    assert!(serde_json::from_str::<OperatorPolicy>(signed_policy_with_browser_flag).is_err());

    let build_id: Id = "00000000000000000000000000000099".parse().unwrap();
    let disabled_browser = SupplementCapability::browser(
        BrowserProfilingDeploymentConfig { enabled: false },
        "130",
        "linux",
        "x86_64",
        build_id,
        SupplementKind::SampledCpu,
        true,
    );
    assert_eq!(disabled_browser.status, CapabilityStatus::Denied);
    assert_eq!(
        disabled_browser.reason_code,
        "browser_deployment_flag_disabled"
    );
    assert!(!disabled_browser.sampled_cpu_available);
    assert!(!disabled_browser.satisfies_native_gate);

    // 4. Runtime & browser supplements (`D10.3-1`, `R09-1`):
    //    - Python, Node, and explicitly tested Bun path
    //    - Never satisfy native gate
    //    - Unsupported Bun sampling -> CapabilityStatus::Unsupported + first-class reason (NOT zero activity)
    //    - Timing spans & long tasks NEVER equate to sampled CPU.
    let py = SupplementCapability::python("3.12", "linux", "x86_64", build_id, true, None);
    let node = SupplementCapability::node("22.10", "linux", "x86_64", build_id, true, None);
    let bun_unsupported =
        SupplementCapability::bun("1.1", "linux", "x86_64", build_id, false, None);
    let browser_long_tasks = SupplementCapability::browser(
        BrowserProfilingDeploymentConfig { enabled: true },
        "130",
        "linux",
        "x86_64",
        build_id,
        SupplementKind::LongTasks,
        true,
    );
    let browser_timing = SupplementCapability::browser(
        BrowserProfilingDeploymentConfig { enabled: true },
        "130",
        "linux",
        "x86_64",
        build_id,
        SupplementKind::TimingSpans,
        true,
    );

    assert!(!py.satisfies_native_gate && py.sampled_cpu_available);
    assert!(!node.satisfies_native_gate && node.sampled_cpu_available);
    assert!(!bun_unsupported.satisfies_native_gate);
    assert_eq!(bun_unsupported.status, CapabilityStatus::Unsupported);
    assert_eq!(bun_unsupported.reason_code, "bun_sampling_unsupported");
    assert!(!bun_unsupported.sampled_cpu_available);

    assert!(!browser_long_tasks.sampled_cpu_available);
    assert_eq!(browser_long_tasks.reason_code, "not_sampled_cpu");
    assert!(!browser_timing.sampled_cpu_available);
    assert_eq!(browser_timing.reason_code, "not_sampled_cpu");

    // Validation refuses any supplement claiming satisfies_native_gate == true or TimingSpans with sampled_cpu_available == true.
    let mut forged = browser_timing.clone();
    forged.sampled_cpu_available = true;
    assert!(forged.validate().is_err());
    let mut forged_gate = py.clone();
    forged_gate.satisfies_native_gate = true;
    assert!(forged_gate.validate().is_err());

    // Coverage invariant validation.
    assert!(Coverage::unmeasured().validate().is_ok());
    assert!(Coverage::measured(5, 10, vec![]).validate().is_ok());
    assert!(Coverage::measured(11, 10, vec![]).validate().is_err());
    assert!(
        Coverage::measured(5, 10, vec![Reason::CoverageUnmeasured])
            .validate()
            .is_err()
    );
}

// obligation: C10-2
#[test]
fn elf64_build_id_symtab_and_mmap2_epoch_reconciliation() {
    let bid_bytes = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
    let bid_hex = "deadbeef01020304";
    let elf = build_synthetic_elf64(&bid_bytes, "hot_worker_loop", 0x400040, 0x30);

    assert_eq!(read_elf_build_id(&elf).unwrap(), bid_hex);
    let info = read_elf_symbols(&elf, 1 << 20, 1024).unwrap();
    assert_eq!(info.build_id, bid_hex);
    // File offset = load.offset(0x200) + (0x400040 - 0x400000) = 0x240, end = 0x270.
    assert_eq!(info.lookup(0x240), Some("hot_worker_loop"));
    assert_eq!(info.lookup(0x26f), Some("hot_worker_loop"));
    assert_eq!(info.lookup(0x270), None);
    assert_eq!(info.lookup(0x23f), None);

    // Sideband reconciliation via MappingEpochs.
    let domain = test_domain();
    let proc_key = ProcessKey {
        boot_id: "boot-0001".to_owned(),
        pid_namespace: 4026531836,
        tgid: 1000,
        process_start_ns: 5_000_000_000,
        generation: 1,
    };
    let events = vec![
        // Initial snapshot group [since=100, at=200]
        SanitizedEvent {
            time_ns: 200,
            cpu: 0,
            sequence: 1,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::MappingUpdate(MappingUpdate {
                process: proc_key.clone(),
                start: 0x10000,
                end: 0x10200,
                file_offset: 0x200,
                build_id: Some(bid_hex.to_owned()),
                reason: None,
                snapshot: true,
                since_ns: 100,
                confirm: false,
            }),
        },
        SanitizedEvent {
            time_ns: 200,
            cpu: 0,
            sequence: 2,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::MappingUpdate(MappingUpdate {
                process: proc_key.clone(),
                start: 0,
                end: 0,
                file_offset: 0,
                build_id: None,
                reason: None,
                snapshot: true,
                since_ns: 100,
                confirm: true,
            }),
        },
        // Confirming closing group at 500
        SanitizedEvent {
            time_ns: 500,
            cpu: 0,
            sequence: 3,
            domain: domain.clone(),
            task: None,
            payload: SanitizedPayload::MappingUpdate(MappingUpdate {
                process: proc_key.clone(),
                start: 0,
                end: 0,
                file_offset: 0,
                build_id: None,
                reason: None,
                snapshot: true,
                since_ns: 450,
                confirm: true,
            }),
        },
    ];
    let epochs = MappingEpochs::from_events(&events).unwrap();
    let mut syms = BTreeMap::new();
    syms.insert(bid_hex.to_owned(), info);

    // At t=300 (inside confirmed [200, 500)), IP 0x10048 -> file offset 0x248 -> hot_worker_loop.
    let resolved = epochs.resolve_ip(&proc_key, 300, 0x10048, &syms);
    assert_eq!(resolved.symbol, "hot_worker_loop");
    assert_eq!(resolved.relative_code_offset, 0x248);
    assert_eq!(
        resolved.module.as_ref().map(|m| m.id.as_str()),
        Some(module_identity(bid_hex).as_str())
    );
    assert_eq!(resolved.reason, None);

    // After closing group (t=600) is unconfirmed -> GenerationChanged.
    let unconfirmed = epochs.resolve_ip(&proc_key, 600, 0x10048, &syms);
    assert_eq!(unconfirmed.reason, Some(FrameReason::GenerationChanged));

    // diff_entries detects unannounced unmap.
    let entries_at_300 = epochs.entries_at(&proc_key, 300).unwrap();
    let diff = diff_entries(proc_key, &entries_at_300, &[], 450);
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].reason, Some(FrameReason::FrameUnresolved));
}

// obligation: C10-2
// obligation: O39-1
#[test]
fn operator_policy_authorization_binding_and_signature_verification() {
    let key = [0x42u8; 32];
    let key_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);
    let target = Target {
        cgroup_id: 12345,
        pid_namespace: 4026531836,
        tgid: 500,
        process_start_ns: 1_000_000_000,
        allowed_build_ids: vec!["deadbeef".to_owned()],
    };
    let policy = OperatorPolicy {
        installation: "inst-alpha".to_owned(),
        public_key: key_b64,
        uid: 1000,
        revision: 7,
        allowlist: vec![target.clone()],
    };
    let cfg = CaptureConfig::default_for(7);
    let mut auth = StartAuthorization {
        installation: "inst-alpha".to_owned(),
        uid: 1000,
        revision: 7,
        expires: 2_000,
        targets: vec![target.clone()],
        config: cfg,
        mode: CaptureMode::CpuOffCpu,
        signature: String::new(),
    };
    auth.sign_hmac_sha256(&key).unwrap();
    let req = CaptureRequest {
        authorization: auth,
        targets: vec![target],
        config: cfg,
        mode: CaptureMode::CpuOffCpu,
    };
    let peer = PeerCredential {
        uid: 1000,
        gid: 1000,
        pid: 999,
    };

    let authorized = authorize_local(peer, &req, &policy, 1_500).unwrap();
    assert_eq!(authorized.mode(), CaptureMode::CpuOffCpu);
    assert_eq!(authorized.targets().len(), 1);

    // Wrong peer UID -> denied
    assert_eq!(
        authorize_local(
            PeerCredential {
                uid: 1001,
                gid: 1001,
                pid: 999
            },
            &req,
            &policy,
            1_500
        ),
        Err(NativeError::AuthorizationDenied)
    );
    // Expired -> denied
    assert_eq!(
        authorize_local(peer, &req, &policy, 2_000),
        Err(NativeError::AuthorizationDenied)
    );
    // Tampered mode -> denied
    let mut tampered = req.clone();
    tampered.mode = CaptureMode::Cpu;
    assert_eq!(
        authorize_local(peer, &tampered, &policy, 1_500),
        Err(NativeError::AuthorizationDenied)
    );
}

// obligation: C10-3
// obligation: O38-1
// obligation: O80-1
#[test]
fn sp_sim_deterministic_out_of_order_replay_through_reorder_and_correlator() {
    fn run_once(seed_val: u64) -> Vec<Interval> {
        let clock = SimClock::new(DEFAULT_WALL_BASE);
        let mut rng = SimRng::new(Seed(seed_val));
        let domain = test_domain();
        let cfg = CaptureConfig::default_for(1);
        let t1 = task_key(201, 1);
        let t2 = task_key(202, 1);

        let mut reorder = ReorderBuffer::new(256, REORDER_WINDOW_NS).unwrap();
        let mut corr = Correlator::new(cfg);
        corr.configure(domain.clone(), &[0, 1], 4 << 20).unwrap();

        let mut raw_events = Vec::new();
        let mut seq = 0u64;
        for round in 0..5u64 {
            let base = clock.now_mono().as_nanos() + 10_000_000 + round * 50_000_000;
            let task = if round % 2 == 0 { &t1 } else { &t2 };
            let cpu = (rng.next_u64() % 2) as u32;
            seq += 1;
            raw_events.push(SanitizedEvent {
                time_ns: base,
                cpu,
                sequence: seq,
                domain: domain.clone(),
                task: None,
                payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
                    previous: Some(task.clone()),
                    next: None,
                    previous_state: TASK_INTERRUPTIBLE,
                    previous_state_unknown: false,
                    preempted: false,
                    switch_out_callchain: vec![CallchainEntry::from_ip(0x400500)],
                    missing_callchain: None,
                }),
            });
            seq += 1;
            raw_events.push(SanitizedEvent {
                time_ns: base + 10_000_000,
                cpu: 1 - cpu,
                sequence: seq,
                domain: domain.clone(),
                task: Some(task.clone()),
                payload: SanitizedPayload::SchedulerWakeup(SchedulerWakeup {
                    target: task.clone(),
                    target_cpu: cpu,
                }),
            });
            seq += 1;
            raw_events.push(SanitizedEvent {
                time_ns: base + 15_000_000,
                cpu,
                sequence: seq,
                domain: domain.clone(),
                task: None,
                payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
                    previous: None,
                    next: Some(task.clone()),
                    previous_state: 0,
                    previous_state_unknown: false,
                    preempted: false,
                    switch_out_callchain: Vec::new(),
                    missing_callchain: None,
                }),
            });
        }

        // Deterministic Fisher-Yates shuffle to simulate cross-CPU ring reordering.
        for i in (1..raw_events.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            raw_events.swap(i, j);
        }
        for ev in raw_events {
            reorder.push(ev).unwrap();
        }
        let ordered = reorder.drain_final(500_000_000).unwrap();
        for ev in ordered {
            let (corrs, res) = corr.consume(ev);
            assert!(corrs.is_empty());
            res.unwrap();
        }
        corr.report_progress(0, 500_000_000).unwrap();
        corr.report_progress(1, 500_000_000).unwrap();
        corr.finalize(500_000_000).unwrap()
    }

    let first = run_once(0x5011_D005);
    let second = run_once(0x5011_D005);
    assert_eq!(first, second);
    let agg = aggregate_with_corrections(&first).unwrap();
    assert_eq!(agg.blocked_ns, 5 * 10_000_000);
    assert_eq!(agg.runnable_delay_ns, 5 * 5_000_000);
}

// obligation: C10-3
// obligation: O38-1
// obligation: O80-1
#[test]
fn correlator_edge_cases_censor_topology_failure_revoke_preempt_and_straddle() {
    let cfg = CaptureConfig::default_for(1);
    let domain = test_domain();
    let t1 = task_key(301, 1);
    let t2 = task_key(302, 1);

    // 1. Preempted switch -> RunnableDelay directly; blocked without wakeup -> UnknownSplit;
    //    still-open woken wait at Finalize -> Censored (never manufactured blocked time!).
    let mut corr = Correlator::new(cfg);
    corr.configure(domain.clone(), &[0, 1], 4 << 20).unwrap();

    // t1 preempted at 10ms, switched in at 18ms -> 8ms RunnableDelay
    let (_, r) = corr.consume(SanitizedEvent {
        time_ns: 10_000_000,
        cpu: 0,
        sequence: 1,
        domain: domain.clone(),
        task: None,
        payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
            previous: Some(t1.clone()),
            next: None,
            previous_state: TASK_REPORT_PREEMPTED,
            previous_state_unknown: false,
            preempted: true,
            switch_out_callchain: vec![CallchainEntry::from_ip(0x401100)],
            missing_callchain: None,
        }),
    });
    r.unwrap();
    let (_, r) = corr.consume(SanitizedEvent {
        time_ns: 18_000_000,
        cpu: 0,
        sequence: 2,
        domain: domain.clone(),
        task: None,
        payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
            previous: None,
            next: Some(t1.clone()),
            previous_state: 0,
            previous_state_unknown: false,
            preempted: false,
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
        }),
    });
    r.unwrap();

    // t2 blocked at 20ms, woken at 30ms, NEVER switched in before Finalize(50ms) -> Censored [20ms, 50ms)
    let (_, r) = corr.consume(SanitizedEvent {
        time_ns: 20_000_000,
        cpu: 1,
        sequence: 3,
        domain: domain.clone(),
        task: None,
        payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
            previous: Some(t2.clone()),
            next: None,
            previous_state: TASK_INTERRUPTIBLE,
            previous_state_unknown: false,
            preempted: false,
            switch_out_callchain: Vec::new(),
            missing_callchain: Some(Reason::MissingSwitchCallchain),
        }),
    });
    r.unwrap();
    let (_, r) = corr.consume(SanitizedEvent {
        time_ns: 30_000_000,
        cpu: 0,
        sequence: 4,
        domain: domain.clone(),
        task: Some(t2.clone()),
        payload: SanitizedPayload::SchedulerWakeup(SchedulerWakeup {
            target: t2.clone(),
            target_cpu: 1,
        }),
    });
    r.unwrap();

    corr.report_progress(0, 50_000_000).unwrap();
    corr.report_progress(1, 50_000_000).unwrap();
    let out = corr.finalize(50_000_000).unwrap();
    let agg = aggregate_with_corrections(&out).unwrap();
    assert_eq!(agg.runnable_delay_ns, 8_000_000);
    assert_eq!(agg.blocked_ns, 0); // NEVER manufactured!
    assert_eq!(agg.censored_ns, 30_000_000); // whole open wait [20ms, 50ms)

    // 2. Straddling correction splits an overlapping interval without summing correction span.
    let straddle = vec![
        Interval {
            kind: sp_native::types::IntervalKind::Blocked,
            task: Some(t1.clone()),
            domain: domain.clone(),
            start_ns: 10,
            end_ns: 50,
            measure: Measure::new(Unit::Nanoseconds, 40),
            reason: None,
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: false,
        },
        Interval {
            kind: sp_native::types::IntervalKind::UnknownSplit,
            task: Some(t1.clone()),
            domain: domain.clone(),
            start_ns: 20,
            end_ns: 35,
            measure: Measure::new(Unit::Nanoseconds, 15),
            reason: Some(Reason::CoverageUnmeasured),
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: true,
        },
    ];
    let st_agg = aggregate_with_corrections(&straddle).unwrap();
    assert_eq!(st_agg.blocked_ns, 25);
    assert_eq!(st_agg.unknown_split_ns, 15);
    assert_eq!(st_agg.invalidated_intervals, 1);

    // 3. ReportCPUFailure freezes CPU until ChangeTopology, and RevokeFrom closes correlator.
    let mut corr2 = Correlator::new(cfg);
    corr2.configure(domain.clone(), &[0, 1], 4 << 20).unwrap();
    let fail_corr = corr2.report_cpu_failure(1, 100_000_000).unwrap();
    assert_eq!(fail_corr.len(), 1);
    assert!(fail_corr[0].correction && fail_corr[0].task.is_none());
    // Progress on CPU 0 alone cannot advance because failed CPU 1 is NEVER omitted.
    corr2.report_progress(0, 300_000_000).unwrap();
    assert!(corr2.advance(200_000_000).unwrap().is_empty());
    // ChangeTopology starts a new epoch on [0] at 150ms.
    let topo_corr = corr2.change_topology(150_000_000, &[0]).unwrap();
    assert_eq!(topo_corr.len(), 1);
    // RevokeFrom revokes and closes correlator; subsequent finalize fails.
    let rev = corr2.revoke_from(160_000_000).unwrap();
    assert_eq!(rev.len(), 1);
    assert!(rev[0].correction && rev[0].reason == Some(Reason::GenerationChanged));
    assert!(corr2.finalize(200_000_000).is_err());
}

// obligation: C10-2
// obligation: D10.2-1
#[test]
fn ring_record_decoder_handles_wraparound_fork_exit_loss_and_anonymous_mmap2() {
    let domain = test_domain();
    let task = task_key(501, 2);

    // Split a valid PERF_RECORD_SAMPLE right across the circular ring boundary.
    let mut sample = [0u8; 64]; // 56 header + 1 callchain word (8 bytes)
    sample[0..4].copy_from_slice(&PERF_RECORD_SAMPLE.to_le_bytes());
    sample[4..6].copy_from_slice(&PERF_MISC_USER.to_le_bytes());
    sample[6..8].copy_from_slice(&64u16.to_le_bytes());
    sample[8..16].copy_from_slice(&0x400123u64.to_le_bytes()); // ip
    sample[16..20].copy_from_slice(&task.tgid.to_le_bytes());
    sample[20..24].copy_from_slice(&task.tid.to_le_bytes());
    sample[24..32].copy_from_slice(&9_000_000u64.to_le_bytes()); // time
    sample[32..36].copy_from_slice(&1u32.to_le_bytes()); // cpu
    sample[40..48].copy_from_slice(&10_101_010u64.to_le_bytes()); // period
    sample[48..56].copy_from_slice(&1u64.to_le_bytes()); // nr=1
    sample[56..64].copy_from_slice(&0x400456u64.to_le_bytes()); // callchain[0]

    // Split mid-u64 at offset 27!
    let view = KernelRecordView {
        first: &sample[..27],
        second: &sample[27..],
    };
    let mut ev = decode_cpu_record(
        view,
        &task,
        &domain,
        SamplingMethod::SoftwareCpuClock,
        127,
        &[],
    )
    .unwrap()
    .expect("wrapped sample decodes");
    ev.sequence = 1;
    ev.validate().unwrap();
    assert_eq!(ev.time_ns, 9_000_000);
    assert_eq!(ev.cpu, 1);

    // Anonymous executable PERF_RECORD_MMAP2 (dev=0, ino=0) -> JitOrAnonymousMapUnavailable.
    let mut anon = vec![0u8; 104]; // 72 + 8 name + 24 trailer
    anon[0..4].copy_from_slice(&PERF_RECORD_MMAP2.to_le_bytes());
    anon[4..6].copy_from_slice(&PERF_MISC_USER.to_le_bytes());
    anon[6..8].copy_from_slice(&104u16.to_le_bytes());
    anon[8..12].copy_from_slice(&task.tgid.to_le_bytes());
    anon[12..16].copy_from_slice(&task.tid.to_le_bytes());
    anon[16..24].copy_from_slice(&0x7f00_0000u64.to_le_bytes());
    anon[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    anon[64..68].copy_from_slice(&4u32.to_le_bytes()); // PROT_EXEC
    anon[80..84].copy_from_slice(&task.tgid.to_le_bytes());
    anon[84..88].copy_from_slice(&task.tid.to_le_bytes());
    anon[88..96].copy_from_slice(&10_000_000u64.to_le_bytes());
    anon[96..100].copy_from_slice(&0u32.to_le_bytes());
    let anon_ev = decode_cpu_record(
        KernelRecordView::from_slice(&anon),
        &task,
        &domain,
        SamplingMethod::SoftwareCpuClock,
        127,
        &[],
    )
    .unwrap()
    .expect("anon exec mmap2 emits");
    match anon_ev.payload {
        SanitizedPayload::MappingUpdate(m) => {
            assert_eq!(m.reason, Some(FrameReason::JitOrAnonymousMapUnavailable));
            assert!(m.build_id.is_none());
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // PERF_RECORD_FORK (type=7, len=56) -> ThreadCoverageChanged.
    let mut fork = vec![0u8; 56];
    fork[0..4].copy_from_slice(&7u32.to_le_bytes());
    fork[6..8].copy_from_slice(&56u16.to_le_bytes());
    assert_eq!(
        decode_cpu_record(
            KernelRecordView::from_slice(&fork),
            &task,
            &domain,
            SamplingMethod::SoftwareCpuClock,
            127,
            &[],
        )
        .unwrap_err(),
        NativeError::ThreadCoverageChanged
    );
}

// obligation: C10-2
// obligation: D10.2-1
// obligation: R08-1
#[test]
fn sanitized_event_strict_json_rejects_unknown_fields_and_roundtrips() {
    let valid_ev = SanitizedEvent {
        time_ns: 123_456,
        cpu: 0,
        sequence: 1,
        domain: test_domain(),
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 2,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    let encoded = serde_json::to_vec(&valid_ev).unwrap();
    let decoded = SanitizedEvent::from_json_strict(&encoded).unwrap();
    assert_eq!(decoded, valid_ev);

    // Extra top-level privacy-violating fields (comm, cmdline, environ) MUST be rejected!
    let with_comm = br#"{
        "time_ns": 123456,
        "cpu": 0,
        "sequence": 1,
        "domain": {"host_id": "host-0001", "boot_id": "boot-0001"},
        "kind": "loss",
        "payload": {"count": 2, "reason": "records_lost"},
        "comm": "SECRET_COMM"
    }"#;
    assert_eq!(
        SanitizedEvent::from_json_strict(with_comm).unwrap_err(),
        NativeError::Invalid
    );
    assert!(serde_json::from_slice::<SanitizedEvent>(with_comm).is_err());

    // Extra nested payload field MUST also be rejected!
    let with_nested = br#"{
        "time_ns": 123456,
        "cpu": 0,
        "sequence": 1,
        "domain": {"host_id": "host-0001", "boot_id": "boot-0001"},
        "kind": "loss",
        "payload": {"count": 2, "reason": "records_lost", "cmdline": "secret"}
    }"#;
    assert_eq!(
        SanitizedEvent::from_json_strict(with_nested).unwrap_err(),
        NativeError::Invalid
    );

    // Mutual exclusion: preempted && previous_state_unknown is rejected.
    let bad_switch = SanitizedEvent {
        time_ns: 100,
        cpu: 0,
        sequence: 2,
        domain: test_domain(),
        task: None,
        payload: SanitizedPayload::SchedulerSwitch(SchedulerSwitch {
            previous: Some(task_key(10, 1)),
            next: None,
            previous_state: 0x101,
            previous_state_unknown: true,
            preempted: true,
            switch_out_callchain: vec![CallchainEntry::from_ip(0x401000)],
            missing_callchain: None,
        }),
    };
    assert_eq!(bad_switch.validate(), Err(NativeError::Invalid));
}

// obligation: C10-3
// obligation: O38-1
#[test]
fn export_applies_non_additive_corrections_rejects_dup_seq_and_sets_offcpu_method() {
    let domain = test_domain();
    let t1 = task_key(701, 1);
    let req = ExportRequest {
        profile_id: "00000000000000000000000000000010".parse().unwrap(),
        process_id: "00000000000000000000000000000011".parse().unwrap(),
        host_id: "00000000000000000000000000000012".parse().unwrap(),
        boot_id: "00000000000000000000000000000013".parse().unwrap(),
        build_id: "00000000000000000000000000000014".parse().unwrap(),
        policy_revision: 1,
        start_ns: 0,
        end_ns: 100,
        clock: ClockStamp {
            wall_ns: 1_700_000_000_000_000_000,
            mono_ns: 100,
            domain: WireClockDomain::BootMonotonic {
                host: "00000000000000000000000000000012".parse().unwrap(),
                boot: "00000000000000000000000000000013".parse().unwrap(),
            },
            uncertainty_ns: 0,
        },
        domain: domain.clone(),
        capabilities: NativeCapabilities::unsupported_platform("linux", "x86_64"),
        capability_ids: [
            "00000000000000000000000000000021".parse().unwrap(),
            "00000000000000000000000000000022".parse().unwrap(),
            "00000000000000000000000000000023".parse().unwrap(),
        ],
        complete: true,
        truncated: false,
    };

    // Blocked [10, 50) + non-additive correction [20, 35) -> clipped into [10, 20) and [35, 50)
    // plus correction marker [20, 35), with truncated=true and complete=Some(false)!
    let intervals = vec![
        Interval {
            kind: sp_native::types::IntervalKind::Blocked,
            task: Some(t1.clone()),
            domain: domain.clone(),
            start_ns: 10,
            end_ns: 50,
            measure: Measure::new(Unit::Nanoseconds, 40),
            reason: None,
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: false,
        },
        Interval {
            kind: sp_native::types::IntervalKind::UnknownSplit,
            task: Some(t1),
            domain: domain.clone(),
            start_ns: 20,
            end_ns: 35,
            measure: Measure::new(Unit::Nanoseconds, 15),
            reason: Some(Reason::CoverageUnmeasured),
            switch_out_callchain: Vec::new(),
            missing_callchain: None,
            correction: true,
        },
    ];
    let (chunk, _) =
        assemble_wire_profile(&req, &[], &intervals, &BTreeMap::new(), 1_000_000).unwrap();
    assert_eq!(chunk.method, "native_offcpu");
    assert_eq!(chunk.units, "nanoseconds");
    assert!(chunk.truncated);
    assert_eq!(chunk.complete, Some(false));
    let blocked: Vec<(i64, i64)> = chunk
        .intervals
        .iter()
        .filter(|iv| !iv.correction && iv.kind == "blocked")
        .map(|iv| (iv.start_ns, iv.end_ns))
        .collect();
    assert_eq!(blocked, vec![(10, 20), (35, 50)]);
    let corrs: Vec<(i64, i64)> = chunk
        .intervals
        .iter()
        .filter(|iv| iv.correction)
        .map(|iv| (iv.start_ns, iv.end_ns))
        .collect();
    assert_eq!(corrs, vec![(20, 35)]);

    // Duplicate event sequences MUST be rejected.
    let dup_ev = SanitizedEvent {
        time_ns: 10,
        cpu: 0,
        sequence: 5,
        domain,
        task: None,
        payload: SanitizedPayload::Loss(LossEvent {
            count: 1,
            reason: Reason::RecordsLost,
            throttle: None,
        }),
    };
    assert_eq!(
        assemble_wire_profile(
            &req,
            &[dup_ev.clone(), dup_ev],
            &[],
            &BTreeMap::new(),
            1_000_000,
        )
        .unwrap_err(),
        NativeError::Invalid
    );
}

// obligation: C10-1
// obligation: C10-2
// obligation: O40-1
#[test]
fn seccomp_bypass_rules_and_offcpu_lock_bytes_accounting_rejected() {
    use sp_native::seccomp::{SeccompProfile, SeccompSyscallRule};

    // Budget: reserve_cpu_rings MUST include 3*cpus scheduler rings in lock_bytes check.
    let cfg = CaptureConfig::default_for(1);
    let per = cfg.ring_bytes + 4096;
    // 1 target + 3*2 sched rings = 7 rings; lock_bytes allows exactly 8 rings.
    let mut budget = ResourceBudget::new();
    let mut res = budget
        .reserve(
            CaptureMode::CpuOffCpu,
            1,
            &cfg,
            HostTopology {
                cpus: 2,
                fd_limit: 1024,
                open_fds: 8,
                page_bytes: 4096,
                lock_bytes: 8 * per,
            },
            MemoryUsage::default(),
        )
        .unwrap();
    assert_eq!(res.sched_rings, 6);
    // Extending to 2 CPU threads -> 2 + 6 = 8 rings -> fits.
    budget
        .reserve_cpu_rings(&mut res, 2, &cfg, 4096, 16, 1024)
        .unwrap();
    // Extending to 3 CPU threads -> 3 + 6 = 9 rings > 8*per lock_bytes -> MUST refuse!
    assert_eq!(
        budget.reserve_cpu_rings(&mut res, 3, &cfg, 4096, 16, 1024),
        Err(NativeError::ResourceBudget)
    );
    budget.release(&mut res);

    // Seccomp: duplicate unrestricted bypass rule for perf_event_open or forbidden ptrace MUST fail.
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read(manifest_dir.join("../../deploy/seccomp/soundpost-perf.json")).unwrap();
    let base = SeccompProfile::from_json(&raw).unwrap();
    base.validate_helper_contract().unwrap();

    let mut bypass_perf = base.clone();
    bypass_perf.syscalls.push(SeccompSyscallRule {
        names: vec!["perf_event_open".to_owned()],
        action: "SCMP_ACT_ALLOW".to_owned(),
        errno_ret: None,
        args: Vec::new(),
    });
    assert!(bypass_perf.validate_helper_contract().is_err());

    let mut bypass_ptrace = base;
    bypass_ptrace.syscalls.push(SeccompSyscallRule {
        names: vec!["ptrace".to_owned()],
        action: "SCMP_ACT_ERRNO".to_owned(),
        errno_ret: Some(1),
        args: Vec::new(),
    });
    bypass_ptrace.syscalls.push(SeccompSyscallRule {
        names: vec!["ptrace".to_owned()],
        action: "SCMP_ACT_ALLOW".to_owned(),
        errno_ret: None,
        args: Vec::new(),
    });
    assert!(bypass_ptrace.validate_helper_contract().is_err());
}
