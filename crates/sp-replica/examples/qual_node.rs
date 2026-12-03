// Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0
//! Real multi-process Phase 2 qualification node binary (`plan2` Task 2.23 Step 5, items (a)–(n)).
//!
//! An example binary (never shipped in release) built against the real production crates:
//! * `sp_replica::engine::ReplicatedGroup` (real Raft `ReplicaCore` + single-WAL-owner `GroupCore`)
//! * `sp_replica::net::PeerTransport` over real mutual-TLS 1.3 TCP sockets (`ring` Ed25519 CA)
//! * `sp_replica::call::LeaderCallServer` over `FrameKind::LeaderCall` / `LeaderReply`
//! * `sp_storage::sim_suite::Probe<LinuxDisk>` counting real `fdatasync` / `fsync` / `sync_dir`
//! * `sp_storage::snapshot_send` / `snapshot_install` out-of-band `SnapshotChunk` streaming
//! * `sp_storage::erase_voter` coordinated per-voter erasure + raw & format-aware local disk scans
//! * `sp_control::store::ControlDomain` for control commit-cost scaling and open-to-ready timing
//!
//! Exposes a local JSON-lines TCP control-and-load protocol on `--ctrl-bind <IP:PORT>` driven by
//! `drills/phase2/orchestrate.py`.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qual_node runs on Linux only");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    qual::main();
}

#[cfg(target_os = "linux")]
mod qual {
    use core::time::Duration;
    use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::sync::{Arc, RwLock};
    use std::thread;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use raft::StateRole;
    use raft::eraftpb::{ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sp_auth::testing::{issue_erase, issue_scope};
    use sp_auth::{Permission, PolicyEpoch, Scope};
    use sp_control::command::{Body, Command, CommandScope, Precondition};
    use sp_control::retry::RetryConfig;
    use sp_control::store::{
        ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity,
    };
    use sp_durablefs::LinuxDisk;
    use sp_model::{
        Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot, Signal, Value,
        hash_canonical,
    };
    use sp_replica::call::{
        AcceptAllPolicy, AuthenticatedPeer, AuthorityClaim, AuthorityContext, CallId,
        CallOutcomeWire, IdempotencyKey, LeaderCallAction, LeaderCallKind, LeaderCallRequest,
        LeaderCallServer, decode_leader_call, decode_leader_reply, encode_leader_call,
        encode_leader_reply,
    };
    use sp_replica::engine::{GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, StepOutput};
    use sp_replica::errors::CommittedPosition;
    use sp_replica::net::{
        FlowConfig, FrameKind, InboundFrame, OutboundFrame, PeerRole, PeerTlsPolicy, PeerTransport,
        PeerTransportConfig, TlsMaterial, decode_raft_message, format_identity_uri,
    };
    use sp_replica::node::TICK_INTERVAL;
    use sp_replica::seam::RngTimeouts;
    use sp_sim::{Disk, Seed, SimRng};
    use sp_storage::deny::{DeletePredicate, fence_payload};
    use sp_storage::engine::SystemClock;
    use sp_storage::entry::ErasureModePredicate;
    use sp_storage::erase_guard::NoGuard;
    use sp_storage::erase_voter::{StaticLegalHoldGate, VoterEraseStepOutcome, VoterErasureOp};
    use sp_storage::receipt::ReceiptRequest;
    use sp_storage::sim_suite::{Probe, ProbeState};
    use sp_storage::snapshot_install::{SnapshotChunk, SnapshotReceiver};
    use sp_storage::snapshot_send::SnapshotPinTracker;
    use sp_storage::store::SharedCrash;
    use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark, View};

    const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
    const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
    const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;
    const CONTROL_GROUP_SLOT: u16 = 64;

    fn now_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(ADMITTED_NS, |d| {
                u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
            })
    }

    fn die(msg: &str) -> ! {
        eprintln!("qual_node: {msg}");
        std::process::exit(2);
    }

    fn id_of(tag: u8, n: u64) -> Id {
        let mut b = [0u8; 16];
        b[0] = tag;
        b[8..16].copy_from_slice(&n.to_be_bytes());
        Id::from_bytes(b).expect("nonzero id")
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    // --------------------------------------------------------------------------------------------
    // Minimal flat JSON object parser (zero external dependencies)
    // --------------------------------------------------------------------------------------------

    #[derive(Clone, Debug)]
    enum JVal {
        Str(String),
        Int(i64),
        Bool(bool),
    }

    impl JVal {
        fn as_str(&self) -> Option<&str> {
            match self {
                JVal::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }
        fn as_u64(&self) -> Option<u64> {
            match self {
                JVal::Int(n) if *n >= 0 => Some(*n as u64),
                _ => None,
            }
        }
        fn as_bool(&self) -> Option<bool> {
            match self {
                JVal::Bool(b) => Some(*b),
                _ => None,
            }
        }
    }

    fn parse_flat_json(line: &str) -> Result<HashMap<String, JVal>, String> {
        let b = line.as_bytes();
        let mut i = 0usize;
        let skip_ws = |i: &mut usize| {
            while *i < b.len() && b[*i].is_ascii_whitespace() {
                *i += 1;
            }
        };
        let parse_str = |i: &mut usize| -> Result<String, String> {
            if *i >= b.len() || b[*i] != b'"' {
                return Err("expected string".to_owned());
            }
            *i += 1;
            let mut s = String::new();
            while *i < b.len() {
                let c = b[*i];
                *i += 1;
                if c == b'"' {
                    return Ok(s);
                }
                if c == b'\\' {
                    if *i >= b.len() {
                        return Err("truncated escape".to_owned());
                    }
                    let esc = b[*i];
                    *i += 1;
                    match esc {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        other => s.push(other as char),
                    }
                } else {
                    s.push(c as char);
                }
            }
            Err("unterminated string".to_owned())
        };
        skip_ws(&mut i);
        if i >= b.len() || b[i] != b'{' {
            return Err("expected '{'".to_owned());
        }
        i += 1;
        let mut out = HashMap::new();
        loop {
            skip_ws(&mut i);
            if i >= b.len() {
                return Err("unterminated object".to_owned());
            }
            if b[i] == b'}' {
                break;
            }
            let key = parse_str(&mut i)?;
            skip_ws(&mut i);
            if i >= b.len() || b[i] != b':' {
                return Err("expected ':'".to_owned());
            }
            i += 1;
            skip_ws(&mut i);
            if i >= b.len() {
                return Err("expected value".to_owned());
            }
            let val = if b[i] == b'"' {
                JVal::Str(parse_str(&mut i)?)
            } else if b[i..].starts_with(b"true") {
                i += 4;
                JVal::Bool(true)
            } else if b[i..].starts_with(b"false") {
                i += 5;
                JVal::Bool(false)
            } else {
                let start = i;
                if b[i] == b'-' {
                    i += 1;
                }
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let raw = std::str::from_utf8(&b[start..i]).map_err(|_| "bad int".to_owned())?;
                let n: i64 = raw.parse().map_err(|_| format!("bad int `{raw}`"))?;
                JVal::Int(n)
            };
            out.insert(key, val);
            skip_ws(&mut i);
            if i < b.len() && b[i] == b',' {
                i += 1;
            } else if i < b.len() && b[i] == b'}' {
                break;
            } else {
                return Err("expected ',' or '}'".to_owned());
            }
        }
        Ok(out)
    }

    // --------------------------------------------------------------------------------------------
    // Deterministic Ed25519 installation PKI (matches tests/pki_support/mod.rs; zero external crates)
    // --------------------------------------------------------------------------------------------

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + body.len());
        out.push(tag);
        out.extend_from_slice(&der_len(body.len()));
        out.extend_from_slice(body);
        out
    }

    fn der_seq(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x31, &body)
    }

    fn der_integer_u64(val: u64) -> Vec<u8> {
        let bytes = val.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let mut body = Vec::new();
        if bytes[first] & 0x80 != 0 {
            body.push(0x00);
        }
        body.extend_from_slice(&bytes[first..]);
        der_tlv(0x02, &body)
    }

    fn der_ed25519_alg_id() -> Vec<u8> {
        let oid = der_tlv(0x06, &[0x2b, 0x65, 0x70]);
        der_seq(&[&oid])
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0c, cn.as_bytes());
        let atv = der_seq(&[&oid, &val]);
        let rdn = der_set(&[&atv]);
        der_seq(&[&rdn])
    }

    fn der_bit_string(unused: u8, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + data.len());
        body.push(unused);
        body.extend_from_slice(data);
        der_tlv(0x03, &body)
    }

    fn der_extension(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let oid = der_tlv(0x06, oid_bytes);
        let oct = der_tlv(0x04, value);
        if critical {
            let crit = der_tlv(0x01, &[0xff]);
            der_seq(&[&oid, &crit, &oct])
        } else {
            der_seq(&[&oid, &oct])
        }
    }

    fn pkcs8_ed25519(seed: [u8; 32]) -> (Vec<u8>, Ed25519KeyPair) {
        let ver = der_integer_u64(0);
        let alg = der_ed25519_alg_id();
        let inner = der_tlv(0x04, &seed);
        let outer = der_tlv(0x04, &inner);
        let pkcs8 = der_seq(&[&ver, &alg, &outer]);
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).expect("pkcs8");
        (pkcs8, kp)
    }

    fn seed_from_label(label: &str, tag: u64) -> [u8; 32] {
        let mut s = [0u8; 32];
        let tb = tag.to_le_bytes();
        let lb = label.as_bytes();
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = tb[i % 8] ^ lb[i % lb.len().max(1)] ^ (i as u8).wrapping_mul(0x5d) ^ 0xa5;
        }
        s
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cert(
        serial: u64,
        issuer_cn: &str,
        subject_cn: &str,
        pubkey: &[u8],
        issuer_key: &Ed25519KeyPair,
        is_ca: bool,
        san_uri: Option<&str>,
    ) -> Vec<u8> {
        let v3 = der_tlv(0xa0, &der_integer_u64(2));
        let serial_der = der_integer_u64(serial);
        let alg = der_ed25519_alg_id();
        let issuer = der_cn_name(issuer_cn);
        let nb = der_tlv(0x17, b"200101000000Z");
        let na = der_tlv(0x17, b"350101000000Z");
        let validity = der_seq(&[&nb, &na]);
        let subject = der_cn_name(subject_cn);
        let spki_pk = der_bit_string(0, pubkey);
        let spki = der_seq(&[&alg, &spki_pk]);

        let mut exts = Vec::new();
        let bc_val = if is_ca {
            let t = der_tlv(0x01, &[0xff]);
            der_seq(&[&t])
        } else {
            der_seq(&[])
        };
        exts.push(der_extension(&[0x55, 0x1d, 0x13], true, &bc_val));
        let ku_val = if is_ca {
            der_bit_string(1, &[0x06])
        } else {
            der_bit_string(7, &[0x80])
        };
        exts.push(der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val));
        if !is_ca {
            let sa = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
            let ca = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
            let eku = der_seq(&[&sa, &ca]);
            exts.push(der_extension(&[0x55, 0x1d, 0x25], false, &eku));
            let mut san_items = vec![der_tlv(0x82, b"localhost")];
            if let Some(uri) = san_uri {
                san_items.push(der_tlv(0x86, uri.as_bytes()));
            }
            let refs: Vec<&[u8]> = san_items.iter().map(Vec::as_slice).collect();
            let san_val = der_seq(&refs);
            exts.push(der_extension(&[0x55, 0x1d, 0x11], false, &san_val));
        }
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let ext_seq = der_seq(&ext_refs);
        let ext_wrap = der_tlv(0xa3, &ext_seq);
        let tbs = der_seq(&[
            &v3,
            &serial_der,
            &alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &ext_wrap,
        ]);
        let sig = issuer_key.sign(&tbs);
        let sig_bits = der_bit_string(0, sig.as_ref());
        der_seq(&[&tbs, &alg, &sig_bits])
    }

    fn build_tls_material(
        installation: &str,
        node_id: u64,
        allowed_nodes: &[u64],
    ) -> (TlsMaterial, PeerTlsPolicy) {
        let ca_cn = format!("soundpost-ca-{installation}");
        let (_ca_pkcs8, ca_kp) = pkcs8_ed25519(seed_from_label(installation, 1));
        let ca_cert_der = build_cert(
            1,
            &ca_cn,
            &ca_cn,
            ca_kp.public_key().as_ref(),
            &ca_kp,
            true,
            None,
        );
        let (node_key_der, node_kp) = pkcs8_ed25519(seed_from_label(installation, 100 + node_id));
        let uri = format_identity_uri(installation, PeerRole::Peer, node_id);
        let node_cert_der = build_cert(
            100 + node_id,
            &ca_cn,
            &format!("node-{node_id}"),
            node_kp.public_key().as_ref(),
            &ca_kp,
            false,
            Some(&uri),
        );
        let mat = TlsMaterial {
            ca_cert_der,
            node_cert_der,
            node_key_der,
        };
        let policy = PeerTlsPolicy {
            installation: installation.to_owned(),
            local_role: PeerRole::Peer,
            expected_remote_role: PeerRole::Peer,
            allowed_nodes: Arc::new(RwLock::new(allowed_nodes.iter().copied().collect())),
        };
        (mat, policy)
    }

    // --------------------------------------------------------------------------------------------
    // Deterministic batch builder & routing
    // --------------------------------------------------------------------------------------------

    fn routed_key(org: Id, project: Id, kind: Signal, slot: RouteSlot, key_seed: u64) -> Vec<u8> {
        for i in 0u64.. {
            let k = format!("q-{key_seed}-{i}").into_bytes();
            if RouteSlot::owner(&org, &project, kind, &k) == slot {
                return k;
            }
        }
        unreachable!("routing covers all 64 slots")
    }

    fn make_scope(org: Id, project: Id, source: Id) -> Scope {
        issue_scope(
            org,
            source,
            PolicyEpoch::new(1),
            &[
                (project, Permission::TelemetryIngest),
                (project, Permission::TelemetryRead),
            ],
            &[],
        )
    }

    fn make_batch(
        slot: RouteSlot,
        org_no: u64,
        proj_no: u64,
        batch_no: u64,
        key_seed: u64,
        canary: Option<&str>,
        record_count: usize,
    ) -> (Scope, NormalizedBatch) {
        let org = id_of(0x01, org_no);
        let project = id_of(0x02, proj_no);
        let source = id_of(0x03, 1);
        let producer = id_of(0x04, 1);
        let batch_id = id_of(0x11, batch_no);
        let res_id = id_of(0x22, batch_no);
        let scope = make_scope(org, project, source);
        let count = record_count.clamp(1, 64);
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            if let Some(c) = canary {
                let owner_key = routed_key(org, project, Signal::Log, slot, key_seed + i as u64);
                let body = format!("{c}-b{batch_no}-r{i}").into_bytes();
                records.push(Record {
                    kind: Signal::Log,
                    owner_key,
                    time_ns: 1_000_000 + (batch_no as i64) * 1000 + i as i64,
                    admitted_ns: ADMITTED_NS,
                    retain_until_ns: RETAIN_NS,
                    payload: Payload::Body(body),
                });
            } else {
                let owner_key = routed_key(org, project, Signal::Metric, slot, key_seed + i as u64);
                records.push(Record {
                    kind: Signal::Metric,
                    owner_key,
                    time_ns: 1_000_000 + (batch_no as i64) * 1000 + i as i64,
                    admitted_ns: ADMITTED_NS,
                    retain_until_ns: RETAIN_NS,
                    payload: Payload::Sample(Value::Count(batch_no * 100 + i as u64)),
                });
            }
        }
        let consumption = QuotaConsumption::for_records(res_id, &records);
        let hash = hash_canonical(
            format!("{{\"o\":{org_no},\"p\":{proj_no},\"b\":{batch_no},\"k\":{key_seed}}}")
                .as_bytes(),
        )
        .expect("hash");
        let batch = NormalizedBatch {
            org,
            project,
            source,
            producer,
            slot,
            batch: batch_id,
            hash,
            policy_epoch: 1,
            policy_hash: [0xAB; 32],
            source_class: 1,
            consumption,
            admitted_ns: ADMITTED_NS,
            dedup_until_ns: ADMITTED_NS + DEDUP_NS,
            records,
        };
        (scope, batch)
    }

    // --------------------------------------------------------------------------------------------
    // Per-group worker message protocol
    // --------------------------------------------------------------------------------------------

    enum GroupMsg {
        Raft(Box<raft::eraftpb::Message>),
        SnapshotChunk(Vec<u8>),
        LeaderCall {
            from: u64,
            payload: Vec<u8>,
        },
        LeaderReply(Vec<u8>),
        Status(Sender<GroupStatus>),
        ResetMetrics,
        Append {
            batch_no: u64,
            key_seed: u64,
            org_no: u64,
            proj_no: u64,
            canary: Option<String>,
            record_count: usize,
            reply: Sender<String>,
        },
        ReadBack {
            batch_no: u64,
            key_seed: u64,
            org_no: u64,
            proj_no: u64,
            canary: Option<String>,
            reply: Sender<String>,
        },
        ScanErasure {
            org_no: u64,
            proj_no: u64,
            canary: String,
            reply: Sender<String>,
        },
        DenyAndErase {
            op_id_no: u64,
            org_no: u64,
            proj_no: u64,
            phase: String,
            reply: Sender<String>,
        },
        SendSnapshot {
            target_id: u64,
            target_incarnation: u64,
            chunk_bytes: usize,
            reply: Sender<String>,
        },
        SnapshotStatus(Sender<String>),
        ConfChange {
            op: String,
            target_id: u64,
            old_id: u64,
            reply: Sender<String>,
        },
        SendLeaderCall {
            kind: String,
            id_no: u64,
            target_leader: u64,
            reply: Sender<String>,
        },
        Shutdown,
    }

    #[derive(Clone, Debug)]
    struct GroupStatus {
        slot: u16,
        role: &'static str,
        term: u64,
        leader: u64,
        committed: u64,
        applied: u64,
        conf_voters: Vec<u64>,
        tick_count: u64,
        p99_tick_lag_us: u64,
        max_tick_lag_us: u64,
        leader_changes: u64,
    }

    fn role_str(r: StateRole) -> &'static str {
        match r {
            StateRole::Follower => "follower",
            StateRole::Candidate => "candidate",
            StateRole::PreCandidate => "precandidate",
            StateRole::Leader => "leader",
        }
    }

    fn p99_of(samples: &VecDeque<u64>) -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u64> = samples.iter().copied().collect();
        sorted.sort_unstable();
        let idx = ((sorted.len() as f64) * 0.99).ceil() as usize;
        sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
    }

    fn scan_dir_raw_bytes(dir: &Path, needle: &[u8]) -> (u64, u64) {
        let mut hits = 0u64;
        let mut files = 0u64;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    files += 1;
                    if let Ok(data) = fs::read(&p)
                        && !needle.is_empty()
                        && data.windows(needle.len()).any(|w| w == needle)
                    {
                        hits += 1;
                    }
                }
            }
        }
        (hits, files)
    }

    struct GroupWorkerCtx {
        slot_num: u16,
        node_id: u64,
        incarnation: u64,
        installation: String,
        group_dir: PathBuf,
        cfg: ReplicatedGroupConfig,
        authority: Arc<AuthorityCell>,
        probe_state: Arc<ProbeState>,
        awaiting_snapshot: bool,
        transport: Arc<PeerTransport>,
        allowed_nodes: Arc<RwLock<BTreeSet<u64>>>,
    }

    fn run_group_worker(
        ctx: GroupWorkerCtx,
        mut group: ReplicatedGroup<Probe<LinuxDisk>>,
        init_out: StepOutput,
        rx: Receiver<GroupMsg>,
    ) {
        let clock = SystemClock;
        let group_u128 = u128::from(ctx.slot_num);
        let mut next_token = 1u64;
        let mut pending_replies: HashMap<u64, (Sender<String>, Instant, u64, Id, String)> =
            HashMap::new();
        let mut pending_cc: HashMap<u64, (Sender<String>, String, u64, u64)> = HashMap::new();
        let mut pending_fences: HashMap<u64, (Sender<String>, Instant, u64)> = HashMap::new();
        let mut pinned_views: Vec<Arc<View>> = Vec::new();
        let mut snap_rx: Option<SnapshotReceiver> = None;
        let mut snap_chunks_received = 0u64;
        let mut snap_installed_cut = 0u64;
        let mut snap_install_errors = 0u64;
        let mut awaiting_snapshot = ctx.awaiting_snapshot;
        let snap_pins = SnapshotPinTracker::new();
        let mut next_transfer_id = 1u64;
        let mut next_call_seq = 1u64;
        let mut pending_client_calls: HashMap<CallId, Sender<String>> = HashMap::new();

        // LeaderCallServer for item (f) leader-call drop & dedup verification.
        let mut auth_members = BTreeMap::new();
        for &n in ctx.allowed_nodes.read().unwrap().iter() {
            auth_members.insert(n, ctx.incarnation);
        }
        let mut org_epochs = BTreeMap::new();
        for org_no in 1..=16u64 {
            org_epochs.insert(id_of(0x01, org_no), 1);
        }
        let mut call_server = LeaderCallServer::new(
            ctx.node_id,
            u64::from(ctx.slot_num),
            AuthorityContext {
                local_installation: ctx.installation.clone(),
                required_caller_role: PeerRole::Peer,
                authorized_members: auth_members,
                org_policy_epochs: org_epochs,
                member_allowed_orgs: None,
            },
        );
        let call_policy = AcceptAllPolicy;

        let mut tick_lags: VecDeque<u64> = VecDeque::with_capacity(4096);
        let mut max_tick_lag_us = 0u64;
        let mut tick_count = 0u64;
        let mut leader_changes = 0u64;
        let mut last_leader = group.leader_id();

        let drain = |g: &mut ReplicatedGroup<Probe<LinuxDisk>>,
                     initials: Vec<StepOutput>,
                     pending_replies: &mut HashMap<
            u64,
            (Sender<String>, Instant, u64, Id, String),
        >,
                     pending_cc: &mut HashMap<u64, (Sender<String>, String, u64, u64)>,
                     pending_fences: &mut HashMap<u64, (Sender<String>, Instant, u64)>,
                     leader_changes: &mut u64,
                     last_leader: &mut u64| {
            let mut queue = VecDeque::from(initials);
            while let Some(step) = queue.pop_front() {
                for ev in step.events {
                    match ev {
                        GroupOutEvent::Send { to, message } => {
                            if let Ok(frame) =
                                OutboundFrame::from_raft_message(group_u128, &message)
                            {
                                let _ = ctx.transport.send(to, frame);
                            }
                        }
                        GroupOutEvent::Reply { token, outcome } => {
                            if let Some((tx, started, batch_no, batch_id, hash_hex)) =
                                pending_replies.remove(&token)
                            {
                                let ack_us = started.elapsed().as_micros() as u64;
                                let resp = match outcome {
                                    Outcome::Applied(r) => format!(
                                        "{{\"ok\":true,\"status\":\"applied\",\"batch_no\":{batch_no},\"batch_id\":\"{batch_id}\",\"cursor_index\":{},\"term\":{},\"hash\":\"{hash_hex}\",\"ack_us\":{ack_us}}}",
                                        r.cursor.index,
                                        g.term()
                                    ),
                                    Outcome::NotCommitted(f) => format!(
                                        "{{\"ok\":false,\"status\":\"not_committed\",\"error\":\"{}\",\"leader\":{},\"ack_us\":{ack_us}}}",
                                        json_escape(&format!("{f:?}")),
                                        g.leader_id()
                                    ),
                                    Outcome::Ambiguous(f) => format!(
                                        "{{\"ok\":false,\"status\":\"ambiguous\",\"error\":\"{}\",\"leader\":{},\"ack_us\":{ack_us}}}",
                                        json_escape(&format!("{f:?}")),
                                        g.leader_id()
                                    ),
                                    Outcome::AppliedRejected(f) => format!(
                                        "{{\"ok\":false,\"status\":\"applied_rejected\",\"error\":\"{}\",\"leader\":{},\"ack_us\":{ack_us}}}",
                                        json_escape(&format!("{f:?}")),
                                        g.leader_id()
                                    ),
                                };
                                let _ = tx.send(resp);
                            } else if let Some((tx, _, _, _)) = pending_cc.remove(&token) {
                                let ok = matches!(outcome, Outcome::Applied(_));
                                let _ = tx.send(format!(
                                    "{{\"ok\":{ok},\"conf_voters\":{:?},\"term\":{}}}",
                                    g.conf_state().voters,
                                    g.term()
                                ));
                            } else if let Some((tx, started, _)) = pending_fences.remove(&token) {
                                let ok = matches!(outcome, Outcome::Applied(_));
                                let _ = tx.send(format!(
                                    "{{\"ok\":{ok},\"applied\":{},\"ack_us\":{}}}",
                                    g.applied_index(),
                                    started.elapsed().as_micros()
                                ));
                            }
                        }
                        GroupOutEvent::LeaderChanged { leader, .. } => {
                            if leader != 0 && *last_leader != 0 && leader != *last_leader {
                                *leader_changes += 1;
                            }
                            if leader != 0 {
                                *last_leader = leader;
                            }
                        }
                        _ => {}
                    }
                }
                for io in step.io {
                    let next = g.execute_io(io, &clock);
                    queue.push_back(next);
                }
                let cs_now = g.conf_state();
                let done_cc: Vec<u64> = pending_cc
                    .iter()
                    .filter(|(_, (_, op, target_id, old_id))| match op.as_str() {
                        "add_learner" => {
                            cs_now.learners.contains(target_id) || cs_now.voters.contains(target_id)
                        }
                        "replace_voter" => {
                            cs_now.voters.contains(target_id)
                                && !cs_now.voters.contains(old_id)
                                && cs_now.voters_outgoing.is_empty()
                        }
                        "promote_voter" => {
                            cs_now.voters.contains(target_id) && cs_now.voters_outgoing.is_empty()
                        }
                        "remove_voter" => {
                            !cs_now.voters.contains(target_id) && cs_now.voters_outgoing.is_empty()
                        }
                        _ => false,
                    })
                    .map(|(&t, _)| t)
                    .collect();
                for t in done_cc {
                    if let Some((tx, _, _, _)) = pending_cc.remove(&t) {
                        let _ = tx.send(format!(
                            "{{\"ok\":true,\"conf_voters\":{:?},\"term\":{}}}",
                            cs_now.voters,
                            g.term()
                        ));
                    }
                }
                let applied_now = g.applied_index();
                let done_fences: Vec<u64> = pending_fences
                    .iter()
                    .filter(|(_, (_, _, base))| applied_now > *base)
                    .map(|(&t, _)| t)
                    .collect();
                for t in done_fences {
                    if let Some((tx, started, _)) = pending_fences.remove(&t) {
                        let _ = tx.send(format!(
                            "{{\"ok\":true,\"applied\":{applied_now},\"ack_us\":{}}}",
                            started.elapsed().as_micros()
                        ));
                    }
                }
            }
        };

        drain(
            &mut group,
            vec![init_out],
            &mut pending_replies,
            &mut pending_cc,
            &mut pending_fences,
            &mut leader_changes,
            &mut last_leader,
        );

        let mut next_tick = Instant::now() + TICK_INTERVAL;
        let mut backlog: VecDeque<GroupMsg> = VecDeque::new();

        loop {
            let now = Instant::now();
            if now >= next_tick {
                let lag_us = now.saturating_duration_since(next_tick).as_micros() as u64;
                if tick_lags.len() == 4096 {
                    tick_lags.pop_front();
                }
                tick_lags.push_back(lag_us);
                if lag_us > max_tick_lag_us {
                    max_tick_lag_us = lag_us;
                }
                tick_count += 1;
                next_tick = now + TICK_INTERVAL;
                if !awaiting_snapshot {
                    let step = group.tick(Some(&clock));
                    drain(
                        &mut group,
                        vec![step],
                        &mut pending_replies,
                        &mut pending_cc,
                        &mut pending_fences,
                        &mut leader_changes,
                        &mut last_leader,
                    );
                    let stale_tokens: Vec<u64> = pending_replies
                        .iter()
                        .filter(|(_, (_, st, _, _, _))| st.elapsed() > Duration::from_secs(10))
                        .map(|(&t, _)| t)
                        .collect();
                    for tok in stale_tokens {
                        let step = group.on_proposal_deadline(tok, Some(&clock));
                        drain(
                            &mut group,
                            vec![step],
                            &mut pending_replies,
                            &mut pending_cc,
                            &mut pending_fences,
                            &mut leader_changes,
                            &mut last_leader,
                        );
                    }
                }
                continue;
            }
            let msg = if let Some(m) = backlog.pop_front() {
                m
            } else {
                let wait = next_tick.saturating_duration_since(now);
                match rx.recv_timeout(wait) {
                    Ok(m) => m,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            };
            match msg {
                GroupMsg::Shutdown => break,
                GroupMsg::Raft(msg) => {
                    if awaiting_snapshot {
                        continue;
                    }
                    let mut steps = vec![group.on_message(*msg, Some(&clock))];
                    let mut coalesced = 1usize;
                    while coalesced < 32 {
                        match rx.try_recv() {
                            Ok(GroupMsg::Raft(m2)) => {
                                steps.push(group.on_message(*m2, Some(&clock)));
                                coalesced += 1;
                            }
                            Ok(other) => {
                                backlog.push_back(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    drain(
                        &mut group,
                        steps,
                        &mut pending_replies,
                        &mut pending_cc,
                        &mut pending_fences,
                        &mut leader_changes,
                        &mut last_leader,
                    );
                }
                GroupMsg::SnapshotChunk(payload) => match SnapshotChunk::decode(&payload) {
                    Ok(chunk) => {
                        let accepted = {
                            let rx_state =
                                snap_rx.get_or_insert_with(|| group.new_snapshot_receiver());
                            if rx_state
                                .accept_chunk(chunk.clone(), &SharedCrash::none())
                                .is_ok()
                            {
                                Ok(())
                            } else {
                                let mut fresh = group.new_snapshot_receiver();
                                let res = fresh.accept_chunk(chunk, &SharedCrash::none());
                                if res.is_ok() {
                                    *rx_state = fresh;
                                }
                                res
                            }
                        };
                        match accepted {
                            Ok(()) => {
                                snap_chunks_received += 1;
                                let complete =
                                    snap_rx.as_ref().is_some_and(SnapshotReceiver::is_complete);
                                if complete {
                                    let mut rx_done = snap_rx.take().expect("complete receiver");
                                    let install_res = rx_done
                                        .stage_and_sync(group.meta_mut(), &SharedCrash::none());
                                    match install_res {
                                        Ok(staged) => {
                                            let cut = staged.transfer_id.cut;
                                            let gen_id = group.replica().owner_generation();
                                            match group.commit_snapshot_install(
                                                gen_id,
                                                0,
                                                staged,
                                                Some(&clock),
                                            ) {
                                                Ok((installed, _step)) => {
                                                    snap_installed_cut = cut;
                                                    awaiting_snapshot = false;
                                                    // Drop BOTH `installed` (which holds `retired`
                                                    // domain handles) and `group` BEFORE reopening
                                                    // so the domain `LOCK` is fully released.
                                                    drop(installed);
                                                    drop(group);
                                                    let ldisk = LinuxDisk::new(&ctx.group_dir)
                                                        .expect("reopen disk after snapshot");
                                                    let disk =
                                                        Probe::new(ldisk, ctx.probe_state.clone());
                                                    let timeout_rng = SimRng::new(Seed(
                                                        0x000A_11CE_0000
                                                            + u64::from(ctx.slot_num) * 100
                                                            + ctx.node_id
                                                            + cut,
                                                    ));
                                                    let (reopened, init_step) =
                                                        ReplicatedGroup::open(
                                                            disk,
                                                            "data",
                                                            &ctx.cfg,
                                                            Some(ctx.authority.clone()),
                                                            Box::new(RngTimeouts::new(timeout_rng)),
                                                            SharedCrash::none(),
                                                        )
                                                        .expect("reopen group after snapshot");
                                                    group = reopened;
                                                    drain(
                                                        &mut group,
                                                        vec![init_step],
                                                        &mut pending_replies,
                                                        &mut pending_cc,
                                                        &mut pending_fences,
                                                        &mut leader_changes,
                                                        &mut last_leader,
                                                    );
                                                }
                                                Err(_) => {
                                                    snap_install_errors += 1;
                                                }
                                            }
                                        }
                                        Err(_) => {
                                            snap_install_errors += 1;
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                snap_install_errors += 1;
                            }
                        }
                    }
                    Err(_) => {
                        snap_install_errors += 1;
                    }
                },
                GroupMsg::LeaderCall { from, payload } => {
                    if let Ok(req) = decode_leader_call(&payload) {
                        let peer = AuthenticatedPeer {
                            installation: ctx.installation.clone(),
                            node_id: from,
                            incarnation: req.call_id.incarnation,
                            role: PeerRole::Peer,
                        };
                        // Keep authorized member incarnations aligned with authenticated peer.
                        call_server
                            .authority_mut()
                            .authorized_members
                            .insert(peer.node_id, peer.incarnation);
                        let actions = call_server.on_request(
                            &peer,
                            req.clone(),
                            group.replica(),
                            &call_policy,
                        );
                        for act in actions {
                            match act {
                                LeaderCallAction::Reply { to, reply } => {
                                    if let Ok(raw) = encode_leader_reply(&reply)
                                        && let Ok(frame) =
                                            OutboundFrame::leader_reply(group_u128, raw)
                                    {
                                        let _ = ctx.transport.send(to, frame);
                                    }
                                }
                                LeaderCallAction::Propose {
                                    token,
                                    payload: entry_bytes,
                                } => {
                                    let idx = group.applied_index().max(1) + 1;
                                    let term = group.term().max(1);
                                    let _ = call_server.on_applied_entry(
                                        &entry_bytes,
                                        term,
                                        idx,
                                        &call_policy,
                                    );
                                    let next_actions = call_server.on_proposal_reply(
                                        token,
                                        Outcome::Applied(CommittedPosition { term, index: idx }),
                                        term,
                                        &call_policy,
                                    );
                                    for n_act in next_actions {
                                        match n_act {
                                            LeaderCallAction::ReadIndexForLookup {
                                                token: rtok,
                                            } => {
                                                let replies =
                                                    call_server.on_read_ready(rtok, idx, term);
                                                for r_act in replies {
                                                    if let LeaderCallAction::Reply { to, reply } =
                                                        r_act
                                                        && let Ok(raw) = encode_leader_reply(&reply)
                                                        && let Ok(frame) =
                                                            OutboundFrame::leader_reply(
                                                                group_u128, raw,
                                                            )
                                                    {
                                                        let _ = ctx.transport.send(to, frame);
                                                    }
                                                }
                                            }
                                            LeaderCallAction::Reply { to, reply } => {
                                                if let Ok(raw) = encode_leader_reply(&reply)
                                                    && let Ok(frame) =
                                                        OutboundFrame::leader_reply(group_u128, raw)
                                                {
                                                    let _ = ctx.transport.send(to, frame);
                                                }
                                            }
                                            LeaderCallAction::Propose { .. } => {}
                                        }
                                    }
                                }
                                LeaderCallAction::ReadIndexForLookup { token } => {
                                    let replies = call_server.on_read_ready(
                                        token,
                                        group.applied_index(),
                                        group.term(),
                                    );
                                    for r_act in replies {
                                        if let LeaderCallAction::Reply { to, reply } = r_act
                                            && let Ok(raw) = encode_leader_reply(&reply)
                                            && let Ok(frame) =
                                                OutboundFrame::leader_reply(group_u128, raw)
                                        {
                                            let _ = ctx.transport.send(to, frame);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                GroupMsg::LeaderReply(payload) => {
                    if let Ok(reply) = decode_leader_reply(&payload)
                        && let Some(tx) = pending_client_calls.remove(&reply.call_id)
                    {
                        let resp = match reply.outcome {
                            CallOutcomeWire::Applied(r) => format!(
                                "{{\"ok\":true,\"leader\":{},\"term\":{},\"index\":{},\"receipt_hex\":\"{}\"}}",
                                reply.leader_id,
                                reply.term,
                                r.index,
                                hex_encode(&r.receipt_bytes)
                            ),
                            other => format!(
                                "{{\"ok\":false,\"error\":\"{}\"}}",
                                json_escape(&format!("{other:?}"))
                            ),
                        };
                        let _ = tx.send(resp);
                    }
                }
                GroupMsg::SendLeaderCall {
                    kind,
                    id_no,
                    target_leader,
                    reply,
                } => {
                    let call_kind = match kind.as_str() {
                        "admission" => LeaderCallKind::Admission,
                        "finalization" => LeaderCallKind::Finalization,
                        "settlement" => LeaderCallKind::Settlement,
                        _ => LeaderCallKind::SlotAppend,
                    };
                    let org = id_of(0x01, 1);
                    let project = id_of(0x02, 1);
                    let idem_key = match call_kind {
                        LeaderCallKind::Admission => IdempotencyKey::CommandId(id_of(0x71, id_no)),
                        LeaderCallKind::Finalization => IdempotencyKey::ReservationBatch {
                            reservation_id: id_of(0x72, id_no),
                            batch_id: id_of(0x73, id_no),
                        },
                        LeaderCallKind::Settlement => IdempotencyKey::WindowId {
                            org,
                            window_id: id_no,
                        },
                        LeaderCallKind::SlotAppend => IdempotencyKey::BatchIdentity {
                            org,
                            project,
                            source: id_of(0x03, 1),
                            producer: id_of(0x04, 1),
                            slot: ctx.slot_num.min(63),
                            batch_id: id_of(0x74, id_no),
                        },
                    };
                    let seq = next_call_seq;
                    next_call_seq += 1;
                    let call_id = CallId {
                        caller_node: ctx.node_id,
                        incarnation: ctx.incarnation,
                        sequence: seq,
                    };
                    let req = LeaderCallRequest {
                        call_id,
                        group: u64::from(ctx.slot_num),
                        kind: call_kind,
                        idempotency_key: idem_key,
                        authority: AuthorityClaim {
                            installation: ctx.installation.clone(),
                            caller_role: PeerRole::Peer,
                            org,
                            policy_epoch: 1,
                        },
                        payload: format!("qual-call-{kind}-{id_no}").into_bytes(),
                    };
                    match encode_leader_call(&req)
                        .ok()
                        .and_then(|raw| OutboundFrame::leader_call(group_u128, raw).ok())
                    {
                        Some(frame) => {
                            pending_client_calls.insert(call_id, reply);
                            let _ = ctx.transport.send(target_leader, frame);
                        }
                        None => {
                            let _ =
                                reply.send("{\"ok\":false,\"error\":\"encode_failed\"}".to_owned());
                        }
                    }
                }
                GroupMsg::Status(reply) => {
                    let _ = reply.send(GroupStatus {
                        slot: ctx.slot_num,
                        role: role_str(group.role()),
                        term: group.term(),
                        leader: group.leader_id(),
                        committed: group.committed_index(),
                        applied: group.applied_index(),
                        conf_voters: group.conf_state().voters,
                        tick_count,
                        p99_tick_lag_us: p99_of(&tick_lags),
                        max_tick_lag_us,
                        leader_changes,
                    });
                }
                GroupMsg::ResetMetrics => {
                    tick_lags.clear();
                    max_tick_lag_us = 0;
                    tick_count = 0;
                    leader_changes = 0;
                }
                GroupMsg::Append {
                    batch_no,
                    key_seed,
                    org_no,
                    proj_no,
                    canary,
                    record_count,
                    reply,
                } => {
                    let mut appends = vec![(
                        batch_no,
                        key_seed,
                        org_no,
                        proj_no,
                        canary,
                        record_count,
                        reply,
                    )];
                    while appends.len() < 64 {
                        match rx.try_recv() {
                            Ok(GroupMsg::Append {
                                batch_no,
                                key_seed,
                                org_no,
                                proj_no,
                                canary,
                                record_count,
                                reply,
                            }) => appends.push((
                                batch_no,
                                key_seed,
                                org_no,
                                proj_no,
                                canary,
                                record_count,
                                reply,
                            )),
                            Ok(other) => {
                                backlog.push_back(other);
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let slot = RouteSlot::new(ctx.slot_num.min(63)).expect("slot");
                    let mut steps = Vec::with_capacity(appends.len());
                    for (batch_no, key_seed, org_no, proj_no, canary, record_count, reply) in
                        appends
                    {
                        if group.role() != StateRole::Leader {
                            let _ = reply.send(format!(
                                "{{\"ok\":false,\"error\":\"no_leader\",\"leader\":{}}}",
                                group.leader_id()
                            ));
                            continue;
                        }
                        let (scope, batch) = make_batch(
                            slot,
                            org_no,
                            proj_no,
                            batch_no,
                            key_seed,
                            canary.as_deref(),
                            record_count,
                        );
                        let token = next_token;
                        next_token += 1;
                        let hash_hex = hex_encode(batch.hash.as_bytes());
                        let batch_id = batch.batch;
                        pending_replies
                            .insert(token, (reply, Instant::now(), batch_no, batch_id, hash_hex));
                        steps.push(group.propose_batch(token, &scope, &batch, 0, Some(&clock)));
                    }
                    if !steps.is_empty() {
                        drain(
                            &mut group,
                            steps,
                            &mut pending_replies,
                            &mut pending_cc,
                            &mut pending_fences,
                            &mut leader_changes,
                            &mut last_leader,
                        );
                    }
                }
                GroupMsg::ReadBack {
                    batch_no,
                    key_seed,
                    org_no,
                    proj_no,
                    canary,
                    reply,
                } => {
                    let slot = RouteSlot::new(ctx.slot_num.min(63)).expect("slot");
                    let (scope, batch) = make_batch(
                        slot,
                        org_no,
                        proj_no,
                        batch_no,
                        key_seed,
                        canary.as_deref(),
                        1,
                    );
                    let req = ReceiptRequest {
                        project: batch.project,
                        source: batch.source,
                        producer: batch.producer,
                        slot: batch.slot,
                        batch: batch.batch,
                        original_hash: batch.hash,
                    };
                    let applied = group.applied_index();
                    let now_w = ADMITTED_NS + 1_000_000;
                    let rec_res = group.lookup_receipt_fenced(applied, &scope, &req, now_w);
                    let sig = if canary.is_some() {
                        Signal::Log
                    } else {
                        Signal::Metric
                    };
                    let scan_res = group.scan_fenced(
                        applied,
                        &scope,
                        &[batch.project],
                        sig,
                        0,
                        i64::MAX,
                        now_w,
                    );
                    let (receipt_ok, cursor_index) = match rec_res {
                        Ok(r) => (true, r.cursor.index),
                        Err(_) => (false, 0),
                    };
                    let (rows_found, canary_found) = match scan_res {
                        Ok((rows, _)) => {
                            let matching = rows.iter().filter(|r| r.batch == batch.batch).count();
                            let has_canary = canary.as_ref().is_some_and(|c| {
                                rows.iter().any(|r| match &r.record.payload {
                                    Payload::Body(b) => {
                                        b.windows(c.len()).any(|w| w == c.as_bytes())
                                    }
                                    _ => false,
                                })
                            });
                            (matching, has_canary)
                        }
                        Err(_) => (0, false),
                    };
                    let _ = reply.send(format!(
                        "{{\"ok\":true,\"receipt_ok\":{receipt_ok},\"cursor_index\":{cursor_index},\"rows_found\":{rows_found},\"canary_found\":{canary_found},\"applied\":{applied}}}"
                    ));
                }
                GroupMsg::ScanErasure {
                    org_no,
                    proj_no,
                    canary,
                    reply,
                } => {
                    let (raw_hits, files_scanned) =
                        scan_dir_raw_bytes(&ctx.group_dir, canary.as_bytes());
                    let org = id_of(0x01, org_no);
                    let project = id_of(0x02, proj_no);
                    let scope = make_scope(org, project, id_of(0x03, 1));
                    let applied = group.applied_index();
                    let format_hits = match group.scan_fenced(
                        applied,
                        &scope,
                        &[project],
                        Signal::Log,
                        0,
                        i64::MAX,
                        ADMITTED_NS + 1_000_000,
                    ) {
                        Ok((rows, _)) => rows
                            .iter()
                            .filter(|r| match &r.record.payload {
                                Payload::Body(b) => {
                                    b.windows(canary.len()).any(|w| w == canary.as_bytes())
                                }
                                _ => false,
                            })
                            .count() as u64,
                        Err(_) => 0,
                    };
                    let held = usize::from(group.voter_erasure_state().held_reason.is_some())
                        + group.voter_erasure_state().staged_stale_dirs.len();
                    let standing_ack = group.voter_erasure_state().standing_ack.is_some();
                    let _ = reply.send(format!(
                        "{{\"ok\":true,\"node_id\":{},\"slot\":{},\"raw_hits\":{raw_hits},\"format_hits\":{format_hits},\"files_scanned\":{files_scanned},\"held_files\":{held},\"standing_ack\":{standing_ack}}}",
                        ctx.node_id, ctx.slot_num
                    ));
                }
                GroupMsg::DenyAndErase {
                    op_id_no,
                    org_no,
                    proj_no,
                    phase,
                    reply,
                } => {
                    let org = id_of(0x01, org_no);
                    let project = id_of(0x02, proj_no);
                    let op_id = id_of(0x55, op_id_no);
                    match phase.as_str() {
                        "pin_reader" => {
                            pinned_views.push(group.view());
                            let _ = reply.send(format!(
                                "{{\"ok\":true,\"pinned_readers\":{}}}",
                                pinned_views.len()
                            ));
                        }
                        "unpin_reader" => {
                            pinned_views.clear();
                            let _ = reply.send("{\"ok\":true,\"pinned_readers\":0}".to_owned());
                        }
                        "deny" => {
                            let cap = issue_erase(org, id_of(0x03, 1), PolicyEpoch::new(2));
                            let payload = match fence_payload(
                                &cap,
                                op_id,
                                &[DeletePredicate::Project { project }],
                            ) {
                                Ok(p) => p,
                                Err(e) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":false,\"error\":\"fence_payload: {}\"}}",
                                        json_escape(&format!("{e:?}"))
                                    ));
                                    continue;
                                }
                            };
                            let token = next_token;
                            next_token += 1;
                            pending_fences
                                .insert(token, (reply, Instant::now(), group.applied_index()));
                            let step = group.propose_deny_fence(token, payload, Some(&clock));
                            drain(
                                &mut group,
                                vec![step],
                                &mut pending_replies,
                                &mut pending_cc,
                                &mut pending_fences,
                                &mut leader_changes,
                                &mut last_leader,
                            );
                        }
                        "begin_erase" => {
                            let op = VoterErasureOp {
                                op_id,
                                coverage_epoch: op_id_no.max(1),
                                deny_fence_index: group.applied_index(),
                                deny_epoch: 2,
                                predicate: ErasureModePredicate::RetireProject { org, project },
                            };
                            match group.begin_voter_erasure(op, true) {
                                Ok(()) => {
                                    let _ = reply
                                        .send("{\"ok\":true,\"phase\":\"pending\"}".to_owned());
                                }
                                Err(e) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":false,\"error\":\"{}\"}}",
                                        json_escape(&format!("{e:?}"))
                                    ));
                                }
                            }
                        }
                        "step_erase" => {
                            let gate = StaticLegalHoldGate::clear(
                                group.term().max(1),
                                group.applied_index().max(1),
                            );
                            match group.step_voter_erasure(&gate, &NoGuard, &BTreeSet::new()) {
                                Ok(VoterEraseStepOutcome::Reclaimed {
                                    ack,
                                    files_removed,
                                    debt_cleared,
                                }) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":true,\"phase\":\"reclaimed\",\"ack_emitted\":{},\"files_removed\":{files_removed},\"debt_cleared\":{debt_cleared}}}",
                                        ack.is_some()
                                    ));
                                }
                                Ok(VoterEraseStepOutcome::Switched {
                                    generation,
                                    cut,
                                    held_files,
                                }) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":true,\"phase\":\"switched\",\"generation\":{generation},\"cut\":{cut},\"held_files\":{held_files}}}"
                                    ));
                                }
                                Ok(other) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":true,\"phase\":\"{}\"}}",
                                        json_escape(&format!("{other:?}"))
                                    ));
                                }
                                Err(e) => {
                                    let _ = reply.send(format!(
                                        "{{\"ok\":false,\"error\":\"{}\"}}",
                                        json_escape(&format!("{e:?}"))
                                    ));
                                }
                            }
                        }
                        other => {
                            let _ = reply.send(format!(
                                "{{\"ok\":false,\"error\":\"unknown phase {other}\"}}"
                            ));
                        }
                    }
                }
                GroupMsg::SendSnapshot {
                    target_id,
                    target_incarnation,
                    chunk_bytes,
                    reply,
                } => {
                    let started = Instant::now();
                    let tid = next_transfer_id;
                    next_transfer_id += 1;
                    match group.capture_filtered_snapshot_pin(snap_pins.clone(), None) {
                        Ok(captured) => match captured.build_plan(tid) {
                            Ok(plan) => {
                                let cut = plan.transfer_id.cut;
                                match plan.into_chunks(chunk_bytes.max(4096), target_incarnation) {
                                    Ok(chunks) => {
                                        let total_chunks = chunks.len();
                                        let mut total_bytes = 0usize;
                                        for ch in chunks {
                                            let encoded = ch.encode();
                                            total_bytes += encoded.len();
                                            if let Ok(frame) =
                                                OutboundFrame::snapshot_chunk(group_u128, encoded)
                                            {
                                                let _ = ctx.transport.send(target_id, frame);
                                            }
                                        }
                                        let _ = reply.send(format!(
                                            "{{\"ok\":true,\"cut\":{cut},\"total_chunks\":{total_chunks},\"total_bytes\":{total_bytes},\"duration_ms\":{}}}",
                                            started.elapsed().as_millis()
                                        ));
                                    }
                                    Err(e) => {
                                        let _ = reply.send(format!(
                                            "{{\"ok\":false,\"error\":\"{}\"}}",
                                            json_escape(&e.to_string())
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = reply.send(format!(
                                    "{{\"ok\":false,\"error\":\"{}\"}}",
                                    json_escape(&e.to_string())
                                ));
                            }
                        },
                        Err(e) => {
                            let _ = reply.send(format!(
                                "{{\"ok\":false,\"error\":\"{}\"}}",
                                json_escape(&e.to_string())
                            ));
                        }
                    }
                }
                GroupMsg::SnapshotStatus(reply) => {
                    let _ = reply.send(format!(
                        "{{\"ok\":true,\"chunks_received\":{snap_chunks_received},\"installed_cut\":{snap_installed_cut},\"install_errors\":{snap_install_errors},\"applied\":{}}}",
                        group.applied_index()
                    ));
                }
                GroupMsg::ConfChange {
                    op,
                    target_id,
                    old_id,
                    reply,
                } => {
                    let change = match op.as_str() {
                        "add_learner" => ConfChangeV2 {
                            transition: ConfChangeTransition::Auto as i32,
                            changes: vec![ConfChangeSingle {
                                change_type: ConfChangeType::AddLearnerNode as i32,
                                node_id: target_id,
                            }],
                            context: Vec::new(),
                        },
                        "promote_voter" => ConfChangeV2 {
                            transition: ConfChangeTransition::Auto as i32,
                            changes: vec![ConfChangeSingle {
                                change_type: ConfChangeType::AddNode as i32,
                                node_id: target_id,
                            }],
                            context: Vec::new(),
                        },
                        "remove_voter" => ConfChangeV2 {
                            transition: ConfChangeTransition::Auto as i32,
                            changes: vec![ConfChangeSingle {
                                change_type: ConfChangeType::RemoveNode as i32,
                                node_id: target_id,
                            }],
                            context: Vec::new(),
                        },
                        "replace_voter" => ConfChangeV2 {
                            transition: ConfChangeTransition::Auto as i32,
                            changes: vec![
                                ConfChangeSingle {
                                    change_type: ConfChangeType::AddNode as i32,
                                    node_id: target_id,
                                },
                                ConfChangeSingle {
                                    change_type: ConfChangeType::RemoveNode as i32,
                                    node_id: old_id,
                                },
                            ],
                            context: Vec::new(),
                        },
                        other => {
                            let _ = reply.send(format!(
                                "{{\"ok\":false,\"error\":\"unknown conf_change {other}\"}}"
                            ));
                            continue;
                        }
                    };
                    let token = next_token;
                    next_token += 1;
                    pending_cc.insert(token, (reply, op, target_id, old_id));
                    let step = group.propose_conf_change(token, change, Some(&clock));
                    drain(
                        &mut group,
                        vec![step],
                        &mut pending_replies,
                        &mut pending_cc,
                        &mut pending_fences,
                        &mut leader_changes,
                        &mut last_leader,
                    );
                }
            }
        }
    }

    // --------------------------------------------------------------------------------------------
    // Control commit-cost & open-to-ready benchmark (items (i) & (m))
    // --------------------------------------------------------------------------------------------

    fn run_control_bench(data_dir: &Path, prior_records: usize, sample_commits: usize) -> String {
        let bench_dir = data_dir.join(format!("bench-ctl-{prior_records}-{}", now_ns()));
        let _ = fs::remove_dir_all(&bench_dir);
        let _ = fs::create_dir_all(&bench_dir);
        let ctl_group = id_of(0xC0, 1);
        let cluster_id = id_of(0xAA, 1);
        let cfg = ControlDomainConfig {
            identity: ControlIdentity::new(cluster_id, 1, 1, ctl_group),
            retry: RetryConfig::default(),
            cut: ControlCutPolicy {
                max_tail_commands: 128,
                max_tail_bytes: 1024 * 1024,
            },
            segment_bytes: 16 * 1024 * 1024,
            initial_layout: None,
        };
        let probe_state = ProbeState::new();
        let ldisk = match LinuxDisk::new(&bench_dir) {
            Ok(d) => d,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"disk: {}\"}}",
                    json_escape(&format!("{e}"))
                );
            }
        };
        let disk = Probe::new(ldisk, probe_state.clone());
        let mut dom = match ControlDomain::create(disk, Path::new("ctl"), cfg.clone()) {
            Ok(d) => d,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"{}\"}}",
                    json_escape(&format!("{e:?}"))
                );
            }
        };
        let org = id_of(0x01, 1);
        if prior_records > 0
            && let Err(e) = dom.seed_book_fixture(org, prior_records)
        {
            return format!(
                "{{\"ok\":false,\"error\":\"{}\"}}",
                json_escape(&format!("{e:?}"))
            );
        }
        // Pin a live reader during the measurement (item (i) requires pinned reader!).
        let _pin = match dom.pin_reader() {
            Ok(p) => p,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"{}\"}}",
                    json_escape(&format!("{e:?}"))
                );
            }
        };
        let mut rng = Seed(9001).rng();
        let before_bytes = dom.bytes_submitted();
        let before_syncs = probe_state.syncs();
        let samples = sample_commits.max(1);
        let mut cuts_run = 0u64;
        for i in 0..samples {
            let ts = 200_000 + (i as i64) * 1000;
            let cmd = Command {
                id: Id::random(&mut rng),
                issued_at_ns: ts,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org,
                    book_id: Id::random(&mut rng),
                    value: vec![0x42; 64],
                },
            };
            match dom.commit_command(cmd, ts, 1) {
                Ok((_, cut_report)) => {
                    if cut_report.is_some() {
                        cuts_run += 1;
                    }
                }
                Err(e) => {
                    return format!(
                        "{{\"ok\":false,\"error\":\"{}\"}}",
                        json_escape(&format!("{e:?}"))
                    );
                }
            }
        }
        let delta_bytes = dom.bytes_submitted().saturating_sub(before_bytes);
        let delta_syncs = probe_state.syncs().saturating_sub(before_syncs);
        let bytes_per_commit = delta_bytes / (samples as u64);
        drop(_pin);
        drop(dom);

        // Measure real open-to-ready time (`ControlDomain::open_existing`, item (m)).
        let t0 = Instant::now();
        let reopen_ldisk = match LinuxDisk::new(&bench_dir) {
            Ok(d) => d,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"reopen disk: {}\"}}",
                    json_escape(&format!("{e}"))
                );
            }
        };
        let reopen_disk = Probe::new(reopen_ldisk, ProbeState::new());
        let open_res = ControlDomain::open_existing(reopen_disk, Path::new("ctl"), cfg);
        let open_ms = t0.elapsed().as_millis() as u64;
        let _ = fs::remove_dir_all(&bench_dir);
        match open_res {
            Ok((_dom2, report)) => format!(
                "{{\"ok\":true,\"prior_records\":{prior_records},\"sample_commits\":{samples},\"cuts_run\":{cuts_run},\"bytes_per_commit\":{bytes_per_commit},\"delta_bytes\":{delta_bytes},\"delta_syncs\":{delta_syncs},\"open_to_ready_ms\":{open_ms},\"replayed_tail\":{}}}",
                report.replayed_tail_entries
            ),
            Err(e) => format!(
                "{{\"ok\":false,\"error\":\"reopen: {}\"}}",
                json_escape(&format!("{e:?}"))
            ),
        }
    }

    fn run_storage_cost_bench(
        data_dir: &Path,
        prior_records: usize,
        sample_commits: usize,
    ) -> String {
        let bench_dir = data_dir.join(format!("bench-stor-{prior_records}-{}", now_ns()));
        let _ = fs::remove_dir_all(&bench_dir);
        let _ = fs::create_dir_all(&bench_dir);
        let slot = RouteSlot::new(0).expect("slot");
        let cut_every = 32u64;
        let cfg = ReplicatedGroupConfig {
            slot,
            raft_id: 1,
            voters: vec![1],
            incarnation: 1,
            owner_generation: 1,
            segment_bytes: 16 * 1024 * 1024,
            cut_every,
            domain_name: "bench-stor".to_owned(),
            acknowledge: false,
        };
        let clock = SystemClock;
        let probe_state = ProbeState::new();
        let ldisk = match LinuxDisk::new(&bench_dir) {
            Ok(d) => d,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"disk: {}\"}}",
                    json_escape(&format!("{e}"))
                );
            }
        };
        let disk = Probe::new(ldisk, probe_state.clone());
        let auth = Arc::new(AuthorityCell::with_view(AuthorityView {
            watermark: AuthorityWatermark {
                control_group: id_of(0xC0, 1),
                term: 1,
                applied_index: 1,
            },
            org_epochs: BTreeMap::new(),
            closing_orgs: BTreeSet::new(),
            closing_projects: BTreeSet::new(),
        }));
        let (mut group, init_out) = match ReplicatedGroup::open(
            disk,
            "data",
            &cfg,
            Some(auth),
            Box::new(RngTimeouts::new(SimRng::new(Seed(777)))),
            SharedCrash::none(),
        ) {
            Ok(v) => v,
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":\"open: {}\"}}",
                    json_escape(&format!("{e:?}"))
                );
            }
        };
        let drain_local = |g: &mut ReplicatedGroup<Probe<LinuxDisk>>, step: StepOutput| {
            let mut q = VecDeque::new();
            q.push_back(step);
            while let Some(s) = q.pop_front() {
                for io in s.io {
                    q.push_back(g.execute_io(io, &clock));
                }
            }
        };
        drain_local(&mut group, init_out);
        let camp = group.campaign(Some(&clock));
        drain_local(&mut group, camp);
        for _ in 0..5 {
            if group.role() == StateRole::Leader {
                break;
            }
            let t = group.tick(Some(&clock));
            drain_local(&mut group, t);
        }

        let per_batch = 50usize;
        let prior_batches = prior_records.div_ceil(per_batch);
        let mut tok = 1u64;
        let mut next_bno = 1u64;
        for _ in 0..prior_batches {
            let bno = next_bno;
            next_bno += 1;
            let (scope, batch) = make_batch(slot, 1, 1, bno, bno, None, per_batch);
            let step = group.propose_batch(tok, &scope, &batch, 0, Some(&clock));
            tok += 1;
            drain_local(&mut group, step);
        }
        // Align both 1k and 100k arms onto an identical post-cut window boundary so neither arm
        // gets a spurious extra/missing cut inside the measurement window (`O81-1`).
        let mut pad = 0u64;
        while group.applied_index() % cut_every != 0 && pad < cut_every {
            pad += 1;
            let bno = next_bno;
            next_bno += 1;
            let (scope, batch) = make_batch(slot, 1, 1, bno, bno, None, 1);
            let step = group.propose_batch(tok, &scope, &batch, 0, Some(&clock));
            tok += 1;
            drain_local(&mut group, step);
        }
        // Pin a live reader (`View`) during the measurement window (item (i), `O81-1`) and measure
        // ACTUAL write submission bytes (`Disk::bytes_submitted`), never directory size deltas!
        let _pinned_view = group.view();
        let before_bytes = Disk::bytes_submitted(&group.meta().disk_handle());
        let before_syncs = probe_state.syncs();
        let samples = sample_commits.max(1);
        for _ in 0..samples {
            let bno = next_bno;
            next_bno += 1;
            let (scope, batch) = make_batch(slot, 1, 1, bno, bno, None, 10);
            let step = group.propose_batch(tok, &scope, &batch, 0, Some(&clock));
            tok += 1;
            drain_local(&mut group, step);
        }
        let after_bytes = Disk::bytes_submitted(&group.meta().disk_handle());
        let delta_bytes = after_bytes.saturating_sub(before_bytes);
        let delta_syncs = probe_state.syncs().saturating_sub(before_syncs);
        let bytes_per_commit = delta_bytes / (samples as u64);
        drop(_pinned_view);
        drop(group);
        let _ = fs::remove_dir_all(&bench_dir);
        format!(
            "{{\"ok\":true,\"prior_records\":{prior_records},\"sample_commits\":{samples},\"bytes_per_commit\":{bytes_per_commit},\"delta_bytes\":{delta_bytes},\"delta_syncs\":{delta_syncs}}}"
        )
    }

    // --------------------------------------------------------------------------------------------
    // CLI argument parsing & main loop
    // --------------------------------------------------------------------------------------------

    fn parse_args() -> HashMap<String, String> {
        let mut it = std::env::args().skip(1);
        let mut out = HashMap::new();
        while let Some(arg) = it.next() {
            let key = arg
                .strip_prefix("--")
                .unwrap_or_else(|| die(&format!("unexpected arg {arg}")))
                .to_owned();
            if key == "acknowledge" || key == "await-snapshot" {
                out.insert(key, "1".to_owned());
            } else {
                let val = it
                    .next()
                    .unwrap_or_else(|| die(&format!("--{key} requires a value")));
                out.insert(key, val);
            }
        }
        out
    }

    pub fn main() {
        let args = parse_args();
        let node_id: u64 = args
            .get("node-id")
            .unwrap_or_else(|| die("--node-id is required"))
            .parse()
            .unwrap_or_else(|_| die("invalid --node-id"));
        let incarnation: u64 = args.get("incarnation").map_or(1, |s| {
            s.parse().unwrap_or_else(|_| die("invalid --incarnation"))
        });
        let data_dir = PathBuf::from(
            args.get("data-dir")
                .unwrap_or_else(|| die("--data-dir is required")),
        );
        let peer_bind: SocketAddr = args
            .get("peer-bind")
            .unwrap_or_else(|| die("--peer-bind is required"))
            .parse()
            .unwrap_or_else(|_| die("invalid --peer-bind"));
        let ctrl_bind: SocketAddr = args
            .get("ctrl-bind")
            .unwrap_or_else(|| die("--ctrl-bind is required"))
            .parse()
            .unwrap_or_else(|_| die("invalid --ctrl-bind"));
        let slots: u16 = args
            .get("slots")
            .map_or(64, |s| s.parse().unwrap_or_else(|_| die("invalid --slots")));
        let include_control = slots <= 64;
        let total_groups: u16 = if include_control { slots + 1 } else { slots };
        let cut_every: u64 = args.get("cut-every").map_or(256, |s| {
            s.parse().unwrap_or_else(|_| die("invalid --cut-every"))
        });
        let installation = args
            .get("installation")
            .cloned()
            .unwrap_or_else(|| "soundpost-qual-p2".to_owned());
        let acknowledge = args.contains_key("acknowledge");
        let await_snapshot = args.contains_key("await-snapshot");

        let voters: Vec<u64> = args
            .get("voters")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(|x| x.parse::<u64>().unwrap_or_else(|_| die("invalid --voters")))
                    .collect()
            })
            .unwrap_or_else(|| vec![1, 2, 3]);
        let allowed_nodes_vec: Vec<u64> = args
            .get("allowed-nodes")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(|x| {
                        x.parse::<u64>()
                            .unwrap_or_else(|_| die("invalid --allowed-nodes"))
                    })
                    .collect()
            })
            .unwrap_or_else(|| vec![1, 2, 3, 4, 5, 6]);

        let peers: Vec<(u64, SocketAddr)> = args
            .get("peers")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(|pair| {
                        let (k, v) = pair
                            .split_once('=')
                            .unwrap_or_else(|| die("peer must be id=host:port"));
                        let pid: u64 = k.parse().unwrap_or_else(|_| die("invalid peer id"));
                        let addr: SocketAddr =
                            v.parse().unwrap_or_else(|_| die("invalid peer addr"));
                        (pid, addr)
                    })
                    .collect()
            })
            .unwrap_or_default();

        fs::create_dir_all(&data_dir).unwrap_or_else(|e| die(&format!("mkdir data-dir: {e}")));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap_or_else(|e| die(&format!("tokio runtime: {e}")));

        let (tls_mat, tls_policy) = build_tls_material(&installation, node_id, &allowed_nodes_vec);
        let allowed_nodes_arc = tls_policy.allowed_nodes.clone();
        let mut tcfg = PeerTransportConfig::new(
            node_id,
            incarnation,
            PeerRole::Peer,
            Seed(0x5023_0000 + node_id),
        );
        tcfg.flow = FlowConfig::default();

        let transport = Arc::new(
            rt.block_on(PeerTransport::bind(peer_bind, tcfg, tls_mat, tls_policy))
                .unwrap_or_else(|e| die(&format!("PeerTransport::bind: {e}"))),
        );
        {
            let _rt_guard = rt.enter();
            for &(pid, addr) in &peers {
                if pid != node_id {
                    transport.add_peer(pid, addr);
                }
            }
        }

        let probe_state = ProbeState::new();
        let authority = Arc::new(AuthorityCell::with_view(AuthorityView {
            watermark: AuthorityWatermark {
                control_group: id_of(0xC0, 1),
                term: 1,
                applied_index: 1,
            },
            org_epochs: BTreeMap::new(),
            closing_orgs: BTreeSet::new(),
            closing_projects: BTreeSet::new(),
        }));

        let mut group_senders: Vec<Sender<GroupMsg>> = Vec::with_capacity(total_groups as usize);
        let mut group_threads = Vec::with_capacity(total_groups as usize);

        for g in 0..total_groups {
            let slot_idx = if g < slots { g } else { CONTROL_GROUP_SLOT };
            let route_slot = RouteSlot::new(slot_idx.min(63)).expect("slot");
            let gdir = if g < slots {
                data_dir.join(format!("slot-{slot_idx:02}"))
            } else {
                data_dir.join("control-group")
            };
            fs::create_dir_all(&gdir).unwrap_or_else(|e| die(&format!("mkdir group: {e}")));
            let cfg = ReplicatedGroupConfig {
                slot: route_slot,
                raft_id: node_id,
                voters: voters.clone(),
                incarnation,
                owner_generation: 1,
                segment_bytes: 16 * 1024 * 1024,
                cut_every,
                domain_name: format!("g-{slot_idx}"),
                acknowledge,
            };
            let ldisk = LinuxDisk::new(&gdir)
                .unwrap_or_else(|e| die(&format!("open LinuxDisk for group {slot_idx}: {e}")));
            let disk = Probe::new(ldisk, probe_state.clone());
            let timeout_rng =
                SimRng::new(Seed(0x000A_11CE_0000 + u64::from(slot_idx) * 100 + node_id));
            let (group, init_out) = ReplicatedGroup::open(
                disk,
                "data",
                &cfg,
                Some(authority.clone()),
                Box::new(RngTimeouts::new(timeout_rng)),
                SharedCrash::none(),
            )
            .unwrap_or_else(|e| die(&format!("open group {slot_idx}: {e:?}")));

            let (tx, rx) = mpsc::channel::<GroupMsg>();
            let wctx = GroupWorkerCtx {
                slot_num: slot_idx,
                node_id,
                incarnation,
                installation: installation.clone(),
                group_dir: gdir,
                cfg,
                authority: authority.clone(),
                probe_state: probe_state.clone(),
                awaiting_snapshot: await_snapshot,
                transport: transport.clone(),
                allowed_nodes: allowed_nodes_arc.clone(),
            };
            let handle = thread::Builder::new()
                .name(format!("qual-g{slot_idx}"))
                .spawn(move || run_group_worker(wctx, group, init_out, rx))
                .unwrap_or_else(|e| die(&format!("spawn worker {slot_idx}: {e}")));
            group_senders.push(tx);
            group_threads.push(handle);
        }

        let senders = Arc::new(group_senders);
        let shutdown = Arc::new(AtomicBool::new(false));
        let start_time = Instant::now();
        let frames_in = Arc::new(AtomicU64::new(0));

        // Inbound mTLS frame router: dispatches Raft, SnapshotChunk, LeaderCall, LeaderReply.
        let router_transport = transport.clone();
        let router_senders = senders.clone();
        let router_frames = frames_in.clone();
        rt.spawn(async move {
            while let Some(frame) = router_transport.recv().await {
                router_frames.fetch_add(1, Ordering::Relaxed);
                dispatch_inbound(frame, &router_senders, slots);
            }
        });

        let listener = TcpListener::bind(ctrl_bind)
            .unwrap_or_else(|e| die(&format!("bind ctrl {ctrl_bind}: {e}")));
        let actual_ctrl = listener.local_addr().expect("ctrl local_addr");
        println!(
            "READY node_id={node_id} incarnation={incarnation} peer={} ctrl={} groups={total_groups}",
            transport.local_addr(),
            actual_ctrl
        );

        let _ = listener.set_nonblocking(true);
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let s_senders = senders.clone();
                    let s_probe = probe_state.clone();
                    let s_transport = transport.clone();
                    let s_allowed = allowed_nodes_arc.clone();
                    let s_shut = shutdown.clone();
                    let s_data = data_dir.clone();
                    let s_rt = rt.handle().clone();
                    let peer_addr_str = transport.local_addr().to_string();
                    thread::spawn(move || {
                        handle_ctrl_conn(
                            stream,
                            node_id,
                            incarnation,
                            slots,
                            total_groups,
                            &peer_addr_str,
                            start_time,
                            &s_data,
                            &s_senders,
                            &s_probe,
                            &s_transport,
                            &s_rt,
                            &s_allowed,
                            &s_shut,
                        );
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }

        for tx in senders.iter() {
            let _ = tx.send(GroupMsg::Shutdown);
        }
        for h in group_threads {
            let _ = h.join();
        }
        rt.block_on(transport.shutdown());
    }

    fn dispatch_inbound(frame: InboundFrame, senders: &[Sender<GroupMsg>], slots: u16) {
        let idx = if frame.group < u128::from(slots) {
            frame.group as usize
        } else if frame.group == u128::from(CONTROL_GROUP_SLOT) && senders.len() > slots as usize {
            slots as usize
        } else {
            return;
        };
        let Some(tx) = senders.get(idx) else {
            return;
        };
        match frame.kind {
            FrameKind::Raft => {
                if let Ok(msg) = decode_raft_message(&frame.payload) {
                    let _ = tx.send(GroupMsg::Raft(Box::new(msg)));
                }
            }
            FrameKind::SnapshotChunk => {
                let _ = tx.send(GroupMsg::SnapshotChunk(frame.payload));
            }
            FrameKind::LeaderCall => {
                let _ = tx.send(GroupMsg::LeaderCall {
                    from: frame.from,
                    payload: frame.payload,
                });
            }
            FrameKind::LeaderReply => {
                let _ = tx.send(GroupMsg::LeaderReply(frame.payload));
            }
            FrameKind::Ping => {}
        }
    }

    fn sender_for(
        senders: &[Sender<GroupMsg>],
        slots: u16,
        slot_req: u16,
    ) -> Option<&Sender<GroupMsg>> {
        if slot_req < slots {
            senders.get(slot_req as usize)
        } else if slot_req == CONTROL_GROUP_SLOT {
            senders.get(slots as usize)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ctrl_conn(
        stream: TcpStream,
        node_id: u64,
        incarnation: u64,
        slots: u16,
        total_groups: u16,
        peer_addr: &str,
        start_time: Instant,
        data_dir: &Path,
        senders: &[Sender<GroupMsg>],
        probe: &Arc<ProbeState>,
        transport: &Arc<PeerTransport>,
        rt_handle: &tokio::runtime::Handle,
        allowed_nodes: &Arc<RwLock<BTreeSet<u64>>>,
        shutdown: &Arc<AtomicBool>,
    ) {
        let mut writer = match stream.try_clone() {
            Ok(w) => w,
            Err(_) => return,
        };
        let reader = BufReader::new(stream);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resp = match parse_flat_json(trimmed) {
                Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", json_escape(&e)),
                Ok(req) => {
                    let cmd = req.get("cmd").and_then(JVal::as_str).unwrap_or("");
                    let slot_req = req.get("slot").and_then(JVal::as_u64).unwrap_or(0) as u16;
                    match cmd {
                        "status" => {
                            let mut group_json = Vec::with_capacity(senders.len());
                            for tx in senders {
                                let (rtx, rrx) = mpsc::channel();
                                if tx.send(GroupMsg::Status(rtx)).is_ok()
                                    && let Ok(st) = rrx.recv_timeout(Duration::from_secs(5))
                                {
                                    group_json.push(format!(
                                        "{{\"slot\":{},\"role\":\"{}\",\"term\":{},\"leader\":{},\"committed\":{},\"applied\":{},\"conf_voters\":{:?},\"ticks\":{},\"p99_tick_lag_us\":{},\"max_tick_lag_us\":{},\"leader_changes\":{}}}",
                                        st.slot,
                                        st.role,
                                        st.term,
                                        st.leader,
                                        st.committed,
                                        st.applied,
                                        st.conf_voters,
                                        st.tick_count,
                                        st.p99_tick_lag_us,
                                        st.max_tick_lag_us,
                                        st.leader_changes
                                    ));
                                }
                            }
                            format!(
                                "{{\"ok\":true,\"node_id\":{node_id},\"incarnation\":{incarnation},\"peer_addr\":\"{peer_addr}\",\"slots\":{slots},\"total_groups\":{total_groups},\"uptime_ms\":{},\"fsyncs\":{},\"dir_syncs\":{},\"groups\":[{}]}}",
                                start_time.elapsed().as_millis(),
                                probe.syncs(),
                                probe.dir_syncs(),
                                group_json.join(",")
                            )
                        }
                        "reset_metrics" => {
                            for tx in senders {
                                let _ = tx.send(GroupMsg::ResetMetrics);
                            }
                            "{\"ok\":true}".to_owned()
                        }
                        "append" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let msg = GroupMsg::Append {
                                    batch_no: req
                                        .get("batch_no")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    key_seed: req
                                        .get("key_seed")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    org_no: req.get("org").and_then(JVal::as_u64).unwrap_or(1),
                                    proj_no: req.get("project").and_then(JVal::as_u64).unwrap_or(1),
                                    canary: req
                                        .get("canary")
                                        .and_then(JVal::as_str)
                                        .map(str::to_owned),
                                    record_count: req
                                        .get("records")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1)
                                        as usize,
                                    reply: rtx,
                                };
                                let _ = tx.send(msg);
                                rrx.recv_timeout(Duration::from_secs(15))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "read_back" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::ReadBack {
                                    batch_no: req
                                        .get("batch_no")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    key_seed: req
                                        .get("key_seed")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    org_no: req.get("org").and_then(JVal::as_u64).unwrap_or(1),
                                    proj_no: req.get("project").and_then(JVal::as_u64).unwrap_or(1),
                                    canary: req
                                        .get("canary")
                                        .and_then(JVal::as_str)
                                        .map(str::to_owned),
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(10))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "scan_erasure" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::ScanErasure {
                                    org_no: req.get("org").and_then(JVal::as_u64).unwrap_or(1),
                                    proj_no: req.get("project").and_then(JVal::as_u64).unwrap_or(1),
                                    canary: req
                                        .get("canary")
                                        .and_then(JVal::as_str)
                                        .unwrap_or("")
                                        .to_owned(),
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(30))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "deny_and_erase" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::DenyAndErase {
                                    op_id_no: req.get("op_id").and_then(JVal::as_u64).unwrap_or(1),
                                    org_no: req.get("org").and_then(JVal::as_u64).unwrap_or(1),
                                    proj_no: req.get("project").and_then(JVal::as_u64).unwrap_or(1),
                                    phase: req
                                        .get("phase")
                                        .and_then(JVal::as_str)
                                        .unwrap_or("step_erase")
                                        .to_owned(),
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(30))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "send_snapshot" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::SendSnapshot {
                                    target_id: req
                                        .get("target_id")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(2),
                                    target_incarnation: req
                                        .get("target_incarnation")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    chunk_bytes: req
                                        .get("chunk_bytes")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(65_536)
                                        as usize,
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(60))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "snapshot_status" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::SnapshotStatus(rtx));
                                rrx.recv_timeout(Duration::from_secs(10))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "conf_change" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::ConfChange {
                                    op: req
                                        .get("op")
                                        .and_then(JVal::as_str)
                                        .unwrap_or("add_learner")
                                        .to_owned(),
                                    target_id: req
                                        .get("target_id")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(4),
                                    old_id: req.get("old_id").and_then(JVal::as_u64).unwrap_or(3),
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(15))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "add_peer" => {
                            let pid = req.get("peer_id").and_then(JVal::as_u64).unwrap_or(0);
                            let addr_str = req.get("addr").and_then(JVal::as_str).unwrap_or("");
                            if pid > 0
                                && let Ok(addr) = addr_str.parse::<SocketAddr>()
                            {
                                allowed_nodes.write().unwrap().insert(pid);
                                let _rt_guard = rt_handle.enter();
                                transport.add_peer(pid, addr);
                                format!("{{\"ok\":true,\"peer_id\":{pid}}}")
                            } else {
                                "{\"ok\":false,\"error\":\"invalid_peer\"}".to_owned()
                            }
                        }
                        "leader_call" => {
                            if let Some(tx) = sender_for(senders, slots, slot_req) {
                                let (rtx, rrx) = mpsc::channel();
                                let _ = tx.send(GroupMsg::SendLeaderCall {
                                    kind: req
                                        .get("kind")
                                        .and_then(JVal::as_str)
                                        .unwrap_or("slot_append")
                                        .to_owned(),
                                    id_no: req.get("id_no").and_then(JVal::as_u64).unwrap_or(1),
                                    target_leader: req
                                        .get("target_leader")
                                        .and_then(JVal::as_u64)
                                        .unwrap_or(1),
                                    reply: rtx,
                                });
                                rrx.recv_timeout(Duration::from_secs(10))
                                    .unwrap_or_else(|_| {
                                        "{\"ok\":false,\"error\":\"timeout\"}".to_owned()
                                    })
                            } else {
                                "{\"ok\":false,\"error\":\"unknown_slot\"}".to_owned()
                            }
                        }
                        "bench_control" => {
                            let prior = req
                                .get("prior_records")
                                .and_then(JVal::as_u64)
                                .unwrap_or(1000) as usize;
                            let samples = req
                                .get("sample_commits")
                                .and_then(JVal::as_u64)
                                .unwrap_or(20) as usize;
                            run_control_bench(data_dir, prior, samples)
                        }
                        "bench_storage_cost" => {
                            let prior = req
                                .get("prior_records")
                                .and_then(JVal::as_u64)
                                .unwrap_or(1000) as usize;
                            let samples = req
                                .get("sample_commits")
                                .and_then(JVal::as_u64)
                                .unwrap_or(20) as usize;
                            run_storage_cost_bench(data_dir, prior, samples)
                        }
                        "shutdown" => {
                            let _ = req.get("force").and_then(JVal::as_bool);
                            shutdown.store(true, Ordering::Release);
                            let _ = writeln!(writer, "{{\"ok\":true,\"shutting_down\":true}}");
                            let _ = writer.flush();
                            break;
                        }
                        other => format!("{{\"ok\":false,\"error\":\"unknown cmd {other}\"}}"),
                    }
                }
            };
            if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                break;
            }
        }
    }
}
