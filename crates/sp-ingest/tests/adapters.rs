// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

// Covers: D8-7 O19-1 O23-1 O62-1 P-ingest-7

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::GzEncoder;
use sp_control::registry::SourceKind;
use sp_ingest::{
    ActiveRestrictedRawPolicy, AdapterError, AdapterLimits, AdapterProfile, BatchAdmitter,
    HARD_MAX_METADATA_FIELDS, LiveSourcePolicyProvider, LokiEncoding, LokiMapping,
    NormalizedBatchDraft, RegisteredLogTemplate, RegisteredTemplateField, RejectionCounters,
    RemoteWriteEncoding, ResourceRegistry, ScrapePolicyMode, ScrapeRevisionConfig,
    SourceFenceState, SourceGrant, TemplateFieldType, admit_adapter_batches,
    decode_condition_webhook, decode_loki_push, decode_openmetrics, decode_remote_write,
    ingest_condition_webhook, ingest_loki_push, ingest_remote_write, run_openmetrics_scrape,
    snappy_encode_literal,
};
use sp_model::{
    Cause, Code, ConditionStatus, Cursor, Fault, Id, Label, Labels, RECEIPT_VERSION, Receipt,
    RouteSlot, SIGNALS, Signal, SourceClass, Stage, WirePayload, WireResource,
};
use sp_sim::{Clock, DEFAULT_WALL_BASE, SimClock};
use sp_storage::receipt::ReceiptRequest;

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).unwrap()
}

fn default_resource() -> WireResource {
    WireResource {
        service_id: id(0x11),
        environment_id: id(0x22),
        build_id: id(0x33),
        instance_pseudonym: "adapter-host-01".to_owned(),
        labels: Labels::new(vec![]).unwrap(),
    }
}

fn default_registry() -> ResourceRegistry {
    let mut r = ResourceRegistry::default();
    r.service_ids.insert(id(0x11));
    r.environment_ids.insert(id(0x22));
    r.build_ids.insert(id(0x33));
    r.instance_pseudonyms.insert("adapter-host-01".to_owned());
    r
}

fn loki_structured_tpl_id() -> Id {
    id(0x81)
}

fn loki_raw_tpl_id() -> Id {
    id(0x82)
}

fn make_grant(signals: &[Signal], class: SourceClass, clock: &dyn Clock) -> SourceGrant {
    let mut templates = BTreeMap::new();
    // Structured template allowing finite safe enum lines only.
    let mut sf = BTreeMap::new();
    sf.insert(
        "line".to_owned(),
        RegisteredTemplateField {
            name: "line".to_owned(),
            field_type: TemplateFieldType::Enum,
            max_bytes: 64,
            allowed_values: ["health_ok", "ready"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            restricted_raw: false,
            required: true,
        },
    );
    templates.insert(
        (loki_structured_tpl_id(), 1),
        RegisteredLogTemplate {
            template_id: loki_structured_tpl_id(),
            revision: 1,
            pattern: "event={line}".to_owned(),
            fields: sf,
        },
    );

    // Restricted raw template.
    let mut rf = BTreeMap::new();
    rf.insert(
        "raw_line".to_owned(),
        RegisteredTemplateField {
            name: "raw_line".to_owned(),
            field_type: TemplateFieldType::RestrictedRaw,
            max_bytes: 4096,
            allowed_values: BTreeSet::new(),
            restricted_raw: true,
            required: true,
        },
    );
    templates.insert(
        (loki_raw_tpl_id(), 1),
        RegisteredLogTemplate {
            template_id: loki_raw_tpl_id(),
            revision: 1,
            pattern: "{raw_line}".to_owned(),
            fields: rf,
        },
    );

    let restricted_raw = if class == SourceClass::RestrictedRaw {
        Some(ActiveRestrictedRawPolicy {
            owner: id(0x0a),
            owner_is_org_member: true,
            rationale: "authorized loki migration stream".to_owned(),
            expires_at_ns: clock.now_wall().as_nanos() + 86_400 * 1_000_000_000,
            max_bytes: 4096,
            retention_days: 3,
            has_named_reader_grant: true,
        })
    } else {
        None
    };

    SourceGrant {
        org: id(0x01),
        project: id(0x02),
        source: id(0x03),
        source_name: "adapter-src".to_owned(),
        kind: SourceKind::Private,
        class,
        policy_epoch: 1,
        policy_revision: 1,
        policy_hash: [0xaa; 32],
        enabled: true,
        fence: SourceFenceState {
            control_policy_epoch: 1,
            data_group_fenced_epoch: 1,
            closing: false,
        },
        credential_active: true,
        scope_retired: false,
        allowed_signals: signals.iter().copied().collect(),
        replay_enabled: false,
        resource_registry: default_registry(),
        approved_labels: BTreeMap::new(),
        approved_origin_aliases: BTreeSet::new(),
        approved_path_templates: BTreeSet::new(),
        approved_operations: BTreeSet::new(),
        approved_dependencies: BTreeSet::new(),
        approved_error_codes: BTreeSet::new(),
        templates,
        restricted_raw,
        signal_retention_days: [14; SIGNALS],
        restricted_raw_retention_days: 3,
        byte_cap: 16 * 1024 * 1024,
        series_cap: 10_000,
        field_cap: 1000,
    }
}

fn default_profile() -> AdapterProfile {
    AdapterProfile {
        producer: id(0x04),
        resource: default_resource(),
        limits: AdapterLimits::default(),
        default_timestamp_ns: Some(1_700_000_000_000_000_000),
        min_timestamp_ns: None,
        max_timestamp_ns: None,
    }
}

/// Reader wrapper that counts exact bytes read to prove ungranted signals return 403 BEFORE
/// reading the body (`O62-1`).
struct CountingReader<'a> {
    inner: &'a [u8],
    bytes_read: usize,
}

impl<'a> CountingReader<'a> {
    fn new(inner: &'a [u8]) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }
}

impl Read for CountingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read += n;
        Ok(n)
    }
}

/// Deterministic in-memory admitter supporting fault injection per slot and receipt lookups.
#[derive(Default)]
struct FakeAdmitter {
    admit_calls: usize,
    next_index: u64,
    receipts: BTreeMap<(Id, Id, Id, u16, Id), Receipt>,
    slot_faults: BTreeMap<RouteSlot, Fault>,
}

impl BatchAdmitter for FakeAdmitter {
    fn admit(
        &mut self,
        grant: &SourceGrant,
        batch: NormalizedBatchDraft,
    ) -> Result<Receipt, Fault> {
        self.admit_calls += 1;
        if let Some(&f) = self.slot_faults.get(&batch.slot) {
            return Err(f);
        }
        let key = (
            grant.project,
            grant.source,
            batch.producer,
            batch.slot.get(),
            batch.batch,
        );
        if let Some(existing) = self.receipts.get(&key) {
            if existing.hash != batch.hash {
                return Err(Fault::from(Cause::Conflict));
            }
            return Ok(*existing);
        }
        self.next_index += 1;
        let receipt = Receipt {
            version: RECEIPT_VERSION,
            batch_id: batch.batch,
            hash: batch.hash,
            cursor: Cursor {
                group: id(0x77),
                index: self.next_index,
            },
            retain_until_ns: batch.records[0].retain_until_ns,
            signal_deadlines: [0; SIGNALS],
            dedup_until_ns: batch.dedup_until_ns,
        };
        self.receipts.insert(key, receipt);
        Ok(receipt)
    }

    fn lookup_receipt(&self, _org: Id, req: &ReceiptRequest) -> Result<Option<Receipt>, Fault> {
        let key = (
            req.project,
            req.source,
            req.producer,
            req.slot.get(),
            req.batch,
        );
        Ok(self.receipts.get(&key).copied())
    }
}

/// Live policy provider backed by an atomic revision counter (`O19-1`).
struct LiveProvider {
    base: SourceGrant,
    rev: AtomicU64,
}

impl LiveSourcePolicyProvider for LiveProvider {
    fn current_grant(&self, _org: Id, _project: Id, _source: Id) -> Result<SourceGrant, Fault> {
        let mut g = self.base.clone();
        g.policy_revision = self.rev.load(Ordering::SeqCst);
        Ok(g)
    }
}

// ---- Protobuf v1/v2 tiny encoder helpers for tests ----

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn pb_tag(out: &mut Vec<u8>, field: u32, wt: u8) {
    pb_varint(out, (u64::from(field) << 3) | u64::from(wt));
}

fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_tag(out, field, 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_fixed64(out: &mut Vec<u8>, field: u32, val: u64) {
    pb_tag(out, field, 1);
    out.extend_from_slice(&val.to_le_bytes());
}

fn encode_rw_v1_ts(
    labels: &[(&str, &str)],
    samples: &[(f64, i64)],
    with_exemplar: bool,
) -> Vec<u8> {
    let mut ts = Vec::new();
    for (k, v) in labels {
        let mut l = Vec::new();
        pb_bytes(&mut l, 1, k.as_bytes());
        pb_bytes(&mut l, 2, v.as_bytes());
        pb_bytes(&mut ts, 1, &l);
    }
    for (val, ts_ms) in samples {
        let mut s = Vec::new();
        pb_fixed64(&mut s, 1, val.to_bits());
        pb_tag(&mut s, 2, 0);
        pb_varint(&mut s, *ts_ms as u64);
        pb_bytes(&mut ts, 2, &s);
    }
    if with_exemplar {
        let mut ex = Vec::new();
        pb_fixed64(&mut ex, 2, 1.0f64.to_bits());
        pb_bytes(&mut ts, 3, &ex);
    }
    ts
}

fn encode_rw_v1_metadata(family: &str, help: &str, unit: &str) -> Vec<u8> {
    let mut m = Vec::new();
    pb_tag(&mut m, 1, 0);
    pb_varint(&mut m, 1); // counter
    pb_bytes(&mut m, 2, family.as_bytes());
    pb_bytes(&mut m, 4, help.as_bytes());
    pb_bytes(&mut m, 5, unit.as_bytes());
    m
}

// obligation: O19-1, O23-1, D8-7
#[test]
fn openmetrics_follow_vs_pinned_revision_help_discard_and_exemplar_rejection() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let profile = default_profile();

    // Config mutual exclusivity (`O19-1`).
    assert_eq!(
        ScrapeRevisionConfig {
            follow_policy_revision: true,
            policy_revision: None,
        }
        .resolve()
        .unwrap(),
        ScrapePolicyMode::FollowPolicyRevision
    );
    assert_eq!(
        ScrapeRevisionConfig {
            follow_policy_revision: false,
            policy_revision: Some(2),
        }
        .resolve()
        .unwrap(),
        ScrapePolicyMode::PinnedRevision(2)
    );
    assert!(
        ScrapeRevisionConfig {
            follow_policy_revision: true,
            policy_revision: Some(1),
        }
        .resolve()
        .is_err()
    );
    assert!(
        ScrapeRevisionConfig {
            follow_policy_revision: false,
            policy_revision: None,
        }
        .resolve()
        .is_err()
    );

    let exposition = "\
# HELP http_requests Total HTTP requests handled\n\
# TYPE http_requests counter\n\
# UNIT http_requests requests\n\
http_requests_total{z=\"2\",a=\"1\",empty=\"\"} 42 1700000000\n\
# EOF\n";

    let provider = LiveProvider {
        base: grant.clone(),
        rev: AtomicU64::new(1),
    };
    let mut admitter = FakeAdmitter::default();
    let mut counters = RejectionCounters::default();

    // Attempt 1 at revision 1 succeeds for both Follow and Pinned(1), discarding HELP text (`O23-1`).
    let (receipts, report, rev_used) = run_openmetrics_scrape(
        grant.org,
        grant.project,
        grant.source,
        ScrapePolicyMode::FollowPolicyRevision,
        &provider,
        exposition.as_bytes(),
        &profile,
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(rev_used, 1);
    assert_eq!(report.help_text_discarded, 1);
    assert_eq!(report.labels_sorted, 1);
    assert_eq!(report.empty_label_value_dropped, 1);

    // Advance live source policy revision from 1 -> 2 WITHOUT any reload signal (`O19-1`).
    provider.rev.store(2, Ordering::SeqCst);

    // FollowPolicyRevision uses revision 2 immediately!
    let (receipts2, _, rev_used2) = run_openmetrics_scrape(
        grant.org,
        grant.project,
        grant.source,
        ScrapePolicyMode::FollowPolicyRevision,
        &provider,
        exposition.as_bytes(),
        &profile,
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(receipts2.len(), 1);
    assert_eq!(rev_used2, 2);

    // PinnedRevision(1) fails closed with `PolicyStale` BEFORE reading the body (`O19-1`).
    let mut reader = CountingReader::new(exposition.as_bytes());
    let err = run_openmetrics_scrape(
        grant.org,
        grant.project,
        grant.source,
        ScrapePolicyMode::PinnedRevision(1),
        &provider,
        &mut reader,
        &profile,
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap_err();
    assert_eq!(
        err,
        AdapterError::PolicyStale {
            pinned: 1,
            current: 2
        }
    );
    assert_eq!(reader.bytes_read, 0);

    // Exemplars MUST be rejected (`O23-1`).
    let with_exemplar = "\
# TYPE req counter\n\
req_total{job=\"api\"} 5 1700000000 # {trace_id=\"abc\"} 1.0 1700000000\n\
# EOF\n";
    let err = decode_openmetrics(&grant, with_exemplar.as_bytes(), &profile, &clock).unwrap_err();
    assert_eq!(err, AdapterError::Unrepresentable("exemplar_rejected"));
    assert_eq!(err.code(), Code::Unsupported);
}

// obligation: D8-7, O23-1, O62-1, P-ingest-7
#[test]
fn remote_write_precheck_403_all_children_prevalidate_mixed_failure_and_identity_change_retry() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let metric_grant = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let log_only_grant = make_grant(&[Signal::Log], SourceClass::Structured, &clock);
    let profile = default_profile();
    let mut counters = RejectionCounters::default();

    // 1. Ungranted signal MUST return Forbidden (403) BEFORE reading a single byte (`O62-1`).
    let mut req_bytes = Vec::new();
    let ts1 = encode_rw_v1_ts(
        &[("__name__", "rw_metric_alpha"), ("job", "api")],
        &[(10.5, 1_700_000_000_000)],
        false,
    );
    let ts2 = encode_rw_v1_ts(
        &[("__name__", "rw_metric_beta_other_slot"), ("job", "worker")],
        &[(20.5, 1_700_000_000_000)],
        false,
    );
    let meta = encode_rw_v1_metadata("rw_metric_alpha", "help text to discard", "bytes");
    pb_bytes(&mut req_bytes, 1, &ts1);
    pb_bytes(&mut req_bytes, 1, &ts2);
    pb_bytes(&mut req_bytes, 3, &meta);
    let snappy = snappy_encode_literal(&req_bytes);

    let mut reader = CountingReader::new(&snappy);
    let err = decode_remote_write(
        &log_only_grant,
        RemoteWriteEncoding::ProtobufSnappyV1,
        &mut reader,
        &profile,
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Forbidden);
    assert_eq!(
        reader.bytes_read, 0,
        "ungranted signal must NOT read any request body bytes"
    );

    // 2. Valid Snappy protobuf v1 decodes cleanly and counts discarded HELP text (`O23-1`).
    let decoded = decode_remote_write(
        &metric_grant,
        RemoteWriteEncoding::ProtobufSnappyV1,
        &snappy[..],
        &profile,
        &clock,
    )
    .unwrap();
    assert_eq!(decoded.report.help_text_discarded, 1);
    assert!(
        decoded.batches.len() >= 2,
        "expected >=2 distinct route slots across series"
    );

    // 3. Exemplar in remote-write v1 MUST be rejected (`O23-1`).
    let mut ex_req = Vec::new();
    let ts_ex = encode_rw_v1_ts(&[("__name__", "rw_ex")], &[(1.0, 1_700_000_000_000)], true);
    pb_bytes(&mut ex_req, 1, &ts_ex);
    assert_eq!(
        decode_remote_write(
            &metric_grant,
            RemoteWriteEncoding::ProtobufRawV1,
            &ex_req[..],
            &profile,
            &clock
        )
        .unwrap_err(),
        AdapterError::Unrepresentable("exemplar_rejected")
    );

    // 4. All-children pre-validation (`O62-1`): corrupt the SECOND child's resource (unregistered
    //    service_id) while the FIRST child is completely valid -> deterministic refusal MUST write
    //    NOTHING (0 calls to `admitter.admit`)!
    let mut bad_children = decoded.batches.clone();
    bad_children[1].records[0].resource.service_id = id(0xff);
    let mut admitter = FakeAdmitter::default();
    let err = admit_adapter_batches(
        &metric_grant,
        &bad_children,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Invalid);
    assert_eq!(
        admitter.admit_calls, 0,
        "deterministic refusal of child 2 must prevent admitting child 1"
    );

    // 5. Mixed permanent + transient failure (`O23-1`): child 0 fails permanently (`Conflict`),
    //    child 1 fails transiently (`NoLeader`) -> aggregate response MUST be retryable!
    let slot0 = decoded.batches[0].route_slot;
    let slot1 = decoded.batches[1].route_slot;
    admitter
        .slot_faults
        .insert(slot0, Fault::from(Cause::Conflict));
    admitter
        .slot_faults
        .insert(slot1, Fault::at(Stage::NotCommitted, Cause::NoLeader));
    let err = admit_adapter_batches(
        &metric_grant,
        &decoded.batches,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap_err();
    assert!(
        err.retryable(),
        "mixed permanent + transient child failure MUST answer retryable (O23-1)"
    );
    assert_eq!(err.code(), Code::Unavailable);

    // 6. Retry across identity change answered from original receipts (`O62-1`):
    //    Admit initially under producer A, then retry under producer B with `prior_identities`
    //    pointing to producer A's receipts -> returns original receipts with 0 new writes!
    let mut clean_admitter = FakeAdmitter::default();
    let (orig_receipts, _) = ingest_remote_write(
        &metric_grant,
        RemoteWriteEncoding::ProtobufSnappyV1,
        &snappy[..],
        &profile,
        &[],
        &clock,
        &mut clean_admitter,
        &mut counters,
    )
    .unwrap();
    let initial_writes = clean_admitter.admit_calls;
    assert_eq!(orig_receipts.len(), decoded.batches.len());

    let prior_reqs: Vec<ReceiptRequest> = decoded
        .batches
        .iter()
        .zip(&orig_receipts)
        .map(|(b, r)| ReceiptRequest {
            project: b.project,
            source: b.source,
            producer: b.producer,
            slot: b.route_slot,
            batch: b.id,
            original_hash: r.hash,
        })
        .collect();

    let mut rotated_profile = profile.clone();
    rotated_profile.producer = id(0x44); // Identity changed!
    let (retry_receipts, _) = ingest_remote_write(
        &metric_grant,
        RemoteWriteEncoding::ProtobufSnappyV1,
        &snappy[..],
        &rotated_profile,
        &prior_reqs,
        &clock,
        &mut clean_admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(retry_receipts, orig_receipts);
    assert_eq!(
        clean_admitter.admit_calls, initial_writes,
        "retry across identity change must answer from original receipts without re-appending"
    );

    // 7. Output budget bound (`O62-1`): tiny max_output_bytes rejects expanded series amplification.
    let mut tight_profile = profile.clone();
    tight_profile.limits.max_output_bytes = 512;
    assert_eq!(
        decode_remote_write(
            &metric_grant,
            RemoteWriteEncoding::ProtobufSnappyV1,
            &snappy[..],
            &tight_profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::TooLarge
    );

    // 8. Remote-write JSON DTO also works through the exact same path.
    let rw_json = br#"{"metadata":[{"metric_family_name":"json_m","type":"gauge","help":"discard me","unit":"1"}],"timeseries":[{"labels":[{"name":"__name__","value":"json_m"},{"name":"job","value":"web"}],"samples":[{"value":3.5,"timestamp_ms":1700000000000}]}]}"#;
    let json_dec = decode_remote_write(
        &metric_grant,
        RemoteWriteEncoding::Json,
        &rw_json[..],
        &profile,
        &clock,
    )
    .unwrap();
    assert_eq!(json_dec.batches.len(), 1);
    assert_eq!(json_dec.report.help_text_discarded, 1);
}

// obligation: D8-7, O62-1, O23-1
#[test]
fn loki_push_enforces_403_before_read_metadata_caps_and_template_vs_restricted_raw() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let profile = default_profile();
    let mut counters = RejectionCounters::default();

    let loki_body = br#"{"streams":[{"stream":{"app":"api"},"values":[["1700000000000000000","health_ok",{"req_stage":"edge"}]]}]}"#;
    let loki_raw_body = br#"{"streams":[{"stream":{"app":"api"},"values":[["1700000000000000000","arbitrary raw syslog text"]]}]}"#;

    let structured_mapping = LokiMapping {
        template_id: loki_structured_tpl_id(),
        template_revision: 1,
        line_field: "line".to_owned(),
        severity: "info".to_owned(),
        allowed_metadata_fields: ["req_stage"].into_iter().map(str::to_owned).collect(),
    };

    // 1. Ungranted Signal::Log refused with 403 BEFORE reading body (`O62-1`).
    let metric_only = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let mut reader = CountingReader::new(loki_body);
    let err = decode_loki_push(
        &metric_only,
        LokiEncoding::Json,
        &structured_mapping,
        &mut reader,
        &profile,
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Forbidden);
    assert_eq!(reader.bytes_read, 0);

    // 2. Metadata field count cap (> 64 declared fields rejected, `O62-1`).
    let log_structured = make_grant(&[Signal::Log], SourceClass::Structured, &clock);
    let oversized_mapping = LokiMapping {
        allowed_metadata_fields: (0..=HARD_MAX_METADATA_FIELDS)
            .map(|i| format!("meta_{i}"))
            .collect(),
        ..structured_mapping.clone()
    };
    assert_eq!(
        decode_loki_push(
            &log_structured,
            LokiEncoding::Json,
            &oversized_mapping,
            &loki_body[..],
            &profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::TooLarge
    );

    // 3. Structured source accepts allowlisted template line (including gzip JSON) and rejects
    //    arbitrary unapproved raw text without bypassing admission (`D8-7`, `D5-1`).
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(loki_body).unwrap();
    let loki_gz = gz.finish().unwrap();

    let mut admitter = FakeAdmitter::default();
    let (receipts, _) = ingest_loki_push(
        &log_structured,
        LokiEncoding::JsonGzip,
        &structured_mapping,
        &loki_gz[..],
        &profile,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(admitter.admit_calls, 1);

    // Arbitrary raw text fails structured template normalization -> 0 additional admissions!
    let err = ingest_loki_push(
        &log_structured,
        LokiEncoding::Json,
        &structured_mapping,
        &loki_raw_body[..],
        &profile,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Invalid);
    assert_eq!(admitter.admit_calls, 1);

    // 4. Active `restricted_raw` source accepts bounded raw text into its declared raw field!
    let log_raw = make_grant(&[Signal::Log], SourceClass::RestrictedRaw, &clock);
    let raw_mapping = LokiMapping {
        template_id: loki_raw_tpl_id(),
        template_revision: 1,
        line_field: "raw_line".to_owned(),
        severity: "warn".to_owned(),
        allowed_metadata_fields: BTreeSet::new(),
    };
    let (raw_receipts, _) = ingest_loki_push(
        &log_raw,
        LokiEncoding::Json,
        &raw_mapping,
        &loki_raw_body[..],
        &profile,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(raw_receipts.len(), 1);
}

// obligation: D8-7, O62-1
#[test]
fn condition_webhook_closed_dto_source_binding_and_unknown_distinct_from_recovered() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let cond_grant = make_grant(&[Signal::Condition], SourceClass::Structured, &clock);
    let profile = default_profile();
    let mut counters = RejectionCounters::default();

    let hook_body = br#"{"version":1,"events":[{"condition":"checkout-latency","epoch":"2026-12-04.1","sequence":"1","event_time_ns":"1700000000000000000","status":"unknown","severity":"warning","labels":{"job":"checkout"},"links":["11111111111111111111111111111111"]}]}"#;

    // 1. Ungranted Signal::Condition -> Forbidden (403) BEFORE reading body (`O62-1`).
    let metric_only = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let mut reader = CountingReader::new(hook_body);
    let err = decode_condition_webhook(&metric_only, &mut reader, &profile, &clock).unwrap_err();
    assert_eq!(err.code(), Code::Forbidden);
    assert_eq!(reader.bytes_read, 0);

    // 2. Closed DTO rejects unknown fields, privacy keys, and unsupported versions.
    let unknown_field = br#"{"version":1,"events":[{"condition":"c1","epoch":"e1","event_time_ns":"1700000000000000000","status":"firing","severity":"error","labels":{},"annotation":"free text"}]}"#;
    assert_eq!(
        decode_condition_webhook(&cond_grant, &unknown_field[..], &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    let privacy_label = br#"{"version":1,"events":[{"condition":"c1","epoch":"e1","event_time_ns":"1700000000000000000","status":"firing","severity":"error","labels":{"password":"secret"}}]}"#;
    assert_eq!(
        decode_condition_webhook(&cond_grant, &privacy_label[..], &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    let bad_ver = br#"{"version":2,"events":[]}"#;
    assert_eq!(
        decode_condition_webhook(&cond_grant, &bad_ver[..], &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Unsupported
    );

    // 3. Valid decode preserves `Unknown` distinct from `Recovered` and binds derived condition_id
    //    to the authenticated source (two sources never collide!).
    let decoded_a =
        decode_condition_webhook(&cond_grant, &hook_body[..], &profile, &clock).unwrap();
    let WirePayload::Condition(ref c_a) = decoded_a.batches[0].records[0].payload else {
        panic!("expected Condition payload");
    };
    assert_eq!(c_a.status, ConditionStatus::Unknown);
    assert!(!c_a.status.is_recovered());
    assert_eq!(
        c_a.labels.as_slice(),
        &[Label {
            name: "job".to_owned(),
            value: "checkout".to_owned(),
        }]
    );

    let mut other_source_grant = cond_grant.clone();
    other_source_grant.source = id(0x99);
    let decoded_b =
        decode_condition_webhook(&other_source_grant, &hook_body[..], &profile, &clock).unwrap();
    let WirePayload::Condition(ref c_b) = decoded_b.batches[0].records[0].payload else {
        panic!("expected Condition payload");
    };
    assert_ne!(
        c_a.condition_id, c_b.condition_id,
        "same condition name from different sources must derive distinct condition IDs"
    );

    // 4. End-to-end admission through the shared durability seam.
    let mut admitter = FakeAdmitter::default();
    let (receipts, _) = ingest_condition_webhook(
        &cond_grant,
        &hook_body[..],
        &profile,
        &[],
        &clock,
        &mut admitter,
        &mut counters,
    )
    .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(admitter.admit_calls, 1);
}

// obligation: D8-7, O23-1, O62-1
#[test]
fn remote_write_v2_symbol_table_native_histograms_and_snappy_bomb_rejection() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let profile = default_profile();

    // Build a valid Remote-Write v2 Request matching the real `io.prometheus.write.v2` schema:
    //   Request: symbols=4, timeseries=5
    //   TimeSeries: labels_refs=1, samples=2, histograms=3, exemplars=4, metadata=5
    //   Sample: value=1, timestamp=2, start_timestamp=3
    //   Metadata: type=1, help_ref=3, unit_ref=4
    // symbols: [0="", 1="__name__", 2="rw2_latency", 3="job", 4="checkout", 5="help v2", 6="seconds"]
    let mut req_v2 = Vec::new();
    for sym in [
        "",
        "__name__",
        "rw2_latency",
        "job",
        "checkout",
        "help v2",
        "seconds",
    ] {
        pb_bytes(&mut req_v2, 4, sym.as_bytes());
    }
    let mut ts = Vec::new();
    // field 1: packed varint label_refs [1, 2, 3, 4]
    let mut lrefs = Vec::new();
    for r in [1u64, 2, 3, 4] {
        pb_varint(&mut lrefs, r);
    }
    pb_bytes(&mut ts, 1, &lrefs);
    // field 2: sample with start_timestamp (field 3)
    let mut samp = Vec::new();
    pb_fixed64(&mut samp, 1, 0.25f64.to_bits());
    pb_tag(&mut samp, 2, 0);
    pb_varint(&mut samp, 1_700_000_000_000);
    pb_tag(&mut samp, 3, 0);
    pb_varint(&mut samp, 1_699_999_900_000);
    pb_bytes(&mut ts, 2, &samp);
    // field 5: metadata (type=1 counter, help_ref=3->sym 5, unit_ref=4->sym 6)
    let mut meta = Vec::new();
    pb_tag(&mut meta, 1, 0);
    pb_varint(&mut meta, 1);
    pb_tag(&mut meta, 3, 0);
    pb_varint(&mut meta, 5);
    pb_tag(&mut meta, 4, 0);
    pb_varint(&mut meta, 6);
    pb_bytes(&mut ts, 5, &meta);
    pb_bytes(&mut req_v2, 5, &ts);

    let snappy_v2 = snappy_encode_literal(&req_v2);
    let dec_v2 = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufSnappyV2,
        &snappy_v2[..],
        &profile,
        &clock,
    )
    .unwrap();
    assert_eq!(dec_v2.batches.len(), 1);
    assert_eq!(dec_v2.report.help_text_discarded, 1);
    let WirePayload::Metric(ref mp_v2) = dec_v2.batches[0].records[0].payload else {
        panic!("expected Metric payload");
    };
    assert_eq!(mp_v2.unit, "seconds");
    assert_eq!(mp_v2.metric_type, "counter");

    // Remote-Write v2 exemplar (field 4) MUST be rejected (`O23-1`).
    let mut ts_ex = ts.clone();
    pb_bytes(&mut ts_ex, 4, &[0x08, 0x01]);
    let mut req_v2_ex = Vec::new();
    for sym in [
        "",
        "__name__",
        "rw2_latency",
        "job",
        "checkout",
        "help v2",
        "seconds",
    ] {
        pb_bytes(&mut req_v2_ex, 4, sym.as_bytes());
    }
    pb_bytes(&mut req_v2_ex, 5, &ts_ex);
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufRawV2,
            &req_v2_ex[..],
            &profile,
            &clock
        )
        .unwrap_err(),
        AdapterError::Unrepresentable("exemplar_rejected")
    );

    // Remote-Write v1 native integer histogram preserves exact schema, spans, deltas, and count!
    let mut hist_pb = Vec::new();
    pb_tag(&mut hist_pb, 1, 0);
    pb_varint(&mut hist_pb, 5); // count_int = 5
    pb_fixed64(&mut hist_pb, 3, 12.5f64.to_bits()); // sum = 12.5
    pb_tag(&mut hist_pb, 4, 0);
    pb_varint(&mut hist_pb, 2); // zigzag(1) = 2 -> schema = 1
    pb_fixed64(&mut hist_pb, 5, 0.001f64.to_bits()); // zero_threshold
    pb_tag(&mut hist_pb, 6, 0);
    pb_varint(&mut hist_pb, 1); // zero_count_int = 1
    // positive_spans (field 11): offset=0, length=2
    let mut span_pb = Vec::new();
    pb_tag(&mut span_pb, 1, 0);
    pb_varint(&mut span_pb, 0);
    pb_tag(&mut span_pb, 2, 0);
    pb_varint(&mut span_pb, 2);
    pb_bytes(&mut hist_pb, 11, &span_pb);
    // positive_deltas (field 12): packed zigzag [2, 0] -> [2, 2] -> total = 1 + 2 + 2 = 5
    let mut deltas_pb = Vec::new();
    pb_varint(&mut deltas_pb, 4); // zigzag(2) = 4
    pb_varint(&mut deltas_pb, 0); // zigzag(0) = 0
    pb_bytes(&mut hist_pb, 12, &deltas_pb);
    pb_tag(&mut hist_pb, 15, 0);
    pb_varint(&mut hist_pb, 1_700_000_000_000); // ts_ms

    let mut ts_hist = Vec::new();
    let mut l = Vec::new();
    pb_bytes(&mut l, 1, b"__name__");
    pb_bytes(&mut l, 2, b"req_duration");
    pb_bytes(&mut ts_hist, 1, &l);
    pb_bytes(&mut ts_hist, 4, &hist_pb);
    let mut req_hist = Vec::new();
    pb_bytes(&mut req_hist, 1, &ts_hist);

    let dec_hist = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufRawV1,
        &req_hist[..],
        &profile,
        &clock,
    )
    .unwrap();
    assert_eq!(dec_hist.batches.len(), 1);
    let WirePayload::Metric(ref mp) = dec_hist.batches[0].records[0].payload else {
        panic!("expected Metric payload");
    };
    assert_eq!(mp.sample_kind, sp_model::MetricSampleKind::IntegerHistogram);

    // Snappy bomb declaring huge uncompressed length rejected BEFORE allocating (`O62-1`).
    let mut snappy_bomb = Vec::new();
    pb_varint(&mut snappy_bomb, 100 * 1024 * 1024); // declares 100 MiB from 5 bytes!
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufSnappyV1,
            &snappy_bomb[..],
            &profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::TooLarge
    );
}

// obligation: D8-7, O23-1, O62-1
#[test]
fn snappy_copy_tags_varint_overflow_rw_v2_custom_float_histograms_and_edge_hardening() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let profile = default_profile();

    // 1. Snappy overlapping copy tags (tag types 1, 2, 3, including RLE offset < length).
    //    Encode "abc" literal (3 bytes) + tag1 copy len=6 offset=3 ("abcabc")
    //    + tag2 copy len=5 offset=1 ("ccccc") + tag3 copy len=2 offset=14 ("ab") = 16 bytes.
    let mut snappy_rle = Vec::new();
    pb_varint(&mut snappy_rle, 16); // uncompressed length = 16
    snappy_rle.push((3 - 1) << 2); // literal len=3
    snappy_rle.extend_from_slice(b"abc");
    // tag1: len = 4 + ((tag>>2)&7) = 6 => (6-4)=2 => (2<<2)|1 = 0x09; offset=3 => 0x03
    snappy_rle.push((2 << 2) | 1);
    snappy_rle.push(3);
    // tag2: len = 1 + (tag>>2) = 5 => (4<<2)|2 = 0x12; offset=1u16 LE
    snappy_rle.push((4 << 2) | 2);
    snappy_rle.extend_from_slice(&1u16.to_le_bytes());
    // tag3: len = 1 + (tag>>2) = 2 => (1<<2)|3 = 0x07; offset=14u32 LE
    snappy_rle.push((1 << 2) | 3);
    snappy_rle.extend_from_slice(&14u32.to_le_bytes());
    assert_eq!(
        sp_ingest::snappy_decode_bounded(&snappy_rle, 1024).unwrap(),
        b"abcabcabccccccab"
    );

    // Truncated copy tag and 10th-byte varint overflow (> u64::MAX) MUST be rejected.
    let trunc = &snappy_rle[..snappy_rle.len() - 2];
    assert_eq!(
        sp_ingest::snappy_decode_bounded(trunc, 1024)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    let overflow_varint = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
    assert_eq!(
        sp_ingest::snappy_decode_bounded(&overflow_varint, 1024)
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // 2. Remote-Write v2 float-flavor native histogram AND custom-bucket histogram (schema=-53,
    //    field 16) succeed in v2, while custom-bucket histogram is REJECTED in v1!
    let mut float_hist_pb = Vec::new();
    pb_fixed64(&mut float_hist_pb, 2, 3.5f64.to_bits()); // count_float = 3.5
    pb_fixed64(&mut float_hist_pb, 3, 10.0f64.to_bits()); // sum = 10.0
    pb_tag(&mut float_hist_pb, 4, 0);
    pb_varint(&mut float_hist_pb, 105); // zigzag(-53) = 105 -> CUSTOM_BUCKETS_SCHEMA
    pb_fixed64(&mut float_hist_pb, 5, 0.0f64.to_bits()); // zero_threshold = 0.0
    pb_fixed64(&mut float_hist_pb, 7, 0.0f64.to_bits()); // zero_count_float = 0.0
    let mut sp = Vec::new();
    pb_tag(&mut sp, 1, 0);
    pb_varint(&mut sp, 0);
    pb_tag(&mut sp, 2, 0);
    pb_varint(&mut sp, 2);
    pb_bytes(&mut float_hist_pb, 11, &sp); // positive_spans
    // Unpacked positive_counts (field 13, wire type 1): 1.5 and 2.0
    pb_fixed64(&mut float_hist_pb, 13, 1.5f64.to_bits());
    pb_fixed64(&mut float_hist_pb, 13, 2.0f64.to_bits());
    pb_tag(&mut float_hist_pb, 15, 0);
    pb_varint(&mut float_hist_pb, 1_700_000_000_000);
    // custom_values (field 16, packed double): [0.5] => 2 buckets (<=0.5, +Inf)
    pb_bytes(&mut float_hist_pb, 16, &0.5f64.to_bits().to_le_bytes());

    // v2 accepts custom-bucket float histogram.
    let mut v2_custom = Vec::new();
    for sym in ["", "__name__", "custom_lat"] {
        pb_bytes(&mut v2_custom, 4, sym.as_bytes());
    }
    let mut ts_v2 = Vec::new();
    pb_tag(&mut ts_v2, 1, 0);
    pb_varint(&mut ts_v2, 1); // unpacked label_ref 1
    pb_tag(&mut ts_v2, 1, 0);
    pb_varint(&mut ts_v2, 2); // unpacked label_ref 2
    pb_bytes(&mut ts_v2, 3, &float_hist_pb);
    pb_bytes(&mut v2_custom, 5, &ts_v2);
    let dec_custom = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufRawV2,
        &v2_custom[..],
        &profile,
        &clock,
    )
    .unwrap();
    let WirePayload::Metric(ref mp) = dec_custom.batches[0].records[0].payload else {
        panic!("expected metric");
    };
    assert_eq!(mp.sample_kind, sp_model::MetricSampleKind::FloatHistogram);

    // v1 MUST reject custom-bucket histogram (field 16 -> Unrepresentable).
    let mut ts_v1_custom = Vec::new();
    let mut l = Vec::new();
    pb_bytes(&mut l, 1, b"__name__");
    pb_bytes(&mut l, 2, b"custom_lat");
    pb_bytes(&mut ts_v1_custom, 1, &l);
    pb_bytes(&mut ts_v1_custom, 4, &float_hist_pb);
    let mut req_v1_custom = Vec::new();
    pb_bytes(&mut req_v1_custom, 1, &ts_v1_custom);
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufRawV1,
            &req_v1_custom[..],
            &profile,
            &clock
        )
        .unwrap_err(),
        AdapterError::Unrepresentable("custom_buckets_in_v1")
    );

    // 3. Remote-write series mixing samples + histograms, empty label values, and non-empty
    //    symbols[0] MUST all be rejected!
    let mut mixed_ts = encode_rw_v1_ts(&[("__name__", "mix")], &[(1.0, 1_700_000_000_000)], false);
    let mut simple_int_hist = Vec::new();
    pb_tag(&mut simple_int_hist, 1, 0);
    pb_varint(&mut simple_int_hist, 0);
    pb_fixed64(&mut simple_int_hist, 3, sp_model::STALE_NAN_BITS);
    pb_tag(&mut simple_int_hist, 15, 0);
    pb_varint(&mut simple_int_hist, 1_700_000_001_000);
    pb_bytes(&mut mixed_ts, 4, &simple_int_hist);
    let mut req_mixed = Vec::new();
    pb_bytes(&mut req_mixed, 1, &mixed_ts);
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufRawV1,
            &req_mixed[..],
            &profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::Invalid
    );

    // Empty label value in RW v1 rejected!
    let empty_lbl_ts = encode_rw_v1_ts(
        &[("__name__", "el"), ("job", "")],
        &[(1.0, 1_700_000_000_000)],
        false,
    );
    let mut req_empty_lbl = Vec::new();
    pb_bytes(&mut req_empty_lbl, 1, &empty_lbl_ts);
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufRawV1,
            &req_empty_lbl[..],
            &profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::Invalid
    );

    // v1 family metadata matches `_total` suffix and rejects conflicting duplicate metadata!
    let counter_ts = encode_rw_v1_ts(
        &[("__name__", "http_reqs_total")],
        &[(5.0, 1_700_000_000_000)],
        false,
    );
    let meta_ok = encode_rw_v1_metadata("http_reqs", "total http reqs", "requests");
    let mut req_v1_suffix = Vec::new();
    pb_bytes(&mut req_v1_suffix, 1, &counter_ts);
    pb_bytes(&mut req_v1_suffix, 3, &meta_ok);
    let dec_suffix = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufRawV1,
        &req_v1_suffix[..],
        &profile,
        &clock,
    )
    .unwrap();
    let WirePayload::Metric(ref m_suf) = dec_suffix.batches[0].records[0].payload else {
        panic!("expected metric");
    };
    assert_eq!(m_suf.metric_type, "counter");
    assert_eq!(m_suf.unit, "requests");

    let meta_conflict = encode_rw_v1_metadata("http_reqs", "different help", "bytes");
    pb_bytes(&mut req_v1_suffix, 3, &meta_conflict);
    assert_eq!(
        decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufRawV1,
            &req_v1_suffix[..],
            &profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::Conflict
    );

    // 4. OpenMetrics edge hardening: missing comma in labels, huge >39-digit integer, trailing
    //    blank lines after `# EOF`, and >max_series empty `# TYPE` families MUST be rejected!
    let bad_om_comma = "m{a=\"1\" b=\"2\"} 1 1700000000\n# EOF\n";
    assert_eq!(
        decode_openmetrics(&grant, bad_om_comma.as_bytes(), &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    let huge_int_om = format!("m {} 1700000000\n# EOF\n", "9".repeat(50));
    assert_eq!(
        decode_openmetrics(&grant, huge_int_om.as_bytes(), &profile, &clock).unwrap_err(),
        AdapterError::Unrepresentable("integer_precision_loss")
    );
    let trailing_blanks = "m 1 1700000000\n# EOF\n\n";
    assert_eq!(
        decode_openmetrics(&grant, trailing_blanks.as_bytes(), &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    let mut tiny_series_profile = profile.clone();
    tiny_series_profile.limits.max_series = 2;
    let too_many_fams = "# TYPE f1 gauge\n# TYPE f2 gauge\n# TYPE f3 gauge\n# EOF\n";
    assert_eq!(
        decode_openmetrics(
            &grant,
            too_many_fams.as_bytes(),
            &tiny_series_profile,
            &clock
        )
        .unwrap_err()
        .code(),
        Code::TooLarge
    );

    // 5. Condition webhook dedup & conflict + deterministic identity across resource change!
    let cond_grant = make_grant(&[Signal::Condition], SourceClass::Structured, &clock);
    let dup_ok = br#"{"version":1,"events":[{"condition":"c1","epoch":"e1","sequence":"7","event_time_ns":"1700000000000000000","status":"firing","severity":"error","labels":{"job":"api"}},{"condition":"c1","epoch":"e1","sequence":"7","event_time_ns":"1700000000000000000","status":"firing","severity":"error","labels":{"job":"api"}}]}"#;
    let dec_dup = decode_condition_webhook(&cond_grant, &dup_ok[..], &profile, &clock).unwrap();
    assert_eq!(dec_dup.batches[0].records.len(), 1);
    assert_eq!(dec_dup.report.exact_duplicate_collapsed, 1);

    let conflict_ev = br#"{"version":1,"events":[{"condition":"c1","epoch":"e1","sequence":"7","event_time_ns":"1700000000000000000","status":"firing","severity":"error","labels":{"job":"api"}},{"condition":"c1","epoch":"e1","sequence":"7","event_time_ns":"1700000000000000000","status":"recovered","severity":"error","labels":{"job":"api"}}]}"#;
    assert_eq!(
        decode_condition_webhook(&cond_grant, &conflict_ev[..], &profile, &clock)
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    // Same bytes under a different resource MUST derive a different batch ID (`inputs.md`).
    let mut other_res_profile = profile.clone();
    other_res_profile.resource.instance_pseudonym = "adapter-host-02".to_owned();
    let dec_other_res =
        decode_condition_webhook(&cond_grant, &dup_ok[..], &other_res_profile, &clock).unwrap();
    assert_ne!(dec_dup.batches[0].id, dec_other_res.batches[0].id);

    // 6. Authority failure on child 0 stops remaining children (`not_attempted`).
    let multi_om = "\
m_one 1 1700000000\n\
m_two_other_slot 2 1700000000\n\
m_three_slot 3 1700000000\n\
# EOF\n";
    let multi_dec = decode_openmetrics(&grant, multi_om.as_bytes(), &profile, &clock).unwrap();
    assert!(multi_dec.batches.len() >= 2);
    let mut stop_admitter = FakeAdmitter::default();
    stop_admitter.slot_faults.insert(
        multi_dec.batches[0].route_slot,
        Fault::from(Cause::Forbidden),
    );
    let mut counters = RejectionCounters::default();
    let err = admit_adapter_batches(
        &grant,
        &multi_dec.batches,
        &[],
        &clock,
        &mut stop_admitter,
        &mut counters,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Forbidden);
    assert_eq!(
        stop_admitter.admit_calls, 1,
        "authority failure on child 0 must stop remaining children"
    );
}

// obligation: D8-7, O23-1, O62-1
#[test]
fn real_prometheus_3_13_5_remote_write_v1_and_v2_wire_captures() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant(&[Signal::Metric], SourceClass::Structured, &clock);
    let profile = default_profile();

    // Real Prometheus 3.13.5 Snappy-compressed RW v1 and v2 wire bodies captured from
    // `conformance/query/fixtures/adapters/real/`.
    let v1_bodies: &[(&str, &[u8])] = &[
        (
            "rw-v1-001.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v1-001.bin"),
        ),
        (
            "rw-v1-002.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v1-002.bin"),
        ),
        (
            "rw-v1-004.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v1-004.bin"),
        ),
    ];
    let mut v1_total_batches = 0usize;
    let mut v1_help_discarded = 0u64;
    let mut v1_exemplar_rejected = 0usize;
    for (name, body) in v1_bodies {
        match decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufSnappyV1,
            *body,
            &profile,
            &clock,
        ) {
            Ok(dec) => {
                v1_total_batches += dec.batches.len();
                v1_help_discarded += dec.report.help_text_discarded;
            }
            Err(AdapterError::Unrepresentable("exemplar_rejected")) => {
                v1_exemplar_rejected += 1;
            }
            Err(other) => panic!("unexpected failure on real Prometheus capture {name}: {other:?}"),
        }
    }
    assert!(
        v1_total_batches > 0 && v1_help_discarded > 0,
        "expected real v1 captures to decode batches and discard HELP metadata (batches={v1_total_batches}, help={v1_help_discarded}, ex={v1_exemplar_rejected})"
    );

    let v2_bodies: &[(&str, &[u8])] = &[
        (
            "rw-v2-001.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v2-001.bin"),
        ),
        (
            "rw-v2-002.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v2-002.bin"),
        ),
        (
            "rw-v2-003.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v2-003.bin"),
        ),
        (
            "rw-v2-004.bin",
            include_bytes!("../../../conformance/query/fixtures/adapters/real/rw-v2-004.bin"),
        ),
    ];
    let mut v2_total_batches = 0usize;
    let mut v2_exemplar_rejected = 0usize;
    let mut v2_help_discarded = 0u64;
    let mut saw_temp_lab = false;
    let mut saw_custom_hist = false;
    for (name, body) in v2_bodies {
        match decode_remote_write(
            &grant,
            RemoteWriteEncoding::ProtobufSnappyV2,
            *body,
            &profile,
            &clock,
        ) {
            Ok(dec) => {
                v2_total_batches += dec.batches.len();
                v2_help_discarded += dec.report.help_text_discarded;
                for b in &dec.batches {
                    for r in &b.records {
                        if let WirePayload::Metric(mp) = &r.payload {
                            if mp.name == "soundpost_fixture_temperature_celsius"
                                && mp
                                    .labels
                                    .as_slice()
                                    .iter()
                                    .any(|l| l.name == "room" && l.value == "lab")
                            {
                                assert_eq!(mp.value, sp_model::Value::from_f64(21.5));
                                saw_temp_lab = true;
                            }
                            if mp.name == "soundpost_fixture_latency_seconds"
                                && matches!(
                                    mp.sample_kind,
                                    sp_model::MetricSampleKind::IntegerHistogram
                                        | sp_model::MetricSampleKind::FloatHistogram
                                )
                            {
                                saw_custom_hist = true;
                            }
                        }
                    }
                }
            }
            Err(AdapterError::Unrepresentable("exemplar_rejected")) => {
                v2_exemplar_rejected += 1;
            }
            Err(other) => panic!("unexpected failure on real Prometheus capture {name}: {other:?}"),
        }
    }
    assert!(
        v2_total_batches > 0 && v2_exemplar_rejected > 0,
        "expected real Prometheus 3.13.5 RW v2 captures to decode non-exemplar batches AND reject exemplar batch (batches={v2_total_batches}, ex={v2_exemplar_rejected}, help={v2_help_discarded})"
    );
    assert!(
        saw_temp_lab,
        "expected real Prometheus 3.13.5 RW v2 capture to decode soundpost_fixture_temperature_celsius{{room=\"lab\"}} = 21.5"
    );
    assert!(
        saw_custom_hist,
        "expected real Prometheus 3.13.5 RW v2 capture to decode custom-bucket native histogram soundpost_fixture_latency_seconds"
    );
}
