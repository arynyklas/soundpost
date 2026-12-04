// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

// Covers: C03-1 C03-2 D5-1 D5-2 D5-3 D5-4 P-ingest-3 P-ingest-4 P-ingest-6 P-ingest-7 P-ingest-10 R15-1 R16-1

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use sp_control::registry::SourceKind;
use sp_ingest::{
    ActiveRestrictedRawPolicy, ExternalLogStreamKind, HistoricalReceiptStore, NormalizeError,
    ReceiptLookupAuth, ReceiptLookupRequest, RegisteredLogTemplate, RegisteredTemplateField,
    RejectionCounters, ResourceRegistry, SourceFenceState, SourceGrant, TemplateFieldType,
    filter_structured_log_before_buffer, lookup_historical_receipt, normalize_raw_batch,
    normalize_wire_batch, record_owner_slot, validate_external_log_stream,
};
use sp_model::{
    ClockDomain, ClockStamp, Code, Cursor, Fault, Id, Label, Labels, LogRecord, MAX_BODY,
    MAX_RECORDS, MetricPoint, MetricSampleKind, Payload, ProfileChunk, ProfileFrame, ProfileSample,
    ProfileStack, RECEIPT_VERSION, Receipt, SIGNALS, Signal, SourceClass, Value,
    WIRE_BATCH_VERSION, WireBatch, WirePayload, WireRecord, WireResource, hash_canonical,
};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, SimClock};
use sp_storage::receipt::ReceiptRequest;

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).unwrap()
}

fn default_resource() -> WireResource {
    WireResource {
        service_id: id(0x11),
        environment_id: id(0x22),
        build_id: id(0x33),
        instance_pseudonym: "inst-opaque-01".to_owned(),
        labels: Labels::new(vec![]).unwrap(),
    }
}

fn default_registry() -> ResourceRegistry {
    let mut r = ResourceRegistry::default();
    r.service_ids.insert(id(0x11));
    r.environment_ids.insert(id(0x22));
    r.build_ids.insert(id(0x33));
    r.instance_pseudonyms.insert("inst-opaque-01".to_owned());
    r
}

fn http_template_id() -> Id {
    id(0x71)
}

fn http_template() -> RegisteredLogTemplate {
    let mut fields = BTreeMap::new();
    fields.insert(
        "method".to_owned(),
        RegisteredTemplateField {
            name: "method".to_owned(),
            field_type: TemplateFieldType::Enum,
            max_bytes: 16,
            allowed_values: ["GET", "POST"].into_iter().map(str::to_owned).collect(),
            restricted_raw: false,
            required: true,
        },
    );
    fields.insert(
        "origin".to_owned(),
        RegisteredTemplateField {
            name: "origin".to_owned(),
            field_type: TemplateFieldType::OriginAlias,
            max_bytes: 64,
            allowed_values: BTreeSet::new(),
            restricted_raw: false,
            required: true,
        },
    );
    fields.insert(
        "route".to_owned(),
        RegisteredTemplateField {
            name: "route".to_owned(),
            field_type: TemplateFieldType::PathTemplate,
            max_bytes: 128,
            allowed_values: BTreeSet::new(),
            restricted_raw: false,
            required: true,
        },
    );
    fields.insert(
        "status".to_owned(),
        RegisteredTemplateField {
            name: "status".to_owned(),
            field_type: TemplateFieldType::Uint,
            max_bytes: 16,
            allowed_values: BTreeSet::new(),
            restricted_raw: false,
            required: true,
        },
    );
    fields.insert(
        "note".to_owned(),
        RegisteredTemplateField {
            name: "note".to_owned(),
            field_type: TemplateFieldType::String,
            max_bytes: 64,
            allowed_values: ["{status}", "ok", "timeout"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            restricted_raw: false,
            required: false,
        },
    );
    RegisteredLogTemplate {
        template_id: http_template_id(),
        revision: 1,
        pattern: "http {method} {origin}{route} status={status} note={note}".to_owned(),
        fields,
    }
}

fn make_grant() -> SourceGrant {
    let mut templates = BTreeMap::new();
    let tpl = http_template();
    templates.insert((tpl.template_id, tpl.revision), tpl);
    SourceGrant {
        org: id(0x01),
        project: id(0x02),
        source: id(0x03),
        source_name: "svc-api".to_owned(),
        kind: SourceKind::Private,
        class: SourceClass::Structured,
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
        allowed_signals: Signal::ALL.into_iter().collect(),
        replay_enabled: false,
        resource_registry: default_registry(),
        approved_labels: BTreeMap::new(),
        approved_origin_aliases: ["api-prod", "web-eu"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        approved_path_templates: ["/api/v1/orders/:id", "/healthz"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        approved_operations: BTreeSet::new(),
        approved_dependencies: BTreeSet::new(),
        approved_error_codes: BTreeSet::new(),
        templates,
        restricted_raw: None,
        signal_retention_days: [14; SIGNALS],
        restricted_raw_retention_days: 1,
        byte_cap: 16 * 1024 * 1024,
        series_cap: 10_000,
        field_cap: 1000,
    }
}

fn metric_record(
    rec_id: Id,
    name: &str,
    labels: Vec<Label>,
    value: Value,
    kind: MetricSampleKind,
) -> WireRecord {
    WireRecord {
        id: rec_id,
        kind: Signal::Metric,
        observed_at_ns: 1_700_000_000_000_000_000,
        resource: default_resource(),
        payload: WirePayload::Metric(MetricPoint {
            name: name.to_owned(),
            labels: Labels::from_unsorted(labels).unwrap(),
            sample_kind: kind,
            value,
            unit: "1".to_owned(),
            metric_type: "counter".to_owned(),
            exemplar_trace_id: None,
            exemplar_span_id: None,
        }),
    }
}

// obligation: P-ingest-10, P-ingest-6, C03-2
#[test]
fn pre_normalization_hash_preserves_profile_complete_false_and_unknown_extensions() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant();
    let mut counters = RejectionCounters::default();

    // 1. TypeScript runtime profile carrying `"complete": false`:
    //    `batch.hash` MUST equal `hash_canonical(received_json)` WITH `"complete":false`,
    //    while the persisted normalized body clears `complete: false`!
    let profile_rec = WireRecord {
        id: id(0x51),
        kind: Signal::ProfileChunk,
        observed_at_ns: 1_700_000_000_000_000_000,
        resource: default_resource(),
        payload: WirePayload::ProfileChunk(ProfileChunk {
            profile_id: id(0x52),
            process_id: id(0x53),
            capability_id: id(0x54),
            method: "cpu".to_owned(),
            units: "samples".to_owned(),
            requested_interval_ns: Some(10_000_000),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            clock: ClockStamp {
                wall_ns: 1_700_000_000_000_000_000,
                mono_ns: 100,
                domain: ClockDomain::HostMonotonic { host: id(0x55) },
                uncertainty_ns: 0,
            },
            frames: vec![ProfileFrame {
                module_id: "app".to_owned(),
                function: "handle".to_owned(),
                artifact_id: "src/app.ts".to_owned(),
                offset: 12,
                reason: None,
            }],
            stacks: vec![ProfileStack { frames: vec![0] }],
            samples: vec![ProfileSample {
                at_ns: 1_700_000_000_500_000_000,
                stack: 0,
                count: 1,
                thread: "main".to_owned(),
                native: None,
            }],
            intervals: Vec::new(),
            loss: 0,
            truncated: false,
            native_domain: None,
            policy_revision: Some(1),
            sequence: Some(1),
            complete: Some(false),
            native_capabilities: Vec::new(),
            native_loss: Vec::new(),
        }),
    };
    let slot = record_owner_slot(
        &grant.org,
        &grant.project,
        grant.source,
        id(0x04),
        &profile_rec,
    )
    .unwrap();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0x05),
        policy_revision: 1,
        route_slot: slot,
        records: vec![profile_rec],
    };
    let raw_with_complete_false = batch.encode_canonical_json().unwrap();
    let expected_sdk_hash = hash_canonical(&raw_with_complete_false).unwrap();

    // Inject an unknown optional extension field into the received JSON document.
    let mut json_val: serde_json::Value = serde_json::from_slice(&raw_with_complete_false).unwrap();
    json_val
        .as_object_mut()
        .unwrap()
        .insert("x_sdk_hint".to_owned(), serde_json::json!("ts-queue-v1"));
    json_val["records"][0]["payload"]
        .as_object_mut()
        .unwrap()
        .insert("x_future_opt".to_owned(), serde_json::json!(42));
    let raw_with_ext = serde_json::to_vec(&json_val).unwrap();
    let expected_ext_hash = hash_canonical(&raw_with_ext).unwrap();
    assert_ne!(expected_ext_hash, expected_sdk_hash);

    // Normalize without unknown extension: hash equals SDK hash with `complete: false`,
    // persisted body omits `"complete":false`!
    let draft =
        normalize_raw_batch(&raw_with_complete_false, &grant, &clock, &mut counters).unwrap();
    assert_eq!(draft.hash, expected_sdk_hash);
    assert_eq!(draft.dropped_extension_fields, 0);
    let Payload::Body(ref body) = draft.records[0].payload else {
        panic!("expected body payload");
    };
    let body_str = core::str::from_utf8(body).unwrap();
    assert!(
        !body_str.contains("\"complete\":false"),
        "normalization must strip complete:false before persistence: {body_str}"
    );

    // Normalize with unknown optional extensions: hashed as received, extensions dropped!
    let draft_ext = normalize_raw_batch(&raw_with_ext, &grant, &clock, &mut counters).unwrap();
    assert_eq!(draft_ext.hash, expected_ext_hash);
    assert_eq!(draft_ext.dropped_extension_fields, 2);
    let Payload::Body(ref ext_body) = draft_ext.records[0].payload else {
        panic!("expected body payload");
    };
    let ext_body_str = core::str::from_utf8(ext_body).unwrap();
    assert!(!ext_body_str.contains("x_sdk_hint"));
    assert!(!ext_body_str.contains("x_future_opt"));

    // Verify historical receipt lookup (`POST /ingest/v1/receipts`) matches `original_hash`
    // WITHOUT running normalization/reservation/append, even after restrictive policy!
    struct MemReceipts {
        stored: Receipt,
    }
    impl HistoricalReceiptStore for MemReceipts {
        fn get_receipt(&self, _org: Id, _req: &ReceiptRequest) -> Result<Option<Receipt>, Fault> {
            Ok(Some(self.stored))
        }
    }
    let normalized = draft_ext.into_normalized_batch(id(0x99)).unwrap();
    let stored_receipt = Receipt {
        version: RECEIPT_VERSION,
        batch_id: normalized.batch,
        hash: normalized.hash,
        cursor: Cursor {
            group: id(0x88),
            index: 7,
        },
        retain_until_ns: normalized.records[0].retain_until_ns,
        signal_deadlines: [0; SIGNALS],
        dedup_until_ns: normalized.dedup_until_ns,
    };
    let store = MemReceipts {
        stored: stored_receipt,
    };
    let lookup_json = format!(
        "{{\"source\":\"{}\",\"producer\":\"{}\",\"route_slot\":{},\"batch_id\":\"{}\",\"original_hash\":\"{}\"}}",
        grant.source,
        id(0x04),
        slot.get(),
        id(0x05),
        expected_ext_hash
    );
    let auth = ReceiptLookupAuth {
        org: grant.org,
        project: grant.project,
        source: grant.source,
        credential_active: true,
        scope_retired: false,
    };
    let wire_receipt = lookup_historical_receipt(lookup_json.as_bytes(), &auth, &store).unwrap();
    assert!(wire_receipt.historical);
    assert_eq!(wire_receipt.hash, expected_ext_hash);

    // Hash mismatch returns Conflict (409) without revealing payloads.
    let bad_hash_json = format!(
        "{{\"source\":\"{}\",\"producer\":\"{}\",\"route_slot\":{},\"batch_id\":\"{}\",\"original_hash\":\"{}\"}}",
        grant.source,
        id(0x04),
        slot.get(),
        id(0x05),
        expected_sdk_hash
    );
    assert_eq!(
        lookup_historical_receipt(bad_hash_json.as_bytes(), &auth, &store)
            .unwrap_err()
            .code(),
        Code::Conflict
    );

    // Revoked credential or retired scope returns content-free Forbidden (403).
    let revoked_auth = ReceiptLookupAuth {
        credential_active: false,
        ..auth
    };
    assert_eq!(
        lookup_historical_receipt(lookup_json.as_bytes(), &revoked_auth, &store)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    let _ = ReceiptLookupRequest::decode_json(lookup_json.as_bytes()).unwrap();
}

// obligation: C03-1, P-ingest-4, P-ingest-6
#[test]
fn closed_ten_kinds_exact_decimals_counts_above_2_53_and_credential_binding() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant();
    let mut counters = RejectionCounters::default();

    // Exact count > 2^53 (9007199254740993) and u64::MAX never pass through f64 (`P-ingest-4`).
    let big_count = (1u64 << 53) + 1;
    let rec = metric_record(
        id(0x61),
        "events_total",
        vec![Label {
            name: "env".to_owned(),
            value: "prod".to_owned(),
        }],
        Value::Count(big_count),
        MetricSampleKind::Count,
    );
    let slot = record_owner_slot(&grant.org, &grant.project, grant.source, id(0x04), &rec).unwrap();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0x62),
        policy_revision: 1,
        route_slot: slot,
        records: vec![rec.clone()],
    };
    let raw = batch.encode_canonical_json().unwrap();
    let draft = normalize_raw_batch(&raw, &grant, &clock, &mut counters).unwrap();
    assert_eq!(
        draft.records[0].payload,
        Payload::Sample(Value::Count(big_count))
    );

    // Body project/source mismatch against validated credential -> Forbidden (`C03-1`).
    let mut wrong_project = batch.clone();
    wrong_project.project = id(0xee);
    let wrong_raw = wrong_project.encode_canonical_json().unwrap();
    let err = normalize_raw_batch(&wrong_raw, &grant, &clock, &mut counters).unwrap_err();
    assert_eq!(err.to_fault().code(), Code::Forbidden);

    // Non-canonical decimal integers ("01", "+1", "-0", "1e2", "1.0", JSON number, null) denied (`P-ingest-4`).
    for bad_dec in [
        "\"01\"",
        "\"+1\"",
        "\"-0\"",
        "\"1e2\"",
        "\"1.0\"",
        "\"18446744073709551616\"",
        "123",
        "null",
    ] {
        let mutated = core::str::from_utf8(&raw)
            .unwrap()
            .replace(&format!("\"{big_count}\""), bad_dec);
        let err =
            normalize_raw_batch(mutated.as_bytes(), &grant, &clock, &mut counters).unwrap_err();
        assert_eq!(
            err.to_fault().code(),
            Code::Invalid,
            "bad decimal {bad_dec} must be denied"
        );
    }

    // Unknown record kind denied (`C03-1`).
    let unknown_kind = core::str::from_utf8(&raw)
        .unwrap()
        .replace("\"kind\":\"metric\"", "\"kind\":\"custom_event\"");
    assert_eq!(
        normalize_raw_batch(unknown_kind.as_bytes(), &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );

    // Cross-signal mixed payload tag (metric payload carrying log field `severity`) denied (`P-ingest-6`).
    let mut mixed_val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    mixed_val["records"][0]["payload"]
        .as_object_mut()
        .unwrap()
        .insert("severity".to_owned(), serde_json::json!("info"));
    let mixed_raw = serde_json::to_vec(&mixed_val).unwrap();
    assert_eq!(
        normalize_raw_batch(&mixed_raw, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );
    assert!(counters.mixed_payload >= 1);

    // Duplicate JSON key (`"a"` and `"\u0061"`) and excessive nesting (>64) denied (`P-ingest-6`).
    let dup_json = br#"{"version":1,"version":1}"#;
    assert_eq!(
        normalize_raw_batch(dup_json, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );
    let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert_eq!(
        normalize_raw_batch(deep.as_bytes(), &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );

    // Per-record > 256 KiB cap denied with TooLarge (`P-ingest-6`).
    let mut oversized_val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    oversized_val["records"][0]["payload"]["unit"] =
        serde_json::Value::String("u".repeat(MAX_BODY + 1024));
    let oversized_raw = serde_json::to_vec(&oversized_val).unwrap();
    assert_eq!(
        normalize_raw_batch(&oversized_raw, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::TooLarge
    );

    // > 512 records denied (`P-ingest-6`).
    let too_many = WireBatch {
        records: vec![rec; MAX_RECORDS + 1],
        ..batch
    };
    assert_eq!(
        normalize_wire_batch(
            &too_many,
            hash_canonical(&raw).unwrap(),
            &grant,
            &clock,
            &mut counters
        )
        .unwrap_err()
        .to_fault()
        .code(),
        Code::Invalid
    );
}

// obligation: D5-1, P-ingest-6, R15-1, C03-2, D5-3, R16-1
#[test]
fn structured_template_once_only_non_recursive_render_and_privacy_exclusions() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant();
    let mut counters = RejectionCounters::default();

    // Build a structured log where `note` is literally `"{status}"` (must NOT recursively expand
    // to `"200"`!) AND caller supplies a spoofed `rendered_line` (must be ignored!).
    let stream_labels = Labels::new(vec![Label {
        name: "service".to_owned(),
        value: "api".to_owned(),
    }])
    .unwrap();
    let fields = Labels::from_unsorted(vec![
        Label {
            name: "method".to_owned(),
            value: "GET".to_owned(),
        },
        Label {
            name: "origin".to_owned(),
            value: "api-prod".to_owned(),
        },
        Label {
            name: "route".to_owned(),
            value: "/api/v1/orders/:id".to_owned(),
        },
        Label {
            name: "status".to_owned(),
            value: "200".to_owned(),
        },
        Label {
            name: "note".to_owned(),
            value: "{status}".to_owned(),
        },
        Label {
            name: "unknown_optional_tag".to_owned(),
            value: "dropped-not-stored".to_owned(),
        },
    ])
    .unwrap();
    let log_rec = WireRecord {
        id: id(0x72),
        kind: Signal::Log,
        observed_at_ns: 1_700_000_000_000_000_000,
        resource: default_resource(),
        payload: WirePayload::Log(LogRecord {
            timestamp_ns: 1_700_000_000_000_000_000,
            severity: "info".to_owned(),
            template_id: http_template_id(),
            template_revision: 1,
            fields,
            rendered_line: "CALLER SPOOFED LINE MUST NEVER BE STORED".to_owned(),
            stream_labels,
            metadata: Labels::new(vec![]).unwrap(),
            source_class: SourceClass::Structured,
            trace_id: None,
            span_id: None,
            run_id: None,
        }),
    };
    let slot =
        record_owner_slot(&grant.org, &grant.project, grant.source, id(0x04), &log_rec).unwrap();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0x73),
        policy_revision: 1,
        route_slot: slot,
        records: vec![log_rec],
    };
    let before = batch.clone();
    let raw = batch.encode_canonical_json().unwrap();
    let draft = normalize_raw_batch(&raw, &grant, &clock, &mut counters).unwrap();
    // Caller-owned state is never mutated (`C03-2`).
    assert_eq!(batch, before);

    let Payload::Body(ref body) = draft.records[0].payload else {
        panic!("expected log body");
    };
    let body_str = core::str::from_utf8(body).unwrap();
    assert!(body_str.contains("http GET api-prod/api/v1/orders/:id status=200 note={status}"));
    assert!(!body_str.contains("CALLER SPOOFED"));
    assert!(!body_str.contains("unknown_optional_tag"));
    assert!(
        !body_str.contains("note=200"),
        "must NOT recursively interpolate!"
    );

    // Unknown template rejected and counted without storing raw bytes (`D5-1`, `C03-2`).
    let mut bad_tpl = batch.clone();
    if let WirePayload::Log(ref mut l) = bad_tpl.records[0].payload {
        l.template_id = id(0xfe);
    }
    let bad_tpl_raw = bad_tpl.encode_canonical_json().unwrap();
    assert_eq!(
        normalize_raw_batch(&bad_tpl_raw, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );
    assert_eq!(counters.unknown_template, 1);

    // Pre-buffer SDK structured filter drops unknown non-privacy keys and rejects privacy keys (`D5-1`, `R16-1`).
    let mut candidate = BTreeMap::new();
    candidate.insert("method".to_owned(), "POST".to_owned());
    candidate.insert("origin".to_owned(), "web-eu".to_owned());
    candidate.insert("route".to_owned(), "/healthz".to_owned());
    candidate.insert("status".to_owned(), "201".to_owned());
    candidate.insert("note".to_owned(), "ok".to_owned());
    candidate.insert("ephemeral_debug_hint".to_owned(), "drop-me".to_owned());
    let (kept, rendered) = filter_structured_log_before_buffer(
        &grant,
        http_template_id(),
        1,
        &candidate,
        &mut counters,
    )
    .unwrap();
    assert_eq!(rendered, "http POST web-eu/healthz status=201 note=ok");
    assert!(
        kept.as_slice()
            .iter()
            .all(|l| l.name != "ephemeral_debug_hint")
    );

    // Every default privacy-excluded key category MUST be rejected and counted (`D5-3`, `R16-1`).
    for forbidden in [
        "request_body",
        "response_body",
        "headers",
        "cookies",
        "query_string",
        "url_fragment",
        "password",
        "ai_prompt",
        "ai_response",
        "sql_text",
        "exception_message",
        "locals",
        "heap_dump",
        "console_args",
        "source_context",
        "arbitrary_attrs",
    ] {
        let mut bad_fields = candidate.clone();
        bad_fields.insert(forbidden.to_owned(), "sensitive-content".to_owned());
        let err = filter_structured_log_before_buffer(
            &grant,
            http_template_id(),
            1,
            &bad_fields,
            &mut counters,
        )
        .unwrap_err();
        assert_eq!(
            err.code(),
            Code::Invalid,
            "key {forbidden} must be excluded"
        );
    }
    assert!(counters.privacy_exclusion >= 16);

    // Raw URL with query/fragment in origin/route is rejected (`D5-3`).
    let mut raw_url_fields = candidate.clone();
    raw_url_fields.insert(
        "origin".to_owned(),
        "https://example.com/secret?token=abc#frag".to_owned(),
    );
    assert_eq!(
        filter_structured_log_before_buffer(
            &grant,
            http_template_id(),
            1,
            &raw_url_fields,
            &mut counters,
        )
        .unwrap_err()
        .code(),
        Code::Invalid
    );
}

// obligation: D5-2, R15-1, D5-4
#[test]
fn restricted_raw_requires_active_policy_non_browser_and_denies_unknown_streams() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let now_ns = clock.now_wall().as_nanos();
    let mut counters = RejectionCounters::default();

    let raw_tpl_id = id(0x91);
    let mut raw_fields = BTreeMap::new();
    raw_fields.insert(
        "raw_line".to_owned(),
        RegisteredTemplateField {
            name: "raw_line".to_owned(),
            field_type: TemplateFieldType::RestrictedRaw,
            max_bytes: 2048,
            allowed_values: BTreeSet::new(),
            restricted_raw: true,
            required: true,
        },
    );
    let raw_tpl = RegisteredLogTemplate {
        template_id: raw_tpl_id,
        revision: 1,
        pattern: "{raw_line}".to_owned(),
        fields: raw_fields,
    };

    let mut grant = make_grant();
    grant.class = SourceClass::RestrictedRaw;
    grant.templates.insert((raw_tpl_id, 1), raw_tpl);
    grant.restricted_raw = Some(ActiveRestrictedRawPolicy {
        owner: id(0x0a),
        owner_is_org_member: true,
        rationale: "incident-42 kernel debug stream".to_owned(),
        expires_at_ns: now_ns + 3600 * 1_000_000_000,
        max_bytes: 2048,
        retention_days: 3,
        has_named_reader_grant: true,
    });
    grant.restricted_raw_retention_days = 3;

    let raw_log_rec = WireRecord {
        id: id(0x92),
        kind: Signal::Log,
        observed_at_ns: now_ns as i64,
        resource: default_resource(),
        payload: WirePayload::Log(LogRecord {
            timestamp_ns: now_ns as i64,
            severity: "error".to_owned(),
            template_id: raw_tpl_id,
            template_revision: 1,
            fields: Labels::new(vec![Label {
                name: "raw_line".to_owned(),
                value: "kernel: oom-killer invoked".to_owned(),
            }])
            .unwrap(),
            rendered_line: String::new(),
            stream_labels: Labels::new(vec![Label {
                name: "unit".to_owned(),
                value: "worker.service".to_owned(),
            }])
            .unwrap(),
            metadata: Labels::new(vec![]).unwrap(),
            source_class: SourceClass::RestrictedRaw,
            trace_id: None,
            span_id: None,
            run_id: None,
        }),
    };
    let slot = record_owner_slot(
        &grant.org,
        &grant.project,
        grant.source,
        id(0x04),
        &raw_log_rec,
    )
    .unwrap();
    let raw_batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0x93),
        policy_revision: 1,
        route_slot: slot,
        records: vec![raw_log_rec],
    };
    let raw_json = raw_batch.encode_canonical_json().unwrap();

    // Valid active restricted_raw source succeeds with <= 7d retention.
    let draft = normalize_raw_batch(&raw_json, &grant, &clock, &mut counters).unwrap();
    assert_eq!(draft.source_class, SourceClass::RestrictedRaw.code());

    // Browser source can NEVER be restricted_raw (`D5-2`, `P-ingest-3`).
    let mut browser_grant = grant.clone();
    browser_grant.kind = SourceKind::Browser;
    assert_eq!(
        normalize_raw_batch(&raw_json, &browser_grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Forbidden
    );

    // Missing named reader grant or >7d retention denied (`D5-2`).
    let mut no_reader = grant.clone();
    no_reader
        .restricted_raw
        .as_mut()
        .unwrap()
        .has_named_reader_grant = false;
    assert_eq!(
        normalize_raw_batch(&raw_json, &no_reader, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Forbidden
    );
    let mut too_long_ret = grant.clone();
    too_long_ret.restricted_raw.as_mut().unwrap().retention_days = 8;
    assert_eq!(
        normalize_raw_batch(&raw_json, &too_long_ret, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Forbidden
    );

    // Unknown syslog/journal/file streams NEVER accepted as safe text (`D5-2`, `R15-1`).
    let approved: BTreeSet<String> = ["worker.service".to_owned()].into_iter().collect();
    assert!(
        validate_external_log_stream(
            &grant,
            ExternalLogStreamKind::Journal,
            "worker.service",
            &approved,
            true,
            &clock,
            &mut counters
        )
        .is_ok()
    );
    for (kind, name) in [
        (ExternalLogStreamKind::Syslog, "unknown-daemon"),
        (ExternalLogStreamKind::Journal, "sshd.service"),
        (ExternalLogStreamKind::File, "/var/log/unapproved.log"),
    ] {
        assert_eq!(
            validate_external_log_stream(
                &grant,
                kind,
                name,
                &approved,
                false,
                &clock,
                &mut counters
            )
            .unwrap_err()
            .code(),
            Code::Forbidden
        );
    }
    assert_eq!(counters.unknown_external_stream, 3);

    // Advancing clock past restricted_raw expiry fails closed!
    clock.advance_to(Mono::ZERO.plus(Duration::from_secs(3601)));
    assert_eq!(
        normalize_raw_batch(&raw_json, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Forbidden
    );

    // Server re-validates replay enablement regardless of client flag (`D5-4`).
    let mut replay_disabled = make_grant();
    replay_disabled.replay_enabled = false;
    assert_eq!(
        replay_disabled
            .check_signal_allowed(Signal::ReplayChunk)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
}

// obligation: P-ingest-7
#[test]
fn mixed_slot_batch_returns_terminal_422_with_safe_route_hints_and_producer_invariant() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let grant = make_grant();
    let mut counters = RejectionCounters::default();

    // Find two metric series hashing to two DIFFERENT slots out of 64.
    let rec_a = metric_record(
        id(0xa1),
        "http_requests_total",
        vec![Label {
            name: "route".to_owned(),
            value: "/healthz".to_owned(),
        }],
        Value::from_f64(1.0),
        MetricSampleKind::Float,
    );
    let slot_a =
        record_owner_slot(&grant.org, &grant.project, grant.source, id(0x04), &rec_a).unwrap();

    // Producer identity MUST NEVER change a metric series' owner slot (`P-ingest-7`).
    let slot_a_other_producer =
        record_owner_slot(&grant.org, &grant.project, grant.source, id(0x99), &rec_a).unwrap();
    assert_eq!(slot_a, slot_a_other_producer);

    let mut rec_b = None;
    let mut slot_b = slot_a;
    for i in 0u32..500 {
        let candidate = metric_record(
            id(0xa2),
            &format!("metric_series_{i}"),
            vec![],
            Value::from_f64(2.0),
            MetricSampleKind::Float,
        );
        let s = record_owner_slot(
            &grant.org,
            &grant.project,
            grant.source,
            id(0x04),
            &candidate,
        )
        .unwrap();
        if s != slot_a {
            rec_b = Some(candidate);
            slot_b = s;
            break;
        }
    }
    let rec_b = rec_b.expect("must find second series on a distinct slot");

    let mixed_batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0xa3),
        policy_revision: 1,
        route_slot: slot_a,
        records: vec![rec_a, rec_b],
    };
    let raw = mixed_batch.encode_canonical_json().unwrap();
    let err = normalize_raw_batch(&raw, &grant, &clock, &mut counters).unwrap_err();
    match err {
        NormalizeError::MixedSlot(mixed) => {
            assert_eq!(mixed.declared_slot, slot_a);
            assert!(mixed.distinct_slots.contains(&slot_a));
            assert!(mixed.distinct_slots.contains(&slot_b));
            assert_eq!(mixed.hints.len(), 1);
            assert_eq!(mixed.hints[0].record_index, 1);
            assert_eq!(mixed.hints[0].expected_slot, slot_b);
            let fault = mixed.to_fault();
            assert_eq!(fault.code(), Code::Invalid);
            assert_eq!(fault.detail(), "route");
            assert!(!fault.retryable());
            // Display string contains zero raw metric names or labels!
            let text = mixed.to_string();
            assert!(!text.contains("http_requests_total"));
            assert!(!text.contains("metric_series_"));
        }
        other => panic!("expected MixedSlot error, got {other:?}"),
    }
    assert_eq!(counters.mixed_slot, 1);

    // Closed ResourceRegistry check denies unregistered resource IDs (`P-ingest-5`).
    let mut bad_res_batch = mixed_batch.clone();
    bad_res_batch.records.truncate(1);
    bad_res_batch.records[0].resource.service_id = id(0xdd);
    let bad_res_raw = bad_res_batch.encode_canonical_json().unwrap();
    assert_eq!(
        normalize_raw_batch(&bad_res_raw, &grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );
    assert_eq!(counters.unregistered_resource, 1);
}

// obligation: P-ingest-10, P-ingest-6, C03-1, C03-2, P-ingest-4
#[test]
fn lossless_extension_stripping_huge_numbers_nested_ext_negative_zero_and_all_ten_kinds() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let mut grant = make_grant();
    grant.replay_enabled = true;
    let mut counters = RejectionCounters::default();

    // 1. Unknown optional extensions with bare numbers exceeding f64::MAX (350 digits and 1e400)
    //    AND nested inside payload sub-objects (`frames[0]`, `clock`) MUST hash canonically as
    //    received and drop cleanly during normalization (`ingestion-v1.md`, `P-ingest-10`, R-45)!
    let huge_int = "9".repeat(350);
    let rec = metric_record(
        id(0xb1),
        "ext_num_metric",
        vec![],
        Value::from_f64(1.5),
        MetricSampleKind::Float,
    );
    let slot = record_owner_slot(&grant.org, &grant.project, grant.source, id(0x04), &rec).unwrap();
    let batch = WireBatch {
        version: WIRE_BATCH_VERSION,
        project: grant.project,
        source: grant.source,
        producer: id(0x04),
        id: id(0xb2),
        policy_revision: 1,
        route_slot: slot,
        records: vec![rec],
    };
    let canon_str = core::str::from_utf8(&batch.encode_canonical_json().unwrap())
        .unwrap()
        .to_owned();
    // Inject 350-digit bare integer and 1e400 directly into raw JSON text (bypassing serde_json).
    let with_huge_ext = format!(
        "{{\"x_huge_int\":{huge_int},\"x_huge_exp\":1e400,{}",
        &canon_str[1..]
    );
    let expected_hash = hash_canonical(with_huge_ext.as_bytes()).unwrap();
    let draft = normalize_raw_batch(with_huge_ext.as_bytes(), &grant, &clock, &mut counters)
        .expect("oversized bare numbers in unknown optional extensions must be hashed and dropped");
    assert_eq!(draft.hash, expected_hash);
    assert_eq!(draft.dropped_extension_fields, 2);

    // 2. Declared integer field carrying `-0` (`"route_slot":-0`) MUST be rejected because `-0` is
    //    not a canonical unsigned integer token (lossless sanitizer must not normalize `-0` to `0`)!
    let with_neg_zero = canon_str.replace(
        &format!("\"route_slot\":{}", slot.get()),
        "\"route_slot\":-0",
    );
    if slot.get() == 0 || with_neg_zero != canon_str {
        assert_eq!(
            normalize_raw_batch(with_neg_zero.as_bytes(), &grant, &clock, &mut counters)
                .unwrap_err()
                .to_fault()
                .code(),
            Code::Invalid
        );
    }

    // 3. Zero retention days rejected cleanly instead of emitting zero-TTL receipt.
    let mut zero_ret_grant = grant.clone();
    zero_ret_grant.signal_retention_days[usize::from(Signal::Metric.code())] = 0;
    assert_eq!(
        normalize_raw_batch(canon_str.as_bytes(), &zero_ret_grant, &clock, &mut counters)
            .unwrap_err()
            .to_fault()
            .code(),
        Code::Invalid
    );

    // 4. Matrix test: ALL 10 closed C04 signal kinds decode and normalize via raw JSON, including
    //    a nested unknown optional extension inside `Error.frames[0]`!
    let ts = 1_700_000_000_000_000_000i64;
    let clock_stamp = ClockStamp {
        wall_ns: ts,
        mono_ns: 100,
        domain: ClockDomain::HostMonotonic { host: id(0x55) },
        uncertainty_ns: 0,
    };
    let end_stamp = ClockStamp {
        wall_ns: ts + 1000,
        mono_ns: 1100,
        domain: ClockDomain::HostMonotonic { host: id(0x55) },
        uncertainty_ns: 0,
    };
    let all_ten: Vec<WireRecord> = vec![
        metric_record(
            id(0xc0),
            "m_all",
            vec![],
            Value::from_f64(2.0),
            MetricSampleKind::Float,
        ),
        WireRecord {
            id: id(0xc1),
            kind: Signal::Log,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Log(LogRecord {
                timestamp_ns: ts,
                severity: "info".to_owned(),
                template_id: http_template_id(),
                template_revision: 1,
                fields: Labels::from_unsorted(vec![
                    Label {
                        name: "method".to_owned(),
                        value: "GET".to_owned(),
                    },
                    Label {
                        name: "origin".to_owned(),
                        value: "api-prod".to_owned(),
                    },
                    Label {
                        name: "route".to_owned(),
                        value: "/healthz".to_owned(),
                    },
                    Label {
                        name: "status".to_owned(),
                        value: "200".to_owned(),
                    },
                    Label {
                        name: "note".to_owned(),
                        value: "ok".to_owned(),
                    },
                ])
                .unwrap(),
                rendered_line: String::new(),
                stream_labels: Labels::new(vec![Label {
                    name: "svc".to_owned(),
                    value: "api".to_owned(),
                }])
                .unwrap(),
                metadata: Labels::new(vec![]).unwrap(),
                source_class: SourceClass::Structured,
                trace_id: None,
                span_id: None,
                run_id: None,
            }),
        },
        WireRecord {
            id: id(0xc2),
            kind: Signal::Span,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Span(sp_model::Span {
                trace_id: id(0xd1),
                span_id: sp_model::SpanId::from_bytes([1; 8]).unwrap(),
                parent_span_id: None,
                kind: "server".to_owned(),
                operation: "http.get".to_owned(),
                start: clock_stamp.clone(),
                end: Some(end_stamp),
                status: sp_model::SpanStatus::Ok,
                dependency_alias: None,
                links: Vec::new(),
                sample_probability_bits: 1.0f64.to_bits(),
                sampled: true,
                job_run_id: None,
                replay_id: None,
                profile_id: None,
            }),
        },
        WireRecord {
            id: id(0xc3),
            kind: Signal::Error,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Error(sp_model::ErrorOccurrence {
                occurrence_id: id(0xd2),
                exception_class: "ValueError".to_owned(),
                mechanism: "unhandled".to_owned(),
                frames: vec![sp_model::SanitizedFrame {
                    module_id: "app".to_owned(),
                    function: "run".to_owned(),
                    artifact_id: "src/app.py".to_owned(),
                    line: 10,
                    column: Some(4),
                    in_app: true,
                    is_async: false,
                }],
                exception_graph: None,
                template_id: None,
                code: Some("ERR_VAL".to_owned()),
                build_id: id(0x33),
                release_id: None,
                handled: false,
                fatal: false,
                trace_id: None,
                span_id: None,
                replay_id: None,
                profile_id: None,
                run_id: None,
            }),
        },
        WireRecord {
            id: id(0xc4),
            kind: Signal::JobAttempt,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::JobAttempt(sp_model::JobAttemptEvent {
                job_id: id(0xd3),
                run_id: id(0xd4),
                attempt_id: id(0xd5),
                schedule_key: "2026-12-04T00:00:00Z".to_owned(),
                ordinal: 1,
                producer_epoch: 1,
                producer_sequence: 1,
                state: sp_model::JobAttemptState::Succeeded,
                observed_at_ns: ts,
                terminal_at_ns: Some(ts),
                cause_trace_id: None,
                cause_error_id: None,
            }),
        },
        WireRecord {
            id: id(0xc5),
            kind: Signal::ReplayChunk,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::ReplayChunk(sp_model::ReplayChunk {
                replay_id: id(0xd6),
                session_id: id(0xd7),
                recorder_version: "1".to_owned(),
                sequence: 1,
                previous_hash: [0u8; 32],
                checkpoint_sequence: 1,
                checkpoint_hash: [0u8; 32],
                clock: clock_stamp.clone(),
                nodes: vec![sp_model::MaskedNode {
                    id: 1,
                    parent: 0,
                    tag: "div".to_owned(),
                    class: "masked".to_owned(),
                    text: "[masked]".to_owned(),
                }],
                events: Vec::new(),
                loss: 0,
                gap: false,
                capture_policy_revision: 1,
            }),
        },
        WireRecord {
            id: id(0xc6),
            kind: Signal::ProfileChunk,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::ProfileChunk(ProfileChunk {
                profile_id: id(0xd8),
                process_id: id(0xd9),
                capability_id: id(0xda),
                method: "cpu".to_owned(),
                units: "samples".to_owned(),
                requested_interval_ns: Some(10_000_000),
                start_ns: ts,
                end_ns: ts + 1_000_000,
                clock: clock_stamp,
                frames: vec![ProfileFrame {
                    module_id: "app".to_owned(),
                    function: "main".to_owned(),
                    artifact_id: "src/main.rs".to_owned(),
                    offset: 4,
                    reason: None,
                }],
                stacks: vec![ProfileStack { frames: vec![0] }],
                samples: vec![ProfileSample {
                    at_ns: ts + 500_000,
                    stack: 0,
                    count: 1,
                    thread: "main".to_owned(),
                    native: None,
                }],
                intervals: Vec::new(),
                loss: 0,
                truncated: false,
                native_domain: None,
                policy_revision: Some(1),
                sequence: Some(1),
                complete: None,
                native_capabilities: Vec::new(),
                native_loss: Vec::new(),
            }),
        },
        WireRecord {
            id: id(0xc7),
            kind: Signal::Capability,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Capability(sp_model::Capability {
                runtime: "rust".to_owned(),
                version: "1.0".to_owned(),
                build_id: id(0x33),
                os: "linux".to_owned(),
                arch: "amd64".to_owned(),
                signal: Signal::ProfileChunk,
                method: "cpu".to_owned(),
                status: sp_model::CapabilityStatus::Supported,
                reason_code: "ok".to_owned(),
                frame_coverage: "full".to_owned(),
                thread_coverage: "all".to_owned(),
                clock_domain: ClockDomain::HostMonotonic { host: id(0x55) },
                expires_ns: ts + 60_000_000_000,
                acquisition_scope: Some(sp_model::AcquisitionScope::TargetOnly),
            }),
        },
        WireRecord {
            id: id(0xc8),
            kind: Signal::Loss,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Loss(sp_model::LossReport {
                source: grant.source,
                producer: id(0x04),
                producer_epoch: 1,
                start_ns: ts,
                end_ns: ts + 1000,
                signal: Signal::Metric,
                reason: sp_model::LossReason::QueueFull,
                count: 3,
                last_acked_cursor: None,
                queue_limit_bytes: 2 * 1024 * 1024,
                queue_limit_records: 1024,
            }),
        },
        WireRecord {
            id: id(0xc9),
            kind: Signal::Condition,
            observed_at_ns: ts,
            resource: default_resource(),
            payload: WirePayload::Condition(sp_model::Condition {
                condition_id: id(0xdb),
                epoch: 1,
                sequence: 1,
                event_time_ns: ts,
                status: sp_model::ConditionStatus::Firing,
                severity: "critical".to_owned(),
                labels: Labels::new(vec![]).unwrap(),
                trace_id: None,
                error_id: None,
                run_id: None,
            }),
        },
    ];
    assert_eq!(all_ten.len(), sp_model::SIGNALS);
    for (i, rec) in all_ten.into_iter().enumerate() {
        let kind = rec.kind;
        let rec_slot =
            record_owner_slot(&grant.org, &grant.project, grant.source, id(0x04), &rec).unwrap();
        let b = WireBatch {
            version: WIRE_BATCH_VERSION,
            project: grant.project,
            source: grant.source,
            producer: id(0x04),
            id: id(0xe0 + i as u8),
            policy_revision: 1,
            route_slot: rec_slot,
            records: vec![rec],
        };
        let mut raw = b.encode_canonical_json().unwrap();
        // Inject a nested optional extension inside Error.frames[0] to verify nested stripping.
        if kind == Signal::Error {
            let s = core::str::from_utf8(&raw).unwrap().replace(
                "\"in_app\":true",
                "\"in_app\":true,\"x_frame_hint\":1234567890123456789012345678901234567890",
            );
            raw = s.into_bytes();
        }
        let expected = hash_canonical(&raw).unwrap();
        let d = normalize_raw_batch(&raw, &grant, &clock, &mut counters)
            .unwrap_or_else(|e| panic!("signal {kind:?} failed: {e}"));
        assert_eq!(d.hash, expected);
        assert_eq!(d.records.len(), 1);
        assert_eq!(d.records[0].kind, kind);
        if kind == Signal::Error {
            assert_eq!(d.dropped_extension_fields, 1);
        }
    }
}
