// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 3 fuzz target (`I-g3-1`): bounded gzip decompression, lossless `StrictJson` canonical
//! hashing, 10-kind batch normalization, capture policy decoding, Prometheus Remote Write v1/v2
//! snappy+protobuf, OpenMetrics, Loki push (JSON + snappy protobuf), and condition webhook.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use libfuzzer_sys::fuzz_target;
use sp_control::registry::SourceKind;
use sp_ingest::{
    AdapterLimits, AdapterProfile, CapturePolicyEnvelope, LokiEncoding, LokiMapping,
    ReceiptLookupRequest, RegisteredLogTemplate, RegisteredTemplateField, RejectionCounters,
    RemoteWriteEncoding, ResourceRegistry, SourceFenceState, SourceGrant, TemplateFieldType,
    decode_body, decode_condition_webhook, decode_loki_push, decode_openmetrics,
    decode_remote_write, decompress_gzip_bounded, normalize_raw_batch, snappy_decode_bounded,
};
use sp_model::{
    Id, Labels, SIGNALS, Signal, SourceClass, WireResource, canonicalize, hash_canonical, validate,
};
use sp_sim::{SimClock, Wall};

fn fuzz_source_grant(
    org: Id,
    project: Id,
    source: Id,
    template_id: Id,
    svc: Id,
    env: Id,
    bld: Id,
) -> SourceGrant {
    let mut allowed_signals = BTreeSet::new();
    for sig in [
        Signal::Metric,
        Signal::Log,
        Signal::Span,
        Signal::Error,
        Signal::JobAttempt,
        Signal::ReplayChunk,
        Signal::ProfileChunk,
        Signal::Capability,
        Signal::Loss,
        Signal::Condition,
    ] {
        allowed_signals.insert(sig);
    }
    let mut res = ResourceRegistry::default();
    res.service_ids.insert(svc);
    res.environment_ids.insert(env);
    res.build_ids.insert(bld);
    res.instance_pseudonyms.insert("fuzz-inst-01".to_owned());

    let mut fields = BTreeMap::new();
    fields.insert(
        "msg".to_owned(),
        RegisteredTemplateField {
            name: "msg".to_owned(),
            field_type: TemplateFieldType::String,
            max_bytes: 256,
            allowed_values: BTreeSet::new(),
            restricted_raw: false,
            required: false,
        },
    );
    let mut templates = BTreeMap::new();
    templates.insert(
        (template_id, 1),
        RegisteredLogTemplate {
            template_id,
            revision: 1,
            pattern: "{msg}".to_owned(),
            fields,
        },
    );

    SourceGrant {
        org,
        project,
        source,
        source_name: "fuzz-src".to_owned(),
        kind: SourceKind::Private,
        class: SourceClass::Structured,
        policy_epoch: 1,
        policy_revision: 1,
        policy_hash: [0x11; 32],
        enabled: true,
        fence: SourceFenceState {
            control_policy_epoch: 1,
            data_group_fenced_epoch: 1,
            closing: false,
        },
        credential_active: true,
        scope_retired: false,
        allowed_signals,
        replay_enabled: true,
        resource_registry: res,
        approved_labels: BTreeMap::new(),
        approved_origin_aliases: BTreeSet::new(),
        approved_path_templates: BTreeSet::new(),
        approved_operations: BTreeSet::new(),
        approved_dependencies: BTreeSet::new(),
        approved_error_codes: BTreeSet::new(),
        templates,
        restricted_raw: None,
        signal_retention_days: [7; SIGNALS],
        restricted_raw_retention_days: 7,
        byte_cap: 16 * 1024 * 1024,
        series_cap: 10_000,
        field_cap: 1_000,
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Bounded gzip & snappy decompression (must never OOM or panic on bombs/garbage).
    let _ = decompress_gzip_bounded(data, 64 * 1024, 64 * 1024);
    let _ = decode_body(data, Some("gzip"));
    let _ = snappy_decode_bounded(data, 64 * 1024);

    // 2. Lossless StrictJson validator / canonicalizer / pre-normalization batch hasher.
    let _ = validate(data);
    if let Ok(canon) = canonicalize(data) {
        let _ = hash_canonical(&canon);
    }
    let _ = hash_canonical(data);
    let _ = CapturePolicyEnvelope::decode_json(data);
    let _ = ReceiptLookupRequest::decode_json(data);

    // 3. 10-kind ingestion normalization and isolated input adapters.
    let org = Id::from_bytes([1u8; 16]).expect("id");
    let project = Id::from_bytes([2u8; 16]).expect("id");
    let source = Id::from_bytes([3u8; 16]).expect("id");
    let producer = Id::from_bytes([4u8; 16]).expect("id");
    let template_id = Id::from_bytes([5u8; 16]).expect("id");
    let svc = Id::from_bytes([6u8; 16]).expect("id");
    let env = Id::from_bytes([7u8; 16]).expect("id");
    let bld = Id::from_bytes([8u8; 16]).expect("id");

    let grant = fuzz_source_grant(org, project, source, template_id, svc, env, bld);
    let clock = SimClock::new(Wall::from_nanos(1_765_000_000_000_000_000));
    let mut counters = RejectionCounters::default();

    let _ = normalize_raw_batch(data, &grant, &clock, &mut counters);

    let profile = AdapterProfile {
        producer,
        resource: WireResource {
            service_id: svc,
            environment_id: env,
            build_id: bld,
            instance_pseudonym: "fuzz-inst-01".to_owned(),
            labels: Labels::new(vec![]).expect("labels"),
        },
        limits: AdapterLimits {
            max_compressed_bytes: 64 * 1024,
            max_decoded_bytes: 64 * 1024,
            max_series: 64,
            max_samples: 256,
            max_labels: 32,
            max_label_name_bytes: 128,
            max_label_value_bytes: 256,
            max_line_bytes: 4096,
            max_streams: 32,
            max_metadata_fields: 32,
            max_buckets: 64,
            max_output_bytes: 256 * 1024,
        },
        default_timestamp_ns: Some(1_765_000_000_000_000_000),
        min_timestamp_ns: None,
        max_timestamp_ns: None,
    };

    let _ = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufSnappyV1,
        data,
        &profile,
        &clock,
    );
    let _ = decode_remote_write(
        &grant,
        RemoteWriteEncoding::ProtobufSnappyV2,
        data,
        &profile,
        &clock,
    );
    let _ = decode_remote_write(&grant, RemoteWriteEncoding::Json, data, &profile, &clock);
    let _ = decode_openmetrics(&grant, data, &profile, &clock);

    let loki_map = LokiMapping {
        template_id,
        template_revision: 1,
        line_field: "msg".to_owned(),
        severity: "info".to_owned(),
        allowed_metadata_fields: BTreeSet::new(),
    };
    let _ = decode_loki_push(
        &grant,
        LokiEncoding::Json,
        &loki_map,
        data,
        &profile,
        &clock,
    );
    let _ = decode_loki_push(
        &grant,
        LokiEncoding::JsonGzip,
        &loki_map,
        data,
        &profile,
        &clock,
    );
    let _ = decode_condition_webhook(&grant, data, &profile, &clock);
});
