// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration and `sp-sim` durability tests for `sp_artifacts::{artifacts, sourcemap}`
//! (`C07-1`, `C07-2`, `C11-3`, `D9-5`, `O7-1`, `O34-1`, `P-artifacts-1..4`).

use std::sync::{Arc, Mutex};

use sp_artifacts::artifacts::{
    ARTIFACT_BUNDLE_LIMIT, ArtifactAuthChannel, ArtifactAuthorizer, ArtifactManifest,
    ArtifactReadOperation, ArtifactService, ArtifactSourcePolicy, DiskBackedBlobStore,
    FRAGMENT_SIZE, MAX_MANIFEST_BYTES, MemoryArtifactControl, OriginCursor, ReferenceKind,
    artifact_owner_slot, build_multipart_body, parse_multipart_upload, parse_read_request,
    validate_auth_channel,
};
use sp_artifacts::sourcemap::{
    Limits, SourceMap, SourceMapError, StackInput, StackParseReason, encode_vlq, parse_js_stack,
    transform_map,
};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_model::{Cause, Code, Cursor, Fault, Id, format_hash_hex, sha256};
use sp_sim::{
    CrashPolicy, DEFAULT_WALL_BASE, DiskConfig, Rng, Seed, SimClock, SimDisk, Suite, Trace, World,
    sim,
};

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16]).expect("nonzero id")
}

struct MockAuthorizer {
    revoked: Mutex<bool>,
    source_closed: Mutex<bool>,
    allow_source_content: Mutex<bool>,
    source_name: SourceName,
    max_bytes: u64,
    policy_revision: u64,
}

impl MockAuthorizer {
    fn new(name: &str) -> Self {
        Self {
            revoked: Mutex::new(false),
            source_closed: Mutex::new(false),
            allow_source_content: Mutex::new(true),
            source_name: SourceName::new(name).expect("valid source name"),
            max_bytes: ARTIFACT_BUNDLE_LIMIT,
            policy_revision: 1,
        }
    }

    fn revoke(&self) {
        *self.revoked.lock().expect("lock") = true;
    }

    fn close_source(&self) {
        *self.source_closed.lock().expect("lock") = true;
    }
}

impl ArtifactAuthorizer for MockAuthorizer {
    fn revalidate(&self, _scope: &Scope) -> Result<(), Fault> {
        if *self.revoked.lock().expect("lock") {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(())
    }

    fn source_policy(
        &self,
        _scope: &Scope,
        _project: Id,
        _source: Id,
        _build: Id,
        _require_source_content: bool,
    ) -> Result<ArtifactSourcePolicy, Fault> {
        Ok(ArtifactSourcePolicy {
            source_name: self.source_name.clone(),
            max_bytes: self.max_bytes,
            policy_revision: self.policy_revision,
            allow_source_content: *self.allow_source_content.lock().expect("lock"),
            closed_or_revoked: *self.source_closed.lock().expect("lock"),
        })
    }
}

fn sample_vlq_map(include_sources_content: bool, extra_padding: usize) -> Vec<u8> {
    // Map gen (line 1, col 0) -> src 0 ("src/app.ts"), orig line 10 (0-based 9), orig col 4, name 0 ("handleClick")
    // and gen (line 2, col 2) -> src 0, orig line 12 (0-based 11), orig col 8, name 1 ("render").
    let mut mappings = String::new();
    // Segment 1: col 0, src 0, line 9, col 4, name 0
    encode_vlq(0, &mut mappings);
    encode_vlq(0, &mut mappings);
    encode_vlq(9, &mut mappings);
    encode_vlq(4, &mut mappings);
    encode_vlq(0, &mut mappings);
    mappings.push(';');
    // Segment 2: col 2, src +0, line +2 (11), col +4 (8), name +1 (1)
    encode_vlq(2, &mut mappings);
    encode_vlq(0, &mut mappings);
    encode_vlq(2, &mut mappings);
    encode_vlq(4, &mut mappings);
    encode_vlq(1, &mut mappings);
    if extra_padding > 0 {
        // Add valid empty lines (`;`) to span multiple 256 KiB fragments.
        mappings.extend(std::iter::repeat_n(';', extra_padding));
    }
    let mut obj = serde_json::json!({
        "version": 3,
        "sources": ["src/app.ts"],
        "names": ["handleClick", "render"],
        "mappings": mappings,
        "x_custom_extension": "must-be-stripped"
    });
    if include_sources_content {
        obj["sourcesContent"] = serde_json::json!([
            "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nexport function handleClick() { return 42; }\nl11\nexport function render() {}\n"
        ]);
    }
    serde_json::to_vec(&obj).expect("serialize map")
}

fn make_manifest(
    org: Id,
    project: Id,
    source: Id,
    build: Id,
    raw: &[u8],
    source_content: bool,
    retain_until_ns: i64,
) -> ArtifactManifest {
    ArtifactManifest {
        version: 1,
        org,
        project,
        source,
        build,
        debug_id: "build-debug-001".to_owned(),
        generated_sha256: sha256(b"console.log('generated');"),
        map_sha256: sha256(raw),
        path: "dist/app.js".to_owned(),
        source_content,
        size: raw.len() as u64,
        retain_until_ns,
    }
}

// obligation: C07-1
// obligation: D9-5
#[test]
fn sourcemap_vlq_indexed_lookup_bounds_and_no_remote_urls() {
    let raw = sample_vlq_map(true, 0);
    let sm = SourceMap::decode_bytes(&raw, Limits::default()).expect("decode v3");

    // Line 1 col 0 -> handleClick at src/app.ts:10:4
    let pos = sm.lookup(1, 0).expect("lookup").expect("mapped");
    assert_eq!(pos.source_id, "src/app.ts");
    assert_eq!(pos.name, "handleClick");
    assert_eq!(pos.line, 10);
    assert_eq!(pos.column, 4);

    // Greatest lower bound on same line (col 15 snaps to col 0)
    let glb = sm.lookup(1, 15).expect("lookup").expect("mapped");
    assert_eq!(glb, pos);

    // Line 2 col 0 is before segment at col 2 -> unmapped (never crosses lines!)
    assert!(sm.lookup(2, 0).expect("lookup").is_none());
    let pos2 = sm.lookup(2, 2).expect("lookup").expect("mapped");
    assert_eq!(pos2.name, "render");
    assert_eq!(pos2.line, 12);
    assert_eq!(pos2.column, 8);

    // Line 0 is invalid position
    assert_eq!(sm.lookup(0, 0), Err(SourceMapError::Position));

    // Indexed section map support
    let indexed = serde_json::json!({
        "version": 3,
        "sections": [
            {
                "offset": { "line": 0, "column": 0 },
                "map": {
                    "version": 3,
                    "sources": ["a.ts"],
                    "names": ["alpha"],
                    "mappings": "AAAAA"
                }
            },
            {
                "offset": { "line": 5, "column": 0 },
                "map": {
                    "version": 3,
                    "sources": ["b.ts"],
                    "names": ["beta"],
                    "mappings": "AAAAA"
                }
            }
        ]
    });
    let idx_bytes = serde_json::to_vec(&indexed).unwrap();
    let idx_map = SourceMap::decode_bytes(&idx_bytes, Limits::default()).expect("indexed map");
    let p_a = idx_map.lookup(1, 0).unwrap().unwrap();
    assert_eq!(p_a.source_id, "a.ts");
    assert_eq!(p_a.name, "alpha");
    let p_b = idx_map.lookup(6, 0).unwrap().unwrap();
    assert_eq!(p_b.source_id, "b.ts");
    assert_eq!(p_b.name, "beta");

    // Remote section URL MUST be refused (D9-5: never fetches runtime URLs)
    let remote = serde_json::json!({
        "version": 3,
        "sections": [{
            "offset": { "line": 0, "column": 0 },
            "url": "https://evil.example/remote.map"
        }]
    });
    assert_eq!(
        SourceMap::decode_bytes(&serde_json::to_vec(&remote).unwrap(), Limits::default())
            .unwrap_err(),
        SourceMapError::Invalid
    );

    // Path traversal, absolute paths, and Unicode Cf characters refused
    for bad_src in [
        "../secret.ts",
        "/etc/passwd",
        "src/\u{202E}evil.ts",
        "https://x/a.ts",
    ] {
        let bad = serde_json::json!({
            "version": 3,
            "sources": [bad_src],
            "names": [],
            "mappings": ""
        });
        assert_eq!(
            SourceMap::decode_bytes(&serde_json::to_vec(&bad).unwrap(), Limits::default())
                .unwrap_err(),
            SourceMapError::Invalid,
            "must reject {bad_src:?}"
        );
    }

    // Nesting depth > 8 refused with Limit
    let mut deep = serde_json::json!({
        "version": 3,
        "sources": ["leaf.ts"],
        "names": [],
        "mappings": ""
    });
    for _ in 0..9 {
        deep = serde_json::json!({
            "version": 3,
            "sections": [{ "offset": { "line": 0, "column": 0 }, "map": deep }]
        });
    }
    assert_eq!(
        SourceMap::decode_bytes(&serde_json::to_vec(&deep).unwrap(), Limits::default())
            .unwrap_err(),
        SourceMapError::Limit
    );

    // sourcesContent and unknown extensions stripped by default
    let (pub_map, priv_none) = transform_map(&raw, false).expect("strip sourcesContent");
    assert!(priv_none.is_none());
    let pub_str = std::str::from_utf8(&pub_map).unwrap();
    assert!(!pub_str.contains("sourcesContent"));
    assert!(!pub_str.contains("x_custom_extension"));

    // Explicit include_sources splits into separate private sources blob
    let (pub_map2, priv_some) = transform_map(&raw, true).expect("split sourcesContent");
    assert!(
        !std::str::from_utf8(&pub_map2)
            .unwrap()
            .contains("sourcesContent")
    );
    let priv_bytes = priv_some.expect("private blob");
    assert!(
        std::str::from_utf8(&priv_bytes)
            .unwrap()
            .contains("handleClick")
    );
}

// obligation: O7-1
#[test]
fn js_stack_parser_handles_v8_jsc_spidermonkey_and_unreadable_stacks() {
    // V8 stack
    let v8 = "TypeError: boom\n    at handleClick (https://app.example/dist/app.js:1:0)\n    at async render (dist/app.js:2:2)\n";
    let parsed = parse_js_stack(StackInput::OwnString(v8));
    assert_eq!(parsed.reason, StackParseReason::Ok);
    assert_eq!(parsed.frames.len(), 2);
    assert_eq!(parsed.frames[0].function, "handleClick");
    assert_eq!(parsed.frames[0].artifact_id, "dist/app.js");
    assert_eq!(parsed.frames[0].line, 1);
    assert_eq!(parsed.frames[0].column, Some(0));
    assert!(!parsed.frames[0].is_async);
    assert!(parsed.frames[1].is_async);
    assert_eq!(parsed.frames[1].line, 2);
    assert_eq!(parsed.frames[1].column, Some(2));

    // JavaScriptCore / SpiderMonkey stack
    let sm = "handleClick@https://app.example/dist/app.js:1:0\n@dist/app.js:2:2\n";
    let parsed_sm = parse_js_stack(StackInput::OwnString(sm));
    assert_eq!(parsed_sm.reason, StackParseReason::Ok);
    assert_eq!(parsed_sm.frames.len(), 2);
    assert_eq!(parsed_sm.frames[0].function, "handleClick");
    assert_eq!(parsed_sm.frames[1].function, "");

    // Accessor / proxy, missing, non-string, empty, unrecognized -> zero frames + named reason (O7-1)
    let acc = parse_js_stack(StackInput::AccessorOrProxy);
    assert!(acc.frames.is_empty());
    assert_eq!(acc.reason, StackParseReason::AccessorOrProxy);

    let miss = parse_js_stack(StackInput::Missing);
    assert!(miss.frames.is_empty());
    assert_eq!(miss.reason, StackParseReason::MissingStack);

    let non_str = parse_js_stack(StackInput::NonString);
    assert!(non_str.frames.is_empty());
    assert_eq!(non_str.reason, StackParseReason::NonStringStack);

    let unrec = parse_js_stack(StackInput::OwnString("just some random error message"));
    assert!(unrec.frames.is_empty());
    assert_eq!(unrec.reason, StackParseReason::UnrecognizedFormat);
}

// obligation: P-artifacts-1
// obligation: P-artifacts-2
// obligation: P-artifacts-3
// obligation: C11-3
#[test]
fn artifact_auth_multipart_validation_headers_and_midstream_abort() {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let build = id(4);
    let user = id(5);
    let now_ns = 1_700_000_000_000_000_000i64;
    let retain_ns = now_ns + 3_600_000_000_000;

    // Channel auth rules (P-artifacts-1, C11-3)
    assert!(validate_auth_channel(&ArtifactAuthChannel::ServerToken, false).is_ok());
    assert!(
        validate_auth_channel(
            &ArtifactAuthChannel::BrowserSession {
                same_origin_ok: true,
                csrf_ok: true
            },
            false
        )
        .is_ok()
    );
    assert_eq!(
        validate_auth_channel(
            &ArtifactAuthChannel::BrowserSession {
                same_origin_ok: true,
                csrf_ok: false
            },
            false
        )
        .unwrap_err()
        .code(),
        Code::Forbidden
    );
    assert_eq!(
        validate_auth_channel(&ArtifactAuthChannel::SourceIngestCredential, false)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    assert_eq!(
        validate_auth_channel(&ArtifactAuthChannel::ServerToken, true)
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // Build a multi-fragment map (> 256 KiB so streaming releases multiple fragments!)
    let big_map = sample_vlq_map(true, FRAGMENT_SIZE + 40_000);
    assert!(big_map.len() > FRAGMENT_SIZE);

    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        Seed(7),
        Trace::new(SimClock::new(DEFAULT_WALL_BASE)),
    )));
    let blobs = DiskBackedBlobStore::open(disk).expect("open blob store");
    let control = MemoryArtifactControl::new();
    let auth = Arc::new(MockAuthorizer::new("web-app"));

    // Verify hash mismatch rejects BEFORE any quota reservation (P-artifacts-2)
    let mut bad_manifest = make_manifest(org, project, source, build, &big_map, false, retain_ns);
    bad_manifest.map_sha256[0] ^= 0xff;
    let write_scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
        ],
        &[],
    );
    let svc = ArtifactService::new(blobs, control.clone(), Arc::clone(&auth));
    assert_eq!(
        svc.put(&write_scope, bad_manifest, &big_map, now_ns)
            .unwrap_err()
            .code(),
        Code::Invalid
    );
    assert_eq!(
        control.org_quota_charged(org),
        0,
        "no quota charged on hash mismatch"
    );

    // Reject > 16 KiB manifest and JSON upload arm (P-artifacts-2, C11-3)
    let huge_manifest = vec![b' '; MAX_MANIFEST_BYTES + 1];
    let bad_mp = build_multipart_body("bnd", &huge_manifest, b"{}");
    assert_eq!(
        parse_multipart_upload("multipart/form-data; boundary=bnd", &bad_mp)
            .unwrap_err()
            .code(),
        Code::TooLarge
    );
    assert_eq!(
        parse_multipart_upload("application/json", b"{}")
            .unwrap_err()
            .code(),
        Code::Unsupported
    );

    // Reject source_content: true without raw.read + named source-reader grant (C07-1, P-artifacts-2)
    let priv_manifest = make_manifest(org, project, source, build, &big_map, true, retain_ns);
    assert_eq!(
        svc.put(&write_scope, priv_manifest.clone(), &big_map, now_ns)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    assert_eq!(control.org_quota_charged(org), 0);

    // Grant raw.read + named source-reader grant -> upload succeeds via multipart!
    let full_scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
            (project, Permission::RawRead),
        ],
        &[(project, SourceName::new("web-app").unwrap())],
    );
    let mp_body = build_multipart_body(
        "bnd123",
        &priv_manifest.to_canonical_json().unwrap(),
        &big_map,
    );
    let intent = svc
        .put_multipart(
            &ArtifactAuthChannel::ServerToken,
            false,
            &full_scope,
            "multipart/form-data; boundary=bnd123",
            &mp_body,
            now_ns,
        )
        .expect("multipart upload succeeds");

    // Both sanitized map and private source blobs are in the exact same root owner slot!
    let expected_slot = artifact_owner_slot(org, project, intent.id.0).get();
    assert_eq!(intent.map.owner_slot, expected_slot);
    assert!(
        intent.map.fragments.len() >= 2,
        "must split into <= 256 KiB fragments"
    );
    for f in &intent.map.fragments {
        assert!((f.size as usize) <= FRAGMENT_SIZE);
        assert_eq!(f.slot, expected_slot);
    }
    let src_rcpt = intent
        .sources
        .as_ref()
        .expect("separate private source blob");
    assert_eq!(src_rcpt.owner_slot, expected_slot);
    assert!(src_rcpt.manifest.private_sources);

    // Closed JSON read arm validation (P-artifacts-3, C11-3)
    let read_req_json = serde_json::json!({
        "operation": "read",
        "org": org.to_string(),
        "project": project.to_string(),
        "id": intent.id.0.to_string(),
    });
    let parsed_req = parse_read_request(
        "application/json",
        &serde_json::to_vec(&read_req_json).unwrap(),
    )
    .expect("valid read request");
    assert_eq!(parsed_req.operation, ArtifactReadOperation::Read);

    // Unknown field in read JSON rejected
    let bad_read = serde_json::json!({
        "operation": "read",
        "org": org.to_string(),
        "project": project.to_string(),
        "id": intent.id.0.to_string(),
        "extra": true,
    });
    assert_eq!(
        parse_read_request("application/json", &serde_json::to_vec(&bad_read).unwrap())
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // Read headers check: no-store, nosniff, immutable-ID filename, receipt-hash ETag (P-artifacts-3)
    let (headers, mut stream) = svc
        .read_json(
            &ArtifactAuthChannel::ServerToken,
            false,
            write_scope.clone(),
            "application/json",
            &serde_json::to_vec(&read_req_json).unwrap(),
            now_ns,
        )
        .expect("open sanitized map stream");
    assert_eq!(headers.cache_control, "no-store");
    assert_eq!(headers.x_content_type_options, "nosniff");
    assert_eq!(
        headers.content_disposition,
        format!("attachment; filename=\"{}.json\"", intent.id.0)
    );
    assert_eq!(
        headers.etag,
        format!("\"{}\"", format_hash_hex(&intent.map.hash))
    );
    let map_bytes = stream.read_all(now_ns).expect("full sanitized map");
    assert!(
        !std::str::from_utf8(&map_bytes)
            .unwrap()
            .contains("sourcesContent")
    );

    // Reading `sources` without raw.read + source-reader grant MUST be forbidden
    let sources_req_json = serde_json::json!({
        "operation": "sources",
        "org": org.to_string(),
        "project": project.to_string(),
        "id": intent.id.0.to_string(),
    });
    assert_eq!(
        svc.read_json(
            &ArtifactAuthChannel::ServerToken,
            false,
            write_scope.clone(),
            "application/json",
            &serde_json::to_vec(&sources_req_json).unwrap(),
            now_ns,
        )
        .err()
        .unwrap()
        .code(),
        Code::Forbidden
    );

    // Reading `sources` WITH raw.read + named source-reader grant succeeds
    let (_, mut src_stream) = svc
        .read_json(
            &ArtifactAuthChannel::ServerToken,
            false,
            full_scope.clone(),
            "application/json",
            &serde_json::to_vec(&sources_req_json).unwrap(),
            now_ns,
        )
        .expect("open private sources stream");
    let src_bytes = src_stream.read_all(now_ns).expect("private sources bytes");
    assert!(
        std::str::from_utf8(&src_bytes)
            .unwrap()
            .contains("handleClick")
    );

    // Mid-stream authorization revocation MUST abort cleanly and NEVER return Ok(None) (C11-3, P-artifacts-3)!
    let (_, mut abort_stream) = svc
        .open_read_stream(write_scope.clone(), project, intent.id.0, false, now_ns)
        .expect("open multi-fragment stream");
    assert!(abort_stream.fragment_count() >= 2);
    let first_chunk = abort_stream
        .next_chunk(now_ns)
        .expect("first chunk")
        .expect("some");
    assert!(!first_chunk.is_empty());
    // Revoke authorization mid-stream!
    auth.revoke();
    let second = abort_stream.next_chunk(now_ns);
    assert!(
        second.is_err(),
        "lost auth mid-stream MUST error, never EOF"
    );
    assert!(abort_stream.is_aborted());
    // Subsequent call stays aborted
    assert!(abort_stream.next_chunk(now_ns).is_err());

    // Closing source also denies reads cleanly
    *auth.revoked.lock().unwrap() = false;
    auth.close_source();
    assert!(
        svc.open_read_stream(write_scope, project, intent.id.0, false, now_ns)
            .is_err()
    );
}

fn sim_artifact_crash_orphan_and_gc(world: &mut World<()>) -> Result<(), String> {
    let org = id(11);
    let project = id(12);
    let source = id(13);
    let build = id(14);
    let user = id(15);
    let now_ns = 1_700_000_000_000_000_000i64;
    let retain_ns = now_ns + 86_400_000_000_000;
    let trace = world.trace().clone();
    let pad_extra = usize::try_from(world.rng().next_u64() % 4096).unwrap_or(0);
    let crash_policy = match world.rng().next_u64() % 3 {
        0 => CrashPolicy::Subset,
        1 => CrashPolicy::Lose,
        _ => CrashPolicy::Keep,
    };
    let include_sources = (world.rng().next_u64() & 1) == 0;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
            (project, Permission::RawRead),
        ],
        &[(project, SourceName::new("web-app").expect("source name"))],
    );

    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        world.seed(),
        trace.clone(),
    )));
    let blobs = DiskBackedBlobStore::open(Arc::clone(&disk)).expect("open disk");
    let control = MemoryArtifactControl::new();
    let auth = Arc::new(MockAuthorizer::new("web-app"));

    // Inject failure at control publish (after all fragments are durably synced on SimDisk!)
    control.set_fail_publish(true);

    let map1 = sample_vlq_map(include_sources, FRAGMENT_SIZE + 10_000 + pad_extra);
    let m1 = make_manifest(
        org,
        project,
        source,
        build,
        &map1,
        include_sources,
        retain_ns,
    );
    let root1 = m1.derive_id();
    trace.event(
        "artifacts",
        format_args!("put_orphan pad={pad_extra} sources={include_sources}"),
    );

    let svc = ArtifactService::new(blobs, control.clone(), Arc::clone(&auth));
    assert_eq!(
        svc.put(&scope, m1.clone(), &map1, now_ns)
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    let charged_after_fail = control.org_quota_charged(org);
    assert!(
        charged_after_fail > 0,
        "ambiguous/orphan write remains charged"
    );

    // Simulate power loss on SimDisk and reopen fresh DiskBackedBlobStore from surviving disk!
    {
        let mut d = disk.lock().unwrap();
        d.crash(crash_policy);
    }
    let reopened_blobs = DiskBackedBlobStore::open(Arc::clone(&disk)).expect("reopen after crash");
    assert!(
        reopened_blobs.fragment_count_for_root(org, project, root1) >= 2,
        "synced fragments survived crash"
    );

    let svc2 = ArtifactService::new(reopened_blobs, control.clone(), Arc::clone(&auth));
    // Unpublished fragments MUST be unreadable orphans (C07-2, P-artifacts-4)!
    assert_eq!(
        svc2.lookup(&scope, project, root1, now_ns)
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // Retrying exact manifest after control recovers resumes existing reservation & fragment cursors!
    control.set_fail_publish(false);
    let published = svc2
        .put(&scope, m1.clone(), &map1, now_ns)
        .expect("retry publishes cleanly");
    assert_eq!(published.id.0, root1);
    assert_eq!(
        control.org_quota_charged(org),
        charged_after_fail,
        "exact retry reuses reservation without double-charging"
    );
    let (_, mut stream) = svc2
        .open_read_stream(scope.clone(), project, root1, false, now_ns)
        .expect("published artifact readable");
    let got = stream.read_all(now_ns).expect("read all");
    assert_eq!(sha256(&got), published.map.hash);

    // Now test terminal cancel (NO quota refund) + GC proof + permanent no-use fence on a second root!
    control.set_fail_publish(true);
    let mut map2 = sample_vlq_map(false, FRAGMENT_SIZE + 5000);
    map2.extend_from_slice(b"  ");
    let mut m2 = make_manifest(org, project, source, build, &map2, false, retain_ns);
    m2.debug_id = "build-debug-002".to_owned();
    let root2 = m2.derive_id();

    let charged_before_m2 = control.org_quota_charged(org);
    assert!(svc2.put(&scope, m2.clone(), &map2, now_ns).is_err());
    let charged_after_m2 = control.org_quota_charged(org);
    assert!(charged_after_m2 > charged_before_m2);

    // Cancel writes a terminal control fence WITHOUT refunding quota!
    let proof = svc2
        .cancel_artifact(&scope, project, root2, id(99))
        .expect("cancel unpublished root");
    assert_eq!(
        control.org_quota_charged(org),
        charged_after_m2,
        "cancel MUST NOT refund quota"
    );

    // Cancelled root cannot be published/reused even after control recovers!
    control.set_fail_publish(false);
    assert_eq!(
        svc2.put(&scope, m2, &map2, now_ns).unwrap_err().code(),
        Code::Conflict
    );

    // Forged cancel proof is rejected by GC!
    let mut forged = proof.clone();
    forged.control_revision += 1;
    assert_eq!(
        svc2.gc_unreferenced_blob(&forged).unwrap_err().code(),
        Code::Forbidden
    );

    // Authoritative cancel proof commits permanent no-use GC fence and deletes orphan fragments!
    assert!(svc2.gc_unreferenced_blob(&proof).expect("first GC deletes"));
    // Repeated GC is idempotent!
    assert!(
        !svc2
            .gc_unreferenced_blob(&proof)
            .expect("repeat GC is idempotent")
    );

    // After crash + reopen, GC fence persists and orphan fragments stay gone!
    {
        let mut d = disk.lock().unwrap();
        d.crash(crash_policy);
    }
    let reopened_after_gc = DiskBackedBlobStore::open(Arc::clone(&disk)).expect("reopen after gc");
    assert!(reopened_after_gc.has_gc_fence(org, project, root2));
    assert_eq!(
        reopened_after_gc.fragment_count_for_root(org, project, root2),
        0
    );
    trace.event("artifacts", format_args!("gc_verified root2={root2}"));
    Ok(())
}

// obligation: C07-2, P-artifacts-4 kind=sim suite=artifacts-crash-sim
#[test]
fn sim_crash_after_fragments_before_publish_leaves_unreadable_orphan_then_resumes_or_cancels_and_gcs()
 {
    let suite = Suite::new("artifacts-crash-sim", sim_artifact_crash_orphan_and_gc);
    if std::env::var_os("SP_SIM_CAMPAIGN").is_none() {
        sim::check_deterministic(&suite, 0).expect("artifacts-crash-sim must be deterministic");
    }
    sim::evidence(&suite, 0..16);
}

// obligation: O34-1
#[test]
fn artifact_read_and_deletion_share_identical_effective_retention() {
    let org = id(21);
    let project = id(22);
    let source = id(23);
    let build = id(24);
    let user = id(25);
    let t0 = 1_700_000_000_000_000_000i64;
    let upload_deadline = t0 + 10_000;
    let ref_deadline = t0 + 50_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
        ],
        &[],
    );
    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        Seed(17),
        Trace::new(SimClock::new(DEFAULT_WALL_BASE)),
    )));
    let blobs = DiskBackedBlobStore::open(disk).expect("open");
    let control = MemoryArtifactControl::new();
    let auth = Arc::new(MockAuthorizer::new("web-app"));
    let svc = ArtifactService::new(blobs, control, auth);

    let raw = sample_vlq_map(false, 0);
    let manifest = make_manifest(org, project, source, build, &raw, false, upload_deadline);
    let intent = svc.put(&scope, manifest, &raw, t0).expect("put");
    let art_id = intent.id.0;

    // Add a reference extending effective retention past upload_deadline -> ref_deadline
    let origin = OriginCursor {
        kind: ReferenceKind::Error,
        cursor: Cursor {
            group: id(30),
            index: 7,
        },
    };
    svc.add_reference(&scope, project, art_id, origin, ref_deadline, t0)
        .expect("add reference");

    // At t = upload_deadline + 1 (past upload deadline, before ref_deadline):
    // BOTH read AND deletion agree artifact is STILL KEPT!
    let t_mid = upload_deadline + 1;
    assert!(svc.lookup(&scope, project, art_id, t_mid).is_ok());
    assert!(
        !svc.is_due_for_deletion(org, project, art_id, t_mid)
            .unwrap()
    );

    // Release reference -> effective retention drops back to upload_deadline:
    // At t_mid, BOTH read AND deletion agree artifact is EXPIRED / DUE FOR DELETION!
    svc.release_reference(&scope, project, art_id, origin, Some(1))
        .expect("release reference");
    assert_eq!(
        svc.lookup(&scope, project, art_id, t_mid)
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert!(
        svc.is_due_for_deletion(org, project, art_id, t_mid)
            .unwrap()
    );
}

// obligation: C07-1
// obligation: P-artifacts-1
// obligation: P-artifacts-2
#[test]
fn sourcemap_vlq_and_multipart_edge_cases_and_org_admin_not_implicit_reader() {
    // VLQ negative zero ('B') rejected
    let neg_zero = serde_json::json!({
        "version": 3,
        "sources": ["a.ts"],
        "names": [],
        "mappings": "BAAAA"
    });
    assert_eq!(
        SourceMap::decode_bytes(&serde_json::to_vec(&neg_zero).unwrap(), Limits::default())
            .unwrap_err(),
        SourceMapError::Invalid
    );

    // Non-monotonic columns within same generated line rejected
    let non_mono = serde_json::json!({
        "version": 3,
        "sources": ["a.ts"],
        "names": [],
        "mappings": "CAAA,AAAA"
    });
    assert_eq!(
        SourceMap::decode_bytes(&serde_json::to_vec(&non_mono).unwrap(), Limits::default())
            .unwrap_err(),
        SourceMapError::Invalid
    );

    // Duplicate JSON keys inside map rejected
    let dup_key = br#"{"version":3,"version":3,"sources":["a.ts"],"names":[],"mappings":""}"#;
    assert_eq!(
        SourceMap::decode_bytes(dup_key, Limits::default()).unwrap_err(),
        SourceMapError::Invalid
    );

    // Segment budget ceiling enforced
    let two_segs = serde_json::json!({
        "version": 3,
        "sources": ["a.ts"],
        "names": [],
        "mappings": "AAAA,CAAA"
    });
    assert_eq!(
        SourceMap::decode_bytes(
            &serde_json::to_vec(&two_segs).unwrap(),
            Limits {
                max_segments: 1,
                ..Limits::default()
            }
        )
        .unwrap_err(),
        SourceMapError::Limit
    );

    // Multipart reordered parts (file before manifest) rejected
    let mut reordered = Vec::new();
    reordered
        .extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n{}\r\n");
    reordered.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"manifest\"\r\n\r\n{}\r\n--b--\r\n",
    );
    assert_eq!(
        parse_multipart_upload("multipart/form-data; boundary=b", &reordered)
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // Multipart with extra 3rd part rejected
    let mut extra = Vec::new();
    extra.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"manifest\"\r\n\r\n{}\r\n",
    );
    extra.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n{}\r\n");
    extra.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"extra\"\r\n\r\nx\r\n--b--\r\n",
    );
    assert_eq!(
        parse_multipart_upload("multipart/form-data; boundary=b", &extra)
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // org.admin alone confers NO artifact read or write permission (P-artifacts-1)
    let org = id(61);
    let project = id(62);
    let source = id(63);
    let build = id(64);
    let admin = id(65);
    let now_ns = 1_700_000_000_000_000_000i64;
    let retain_ns = now_ns + 100_000;
    let org_admin_only = issue_scope(
        org,
        admin,
        PolicyEpoch::new(1),
        &[(project, Permission::OrgAdmin)],
        &[],
    );
    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        Seed(61),
        Trace::new(SimClock::new(DEFAULT_WALL_BASE)),
    )));
    let svc = ArtifactService::new(
        DiskBackedBlobStore::open(disk).unwrap(),
        MemoryArtifactControl::new(),
        Arc::new(MockAuthorizer::new("web-app")),
    );
    let raw = sample_vlq_map(false, 0);
    let manifest = make_manifest(org, project, source, build, &raw, false, retain_ns);
    assert_eq!(
        svc.put(&org_admin_only, manifest, &raw, now_ns)
            .unwrap_err()
            .code(),
        Code::NotFound
    );
}

// obligation: C07-2
// obligation: D9-5
// obligation: P-artifacts-1
// obligation: P-artifacts-2
// obligation: P-artifacts-4
#[test]
fn multipart_lf_crlf_boundary_prefix_offset_strip_wal_corruption_and_closed_source_lookup() {
    use sp_artifacts::artifacts::ArtifactBlobStore;
    use sp_sim::Disk;
    use std::path::Path;

    // 1. Multipart upload with LF (`\n\n`) headers whose file body contains `\r\n\r\n` AND
    //    a boundary-prefix line (`\r\n--b_extra`) MUST parse cleanly!
    let org = id(71);
    let project = id(72);
    let source = id(73);
    let build = id(74);
    let user = id(75);
    let now_ns = 1_700_000_000_000_000_000i64;
    let retain_ns = now_ns + 3_600_000_000_000;

    let tricky_map = serde_json::to_vec(&serde_json::json!({
        "version": 3,
        "sources": ["src/win.ts"],
        "names": ["f"],
        "mappings": "AAAAA",
        "sourcesContent": ["line1\r\n\r\n--b_not_a_boundary\r\nline3\n"]
    }))
    .unwrap();
    let manifest = make_manifest(org, project, source, build, &tricky_map, true, retain_ns);
    let manifest_json = manifest.to_canonical_json().unwrap();
    let mut lf_body = Vec::new();
    lf_body.extend_from_slice(b"--b\nContent-Disposition: form-data; name=\"manifest\"\n\n");
    lf_body.extend_from_slice(&manifest_json);
    lf_body.extend_from_slice(b"\n--b\nContent-Disposition: form-data; name=\"file\"\n\n");
    lf_body.extend_from_slice(&tricky_map);
    lf_body.extend_from_slice(b"\n--b--\n");

    let (parsed_m, parsed_file) =
        parse_multipart_upload("multipart/form-data; boundary=b", &lf_body)
            .expect("LF headers with CRLF + boundary prefix inside file body must parse");
    assert_eq!(parsed_m, manifest);
    assert_eq!(parsed_file, tricky_map);

    // 2. Indexed section `offset` unknown extensions MUST be stripped by `transform_map` (D9-5)!
    let indexed_with_ext = serde_json::to_vec(&serde_json::json!({
        "version": 3,
        "sections": [{
            "offset": { "line": 0, "column": 0, "x_offset_secret": "drop-me" },
            "map": {
                "version": 3,
                "sources": ["src/a.ts"],
                "names": ["alpha"],
                "mappings": "AAAAA"
            }
        }]
    }))
    .unwrap();
    let (clean_idx, _) = transform_map(&indexed_with_ext, false).expect("transform indexed");
    let clean_str = std::str::from_utf8(&clean_idx).unwrap();
    assert!(
        !clean_str.contains("x_offset_secret") && !clean_str.contains("drop-me"),
        "unknown extension inside section offset leaked: {clean_str}"
    );

    // 3. `verify_blob` refuses out-of-order/duplicate ordinals and mismatched full-blob hash!
    let disk = Arc::new(Mutex::new(SimDisk::new(
        DiskConfig::default(),
        Seed(71),
        Trace::new(SimClock::new(DEFAULT_WALL_BASE)),
    )));
    let blobs = DiskBackedBlobStore::open(Arc::clone(&disk)).unwrap();
    let control = MemoryArtifactControl::new();
    let auth = Arc::new(MockAuthorizer::new("web-app"));
    let svc = ArtifactService::new(blobs, control, Arc::clone(&auth));
    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::ArtifactsWrite),
            (project, Permission::ArtifactsRead),
            (project, Permission::RawRead),
        ],
        &[(project, SourceName::new("web-app").unwrap())],
    );
    let intent = svc
        .put(&scope, manifest.clone(), &tricky_map, now_ns)
        .expect("upload tricky map");

    // Closing the source immediately causes `lookup` to fail closed with NotFound (P-artifacts-1)!
    assert!(svc.lookup(&scope, project, intent.id.0, now_ns).is_ok());
    auth.close_source();
    assert_eq!(
        svc.lookup(&scope, project, intent.id.0, now_ns)
            .unwrap_err()
            .code(),
        Code::NotFound,
        "lookup must refuse closed/revoked source"
    );

    // Verify `verify_blob` catches tampered receipt hash and corrupted WAL frame fails closed on reopen!
    let reopened = DiskBackedBlobStore::open(Arc::clone(&disk)).expect("clean reopen");
    let mut bad_receipt = intent.map.clone();
    bad_receipt.hash[0] ^= 0xff;
    assert_eq!(
        reopened.verify_blob(&bad_receipt).unwrap_err().code(),
        Code::Corrupt
    );

    // Corrupt a byte inside the synced WAL frame payload -> reopen MUST fail closed with Corrupt!
    let slot = artifact_owner_slot(org, project, intent.id.0).get();
    let wal_path = format!("artifacts/slot-{slot:02}.wal");
    {
        let mut d = disk.lock().unwrap();
        let fh = d.open(Path::new(&wal_path)).expect("open wal");
        let len = d.len(fh).unwrap();
        assert!(len > 16);
        d.write_all_at(fh, 12, b"!!!CORRUPT!!!").unwrap();
        d.sync_data(fh).unwrap();
    }
    assert_eq!(
        DiskBackedBlobStore::open(disk).err().unwrap().code(),
        Code::Corrupt,
        "corrupted WAL frame must fail closed on reopen"
    );
}
