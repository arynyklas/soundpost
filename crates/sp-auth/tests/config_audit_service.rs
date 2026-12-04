// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `config`, `audit`, `elevation`, and `service`.

use core::time::Duration;
use std::collections::BTreeSet;

use sp_auth::audit::{
    AUDIT_RETENTION_NS, AuditEntry, AuditError, AuditLog, AuditOutcome, verify_audit_export,
};
use sp_auth::config::{
    BackupConfig, BackupMode, CollectorGrantConfig, ConfigError, Endpoint, InstallConfig,
    LocalBackupConfig, Mode, NodeConfig, Placement, SecretRef, StoreConfig,
};
use sp_auth::elevation::ELEVATION_MAX_TTL_NS;
use sp_auth::password::{
    PasswordParams, TotpSecret, generate_recovery_codes, totp_code_at_step, totp_step,
};
use sp_auth::seal::EnvelopeKey;
use sp_auth::service::{
    AuthService, AuthStore, InMemoryAuthStore, MAX_COMPUTE_LEASE, OrgRecord, ProjectRecord,
    TeamRecord, UserRecord, totp_aad,
};
use sp_auth::session::{SessionConfig, ThrottleConfig};
use sp_auth::token::{
    BootstrapTokenRecord, PublicBrowserKeyRecord, ServerTokenRecord, TokenHashKey,
    derive_worker_principal, is_worker_principal,
};
use sp_auth::{Permission, PolicyEpoch, SourceName};
use sp_model::{Code, Id};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, Seed, SimClock, SimRng, Wall};

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).expect("nonzero id")
}

fn src(name: &str) -> SourceName {
    SourceName::new(name).expect("valid source")
}

const VALID_DISTRIBUTED_YAML: &str = r#"
mode: distributed
replication_factor: 3
cluster:
  placement: physical
  ca: /etc/soundpost/ca.pem
  seed: file:/etc/soundpost/seed.bin
  initial_leader: 1
  members_revision: 1
nodes:
  - id: 1
    identity: node-a
    failure_domain: az-1
    peer_address: https://node-a.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-a
      volume: vol-a
      path: /var/lib/soundpost
      capacity_bytes: 107374182400
    certificate: /etc/soundpost/node-a.pem
    private_key: file:/etc/soundpost/node-a.key
  - id: 2
    identity: node-b
    failure_domain: az-2
    peer_address: https://node-b.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-b
      volume: vol-b
      path: /var/lib/soundpost
      capacity_bytes: 107374182400
    certificate: /etc/soundpost/node-b.pem
    private_key: file:/etc/soundpost/node-b.key
  - id: 3
    identity: node-c
    failure_domain: az-3
    peer_address: https://node-c.example.com:7443
    peer_listen: 0.0.0.0:7443
    disk:
      id: dev-c
      volume: vol-c
      path: /var/lib/soundpost
      capacity_bytes: 107374182400
    certificate: /etc/soundpost/node-c.pem
    private_key: file:/etc/soundpost/node-c.key
listen:
  address: 0.0.0.0:8443
  public_origins:
    - https://console.example.com
sources:
  - id: api-prod
    class: private
  - id: web-app
    class: browser
    origins:
      - https://app.example.com
quotas:
  max_bytes_per_source: 104857600
  max_series_per_source: 100000
retention:
  days:
    metric: 14
    log: 14
    error: 90
collector_grants:
  - collector: agent-1
    source: api-prod
    kinds:
      - metric
      - log
backup:
  mode: offhost
  data_kek_id: kek-data-1
  secret_kek_id: kek-secret-1
  retention_days: 30
  destination:
    kind: s3
    endpoint: https://s3.example.com
    region: us-east-1
    bucket: sp-backups
    prefix: prod
    access_key: env:SP_BACKUP_ACCESS_KEY
    secret_key: env:SP_BACKUP_SECRET_KEY
  authority:
    store:
      kind: s3
      endpoint: https://s3.example.com
      region: us-east-1
      bucket: sp-authority
      access_key: k8s:sp-auth-store/access
      secret_key: k8s:sp-auth-store/secret
    keys: file:/etc/soundpost/auth-keys.json
    restricted_keys: file:/etc/soundpost/auth-readonly.json
    signing_node: node-a
    capabilities:
      conditional_create: true
      fresh_head: true
      restricted_restore: true
"#;

// obligation: O111-1
#[test]
fn yaml_config_strict_parsing_redaction_validation_and_node_render() {
    let cfg = InstallConfig::parse_yaml(VALID_DISTRIBUTED_YAML).expect("parse distributed");
    cfg.validate().expect("valid distributed config");

    // Redaction of SecretRef, Endpoint, and InstallConfig.
    let sref = SecretRef::new("env:TOP_SECRET_TOKEN");
    assert!(sref.is_valid());
    assert_eq!(format!("{sref}"), "[redacted]");
    assert_eq!(format!("{sref:?}"), "SecretRef(\"[redacted]\")");
    assert_eq!(serde_json::to_string(&sref).unwrap(), "\"[redacted]\"");
    let ep = Endpoint::new("https://admin:hunter2@s3.example.com:9000/bucket?token=abc#frag");
    assert_eq!(format!("{ep}"), "https://s3.example.com:9000/bucket");
    assert!(!format!("{cfg:?}").contains("SP_BACKUP_SECRET_KEY"));
    assert!(!format!("{cfg}").contains("node-a.key"));

    // NodeConfig JSON rendering for all 3 voters.
    let rendered = cfg.render_node_configs().expect("render node configs");
    assert_eq!(rendered.len(), 3);
    let node1: NodeConfig = serde_json::from_str(&rendered[&1]).expect("valid node json");
    assert_eq!(node1.node_id, 1);
    assert_eq!(node1.initial_leader, 1);
    assert_eq!(node1.members.nodes.len(), 3);
    assert_eq!(node1.private_key, "/etc/soundpost/node-a.key");

    // Unknown field rejected with line/column diagnostics.
    let unknown_yaml = format!("{VALID_DISTRIBUTED_YAML}\nextra_bogus_field: 123\n");
    let err = InstallConfig::parse_yaml(&unknown_yaml).unwrap_err();
    match err {
        ConfigError::Yaml { line, column, .. } => {
            assert!(line.is_some() && column.is_some(), "expected line/col");
        }
        other => panic!("expected YAML error, got {other:?}"),
    }

    // Duplicate key rejected with line/column diagnostics.
    let dup_yaml = "mode: single\nmode: distributed\n";
    let err = InstallConfig::parse_yaml(dup_yaml).unwrap_err();
    match err {
        ConfigError::Yaml { line, column, .. } => {
            assert_eq!(line, Some(2));
            assert!(column.is_some());
        }
        other => panic!("expected duplicate key YAML error, got {other:?}"),
    }

    // Multi-document YAML rejected.
    let multi_yaml = format!("{VALID_DISTRIBUTED_YAML}\n---\nmode: single\n");
    assert!(matches!(
        InstallConfig::parse_yaml(&multi_yaml),
        Err(ConfigError::Yaml { .. })
    ));

    // Alias bomb rejected quickly by tight alias limits/budget.
    let bomb = "\
a: &a [x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c]
mode: *d
";
    assert!(matches!(
        InstallConfig::parse_yaml(bomb),
        Err(ConfigError::Yaml { .. })
    ));

    // Retention bounds (1..=3650d) and backup retention (1..=30d) enforced.
    let mut bad_ret = cfg.clone();
    bad_ret.retention.days.insert("metric".to_owned(), 3651);
    assert!(matches!(
        bad_ret.validate(),
        Err(ConfigError::Validation { .. })
    ));
    let mut bad_bak = cfg.clone();
    bad_bak.backup.retention_days = 31;
    assert!(matches!(
        bad_bak.validate(),
        Err(ConfigError::Validation { .. })
    ));

    // Secret-canary leak check on YAML parse error: neither snippet nor quoted value leaks canary.
    let canary = "CANARY_SUPER_SECRET_7F3A91";
    let bad_yaml_with_secret =
        format!("mode: \"{canary}\"\nbackup:\n  destination:\n    secret_key: env:{canary}\n");
    let err = InstallConfig::parse_yaml(&bad_yaml_with_secret).unwrap_err();
    let rendered_err = err.to_string();
    assert!(
        !rendered_err.contains(canary),
        "YAML parse error leaked secret canary: {rendered_err}"
    );
    // `placement: unset` is rejected at YAML parse time.
    let bad_placement_yaml =
        VALID_DISTRIBUTED_YAML.replace("placement: physical", "placement: unset");
    assert!(matches!(
        InstallConfig::parse_yaml(&bad_placement_yaml),
        Err(ConfigError::Yaml { .. })
    ));

    // Single-mode valid baseline + negative cases (rf != 1, learner node, render_node_configs).
    let mut single = cfg.clone();
    single.mode = Mode::Single;
    single.replication_factor = 1;
    single.nodes.truncate(1);
    single.cluster = Default::default();
    single.backup = BackupConfig {
        mode: BackupMode::Local,
        local: LocalBackupConfig {
            dir: "/var/backups/soundpost".to_owned(),
        },
        retention_days: 7,
        ..Default::default()
    };
    single
        .validate()
        .expect("valid single mode with local backup");
    assert_eq!(
        single.render_node_configs().unwrap_err(),
        ConfigError::Validation {
            field: "mode".to_owned(),
            rule: "node_files_exist_only_for_distributed",
        }
    );
    let mut bad_single_rf = single.clone();
    bad_single_rf.replication_factor = 3;
    assert!(bad_single_rf.validate().is_err());
    let mut bad_single_learner = single.clone();
    bad_single_learner.nodes[0].learner = true;
    assert!(bad_single_learner.validate().is_err());
    let mut bad_local_zero = single.clone();
    bad_local_zero.backup.retention_days = 0;
    assert!(bad_local_zero.validate().is_err());

    // Distributed placement & backup negative paths:
    // 1. Nested disk paths rejected.
    let mut nested_disks = cfg.clone();
    nested_disks.nodes[0].disk.path = "/data".to_owned();
    nested_disks.nodes[1].disk.path = "/data/node-b".to_owned();
    assert!(matches!(
        nested_disks.validate(),
        Err(ConfigError::Validation { field, .. }) if field == "nodes[1].disk.path"
    ));
    // 2. Duplicate peer address via implicit :443 vs explicit :443 rejected.
    let mut dup_peer = cfg.clone();
    dup_peer.nodes[0].peer_address = Endpoint::new("https://node-a.example.com");
    dup_peer.nodes[1].peer_address = Endpoint::new("https://node-a.example.com:443");
    assert!(matches!(
        dup_peer.validate(),
        Err(ConfigError::Validation { field, .. }) if field == "nodes[1].peer_address"
    ));
    // 3. Unset placement in distributed mode rejected.
    let mut unset_place = cfg.clone();
    unset_place.cluster.placement = Placement::Unset;
    assert!(unset_place.validate().is_err());
    // 4. S3 same_store via :443 normalization & nested prefix overlap.
    let mut overlap_s3 = cfg.clone();
    overlap_s3.backup.authority.store.endpoint = Endpoint::new("https://s3.example.com:443");
    overlap_s3.backup.authority.store.bucket = overlap_s3.backup.destination.bucket.clone();
    overlap_s3.backup.authority.store.prefix = "prod/authority".to_owned();
    assert!(matches!(
        overlap_s3.validate(),
        Err(ConfigError::Validation { field, .. }) if field == "backup.authority.store"
    ));
    // 5. `dir` authority store sharing node disk device ID or overlapping node data path rejected.
    let mut dir_same_dev = cfg.clone();
    dir_same_dev.backup.authority.store = StoreConfig {
        kind: "dir".to_owned(),
        device_id: "dev-a".to_owned(),
        path: "/mnt/authority".to_owned(),
        ..Default::default()
    };
    assert!(matches!(
        dir_same_dev.validate(),
        Err(ConfigError::Validation { field, .. }) if field == "backup.authority.store.device_id"
    ));
    let mut dir_nested_path = cfg.clone();
    dir_nested_path.backup.authority.store = StoreConfig {
        kind: "dir".to_owned(),
        device_id: "dev-auth".to_owned(),
        path: "/var/lib/soundpost/authority".to_owned(),
        ..Default::default()
    };
    assert!(matches!(
        dir_nested_path.validate(),
        Err(ConfigError::Validation { field, .. }) if field == "backup.authority.store.path"
    ));
    // 6. Collector grant negatives (undeclared source, unknown kind).
    let mut bad_grant_src = cfg.clone();
    bad_grant_src.collector_grants = vec![CollectorGrantConfig {
        collector: "agent-1".to_owned(),
        source: "ghost-source".to_owned(),
        kinds: vec!["metric".to_owned()],
    }];
    assert!(bad_grant_src.validate().is_err());
    let mut bad_grant_kind = cfg.clone();
    bad_grant_kind.collector_grants = vec![CollectorGrantConfig {
        collector: "agent-1".to_owned(),
        source: "api-prod".to_owned(),
        kinds: vec!["not_a_signal".to_owned()],
    }];
    assert!(bad_grant_kind.validate().is_err());
    // 7. Invalid bracketed/malformed public origin rejected.
    let mut bad_origin = cfg.clone();
    bad_origin.listen.public_origins = vec!["https://[not-ipv6]:443".to_owned()];
    assert!(bad_origin.validate().is_err());
    let mut bad_origin2 = cfg.clone();
    bad_origin2.listen.public_origins = vec!["https://foo]bar".to_owned()];
    assert!(bad_origin2.validate().is_err());
}

// obligation: D4-5, O47-1
#[test]
fn audit_export_detects_sequence_gaps_and_enforces_365_day_retention() {
    let now = DEFAULT_WALL_BASE;
    let mut log = AuditLog::new();
    for i in 1..=4u8 {
        log.append(
            Some(id(10)),
            id(20),
            "grant_project",
            vec![id(30 + i)],
            "team onboarding",
            PolicyEpoch::new(1),
            AuditOutcome::Allowed,
            id(50 + i),
            Wall::from_nanos(now.as_nanos() + u64::from(i) * 1_000_000_000),
        )
        .expect("append");
    }

    let check_now = Wall::from_nanos(now.as_nanos() + 10_000_000_000);
    let report = verify_audit_export(log.entries(), 1, check_now).expect("intact export");
    assert_eq!(report.count, 4);
    assert_eq!(report.first_seq, Some(1));
    assert_eq!(report.last_seq, Some(4));

    // Missing sequence gap detected (remove seq 2).
    let mut gapped = log.entries().to_vec();
    gapped.remove(1);
    assert_eq!(
        verify_audit_export(&gapped, 1, check_now).unwrap_err(),
        AuditError::SequenceGap {
            expected: 2,
            found: 3
        }
    );

    // Exact 365-day retention boundary: t + 365d is retained, t + 365d + 1ns is expired (O47-1).
    let first_time = log.entries()[0].time_ns;
    let exact_365d = Wall::from_nanos(first_time + AUDIT_RETENTION_NS);
    assert!(verify_audit_export(log.entries(), 1, exact_365d).is_ok());
    let one_ns_past = Wall::from_nanos(first_time + AUDIT_RETENTION_NS + 1);
    assert!(matches!(
        verify_audit_export(log.entries(), 1, one_ns_past),
        Err(AuditError::RetentionBoundExceeded { seq: 1, .. })
    ));

    // Duplicate u64::MAX sequence is caught as OutOfOrder (no saturating_add wraparound).
    let max_entry = AuditEntry {
        seq: u64::MAX,
        org: Some(id(10)),
        principal: id(20),
        action: "test_action".to_owned(),
        target: vec![],
        reason: "ok".to_owned(),
        policy_epoch: PolicyEpoch::new(1),
        outcome: AuditOutcome::Allowed,
        request_id: id(50),
        time_ns: check_now.as_nanos(),
    };
    assert_eq!(
        verify_audit_export(&[max_entry.clone(), max_entry], u64::MAX, check_now).unwrap_err(),
        AuditError::OutOfOrder {
            expected: u64::MAX,
            found: u64::MAX,
        }
    );

    // DEL (0x7f) control character in reason is rejected.
    assert_eq!(
        log.append(
            Some(id(10)),
            id(20),
            "bad_reason",
            vec![],
            "has\x7fdel",
            PolicyEpoch::new(1),
            AuditOutcome::Allowed,
            id(60),
            check_now,
        )
        .unwrap_err(),
        AuditError::InvalidReason
    );

    // 365-day retention bound enforced on export and pruning (O47-1).
    let after_366d = Wall::from_nanos(now.as_nanos() + AUDIT_RETENTION_NS + 86_400 * 1_000_000_000);
    assert!(matches!(
        verify_audit_export(log.entries(), 1, after_366d),
        Err(AuditError::RetentionBoundExceeded { seq: 1, .. })
    ));
    let removed = log.prune_expired(after_366d);
    assert_eq!(removed, 4);
    assert!(log.entries().is_empty());
}

// deferred-obligation (unlanded): O93-1
// obligation: C01-4, C02-4, C02-5, C02-6, D4-3, D4-4, O1-1, O47-1, R10-1
#[test]
fn auth_service_full_authorization_elevation_cache_lease_and_isolation() {
    let mut rng = SimRng::new(Seed(901));
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let hash_key = TokenHashKey::generate(&mut rng);
    let env_key = EnvelopeKey::generate(&mut rng);
    let recovery_key = [0x77u8; 32];

    let (boot_raw, boot_rec) = BootstrapTokenRecord::generate(&hash_key, &mut rng).expect("boot");
    let mut store = InMemoryAuthStore::new();
    store.put_bootstrap(boot_rec).expect("put boot");

    let mut svc = AuthService::new(
        store,
        hash_key,
        SessionConfig::default(),
        ThrottleConfig::default(),
    )
    .with_password_params(PasswordParams::fast_for_tests());

    // 1. One-time bootstrap creates instance.admin; replay fails.
    let (admin_id, admin_sess) = svc
        .bootstrap_admin(
            boot_raw.expose(),
            "admin@example.com",
            "very-strong-admin-password-2026!",
            id(1),
            &clock,
            &mut rng,
        )
        .expect("bootstrap");
    assert_eq!(
        svc.bootstrap_admin(
            boot_raw.expose(),
            "admin2@example.com",
            "another-strong-password-2026!",
            id(2),
            &clock,
            &mut rng,
        )
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );

    // 2. Enroll TOTP + recovery codes on admin and test login with TOTP + recovery code.
    let totp_secret = TotpSecret::generate(&mut rng);
    let sealed_totp = env_key
        .seal(
            "kek-1",
            totp_secret.expose_bytes(),
            &totp_aad(admin_id),
            &mut rng,
        )
        .expect("seal totp");
    let (rec_plain, rec_hashes) = generate_recovery_codes(&recovery_key, 3, &mut rng);
    {
        let u = svc.store_mut().users.get_mut(&admin_id).unwrap();
        u.totp_secret = Some(sealed_totp);
        u.recovery_hashes = rec_hashes;
    }
    let step = totp_step(clock.now_wall());
    let code = totp_code_at_step(&totp_secret, step);
    let _login_ok = svc
        .login_local(
            "admin@example.com",
            "very-strong-admin-password-2026!",
            Some(&code),
            Some("203.0.113.10"),
            Some(&env_key),
            Some(&recovery_key),
            &clock,
            &mut rng,
        )
        .expect("login with TOTP");
    // Replaying same TOTP step fails, but unused recovery code succeeds once.
    assert_eq!(
        svc.login_local(
            "admin@example.com",
            "very-strong-admin-password-2026!",
            Some(&code),
            Some("203.0.113.10"),
            Some(&env_key),
            Some(&recovery_key),
            &clock,
            &mut rng,
        )
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );
    let _rec_ok = svc
        .login_local(
            "admin@example.com",
            "very-strong-admin-password-2026!",
            Some(&rec_plain[0]),
            Some("203.0.113.10"),
            Some(&env_key),
            Some(&recovery_key),
            &clock,
            &mut rng,
        )
        .expect("login with recovery code");

    // 3. Set up two isolated orgs (org_a, org_b), member user alice with team grant + restricted raw source.
    let (org_a, org_b, proj_a, proj_b, alice_id, team_id) =
        (id(10), id(11), id(20), id(21), id(30), id(40));
    let alice_pw = sp_auth::password::hash_password(
        "alice-password-16-chars!",
        PasswordParams::fast_for_tests(),
        &mut rng,
    )
    .unwrap();
    svc.store_mut()
        .put_user(UserRecord {
            id: alice_id,
            email: "alice@example.com".to_owned(),
            password_hash: Some(alice_pw),
            is_instance_admin: false,
            disabled: false,
            totp_secret: None,
            last_totp_step: None,
            recovery_hashes: Vec::new(),
        })
        .unwrap();

    let mut oa = OrgRecord::new(org_a);
    oa.admins.insert(admin_id);
    oa.members.insert(alice_id);
    oa.projects.insert(
        proj_a,
        ProjectRecord {
            id: proj_a,
            retired: false,
            restricted_raw_sources: BTreeSet::from([src("audit_raw"), src("pii_raw")]),
        },
    );
    // Grant TelemetryRead + RawRead via team grant (D4-3), and only `audit_raw` source reader (C02-6).
    oa.teams.insert(
        team_id,
        TeamRecord {
            id: team_id,
            org_id: org_a,
            enabled: true,
            members: BTreeSet::from([alice_id]),
            projects: BTreeSet::from([proj_a]),
            permissions: BTreeSet::from([Permission::TelemetryRead, Permission::RawRead]),
        },
    );
    oa.source_reader_grants
        .insert((alice_id, proj_a), BTreeSet::from([src("audit_raw")]));
    svc.store_mut().put_org(oa).unwrap();

    let mut ob = OrgRecord::new(org_b);
    ob.projects.insert(
        proj_b,
        ProjectRecord {
            id: proj_b,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    svc.store_mut().put_org(ob).unwrap();

    // Authenticate alice and verify D4-3, C01-4, C02-6, R10-1.
    let alice_sess = svc
        .login_local(
            "alice@example.com",
            "alice-password-16-chars!",
            None,
            None,
            None,
            None,
            &clock,
            &mut rng,
        )
        .expect("alice login");
    let alice_cred = svc
        .authenticate_session(alice_sess.token.expose(), &clock)
        .expect("auth alice");

    // Wrong-scope IDs (org_b, nonexistent org, project in wrong org) are ALL indistinguishable NotFound (C01-4, R10-1).
    for (o, p) in [(org_b, proj_b), (id(99), proj_a), (org_a, proj_b)] {
        assert_eq!(
            svc.authorize(&alice_cred, o, &[p], Permission::TelemetryRead, &clock)
                .unwrap_err()
                .code(),
            Code::NotFound
        );
    }

    // C02-6: restricted raw succeeds for `audit_raw`, returns NotFound for `pii_raw`.
    let mut raw_scope = svc
        .authorize_restricted_raw(&alice_cred, org_a, proj_a, &src("audit_raw"), &clock)
        .expect("allowed raw source");
    assert!(raw_scope.allows_source(proj_a, &src("audit_raw")));
    assert!(!raw_scope.allows_source(proj_a, &src("pii_raw")));
    assert_eq!(
        svc.authorize_restricted_raw(&alice_cred, org_a, proj_a, &src("pii_raw"), &clock)
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // C02-4: compute lease <= 5 s, cache key binds (org, fingerprint, epoch, delete_generation).
    let lease = raw_scope.lease_deadline().expect("lease set");
    assert!(lease.since(clock.now_mono()) <= MAX_COMPUTE_LEASE);
    assert!(raw_scope.lease_valid(clock.now_mono()));
    let ck1 = svc
        .build_cache_key(
            Some(&alice_cred),
            &mut raw_scope,
            "promql",
            "up",
            "t=1",
            &clock,
        )
        .expect("cache key 1");
    // Bumping delete_generation changes cache key immediately.
    svc.store_mut()
        .orgs
        .get_mut(&org_a)
        .unwrap()
        .bump_delete_generation();
    let ck2 = svc
        .build_cache_key(
            Some(&alice_cred),
            &mut raw_scope,
            "promql",
            "up",
            "t=1",
            &clock,
        )
        .expect("cache key 2");
    assert_ne!(ck1, ck2);
    assert_eq!(ck2.delete_generation, ck1.delete_generation + 1);
    // Bumping policy_epoch invalidates old scope on revalidation.
    svc.store_mut()
        .orgs
        .get_mut(&org_a)
        .unwrap()
        .bump_policy_epoch();
    assert_eq!(
        svc.revalidate(Some(&alice_cred), &mut raw_scope, &clock)
            .unwrap_err()
            .code(),
        Code::Stale
    );

    // O93-1: server token works for granted read, never holds org.admin.
    let exp = Wall::from_nanos(clock.now_wall().as_nanos() + 3600 * 1_000_000_000);
    let (srv_raw, srv_rec) = ServerTokenRecord::issue(
        id(60),
        org_a,
        alice_id,
        [proj_a],
        [Permission::TelemetryRead],
        false,
        clock.now_wall(),
        exp,
        svc.token_hash_key(),
        &mut rng,
    )
    .unwrap();
    svc.store_mut().put_server_token(srv_rec).unwrap();
    let srv_cred = svc
        .authenticate_server_token(srv_raw.expose(), &clock)
        .expect("srv auth");
    let srv_scope = svc
        .authorize(
            &srv_cred,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            &clock,
        )
        .expect("srv scope");
    assert!(srv_scope.allows(proj_a, Permission::TelemetryRead));
    assert_eq!(
        svc.authorize(&srv_cred, org_a, &[proj_a], Permission::OrgAdmin, &clock)
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    // D4-3: public browser write-only key allows ONLY TelemetryIngest for exact origin, never reads.
    let (pub_raw, pub_rec) = PublicBrowserKeyRecord::issue(
        id(61),
        org_a,
        proj_a,
        id(62),
        vec!["https://app.example.com".to_owned()],
        100,
        svc.token_hash_key(),
        &mut rng,
    )
    .unwrap();
    svc.store_mut().put_browser_key(pub_rec).unwrap();
    let pub_scope = svc
        .authorize_public_browser_key(
            pub_raw.expose(),
            org_a,
            proj_a,
            "https://app.example.com",
            &clock,
        )
        .expect("browser ingest scope");
    assert!(pub_scope.allows(proj_a, Permission::TelemetryIngest));
    assert!(!pub_scope.allows(proj_a, Permission::TelemetryRead));
    assert!(!pub_scope.allows(proj_a, Permission::RawRead));
    assert_eq!(
        svc.authorize_public_browser_key(
            pub_raw.expose(),
            org_a,
            proj_a,
            "https://evil.example.com",
            &clock,
        )
        .unwrap_err()
        .code(),
        Code::Forbidden
    );

    // O1-1: internal per-org worker principal derived fresh, non-issuable from HTTP, MaintenanceCapability.
    let worker_scope = svc
        .authorize_worker(org_a, &[proj_a], Permission::TelemetryRead, &clock)
        .expect("worker scope");
    assert!(is_worker_principal(worker_scope.principal()));
    assert_eq!(worker_scope.principal(), derive_worker_principal(org_a));
    assert_eq!(
        svc.authorize_worker(org_a, &[proj_a], Permission::RawRead, &clock)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    let maint = svc.issue_maintenance_capability(org_a).expect("maint cap");
    assert_eq!(maint.principal(), derive_worker_principal(org_a));

    // C02-5 & D4-4: 15-minute instance.admin elevation, explicit target orgs, fail-closed durable audit.
    let admin_cred = svc
        .authenticate_session(admin_sess.token.expose(), &clock)
        .expect("admin cred");
    // Non-admin alice cannot elevate.
    assert_eq!(
        svc.begin_elevation(
            &alice_cred,
            "incident investigation",
            &[org_b],
            id(70),
            &clock,
            &mut rng,
        )
        .unwrap_err()
        .code(),
        Code::Forbidden
    );
    // Empty reason rejected.
    assert_eq!(
        svc.begin_elevation(&admin_cred, "   ", &[org_b], id(71), &clock, &mut rng)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    // Valid elevation scoped ONLY to org_b.
    let elev = svc
        .begin_elevation(
            &admin_cred,
            "SEV1 cross-org outage",
            &[org_b],
            id(72),
            &clock,
            &mut rng,
        )
        .expect("elevation");
    // A second elevation sharing the same request_id gets a distinct audit_id and never overwrites the first.
    let elev2 = svc
        .begin_elevation(
            &admin_cred,
            "SEV1 follow-up",
            &[org_b],
            id(72),
            &clock,
            &mut rng,
        )
        .expect("second elevation");
    assert_ne!(elev.audit_id, elev2.audit_id);
    assert_eq!(
        elev.expires_at.as_nanos() - elev.issued_at.as_nanos(),
        ELEVATION_MAX_TTL_NS
    );
    // Reading org_a (outside target_orgs) returns NotFound.
    assert_eq!(
        svc.authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            id(73),
            &clock,
        )
        .unwrap_err()
        .code(),
        Code::NotFound
    );
    // Fail-closed: if durable audit commit fails, elevated read returns NO Scope!
    svc.store_mut().fail_audit_commits = true;
    assert_eq!(
        svc.authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_b,
            &[proj_b],
            Permission::TelemetryRead,
            id(74),
            &clock,
        )
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    svc.store_mut().fail_audit_commits = false;

    // With audit healthy, elevated read commits audit and yields a per-org elevated Scope.
    let mut elev_scope = svc
        .authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_b,
            &[proj_b],
            Permission::TelemetryRead,
            id(75),
            &clock,
        )
        .expect("elevated scope");
    assert!(elev_scope.is_elevated());
    assert_eq!(elev_scope.org(), org_b);
    assert!(elev_scope.allows(proj_b, Permission::TelemetryRead));
    let release_audit = svc
        .commit_elevated_release(
            &admin_cred,
            &mut elev_scope,
            "query_release",
            &[proj_b],
            id(76),
            &clock,
        )
        .expect("commit release audit");
    assert!(release_audit.is_some());

    // EraseCapability issuance requires fresh admin + audit.
    let erase_cap = svc
        .issue_erase_capability(&admin_cred, org_a, "GDPR erasure", id(77), &clock)
        .expect("erase cap");
    assert_eq!(erase_cap.org(), org_a);
    assert_eq!(erase_cap.principal(), admin_id);

    // After 15 minutes (900s), elevation expires and revalidation refuses!
    clock.advance_to(Mono::from_nanos(900 * 1_000_000_000));
    assert_eq!(
        svc.revalidate(Some(&admin_cred), &mut elev_scope, &clock)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    assert_eq!(
        svc.authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_b,
            &[proj_b],
            Permission::TelemetryRead,
            id(78),
            &clock,
        )
        .unwrap_err()
        .code(),
        Code::NotFound
    );

    // Verify intact audit export across the entire run.
    let export_report =
        verify_audit_export(svc.store().audit_entries(), 1, clock.now_wall()).expect("intact log");
    assert!(export_report.count >= 5);
}

// deferred-obligation (unlanded): O93-1
// obligation: C02-4, C02-5, D4-3, D4-4, O1-1, O47-1
#[test]
fn auth_service_org_admin_demotion_elevation_revocation_session_rotation_and_idle_lease() {
    let mut rng = SimRng::new(Seed(992));
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let hash_key = TokenHashKey::generate(&mut rng);
    let (boot_raw, boot_rec) = BootstrapTokenRecord::generate(&hash_key, &mut rng).expect("boot");
    let mut store = InMemoryAuthStore::new();
    store.put_bootstrap(boot_rec).expect("put boot");

    // Short idle timeout (10 s) so we can verify lease clamping near idle expiry.
    let session_cfg = SessionConfig {
        idle_timeout: Duration::from_secs(10),
        absolute_timeout: Duration::from_secs(3600),
        fresh_reauth_window: Duration::from_secs(300),
        cookie_name: "sp_session".to_owned(),
    };
    let mut svc = AuthService::new(store, hash_key, session_cfg, ThrottleConfig::default())
        .with_password_params(PasswordParams::fast_for_tests());

    let (admin_id, admin_sess) = svc
        .bootstrap_admin(
            boot_raw.expose(),
            "admin@example.com",
            "very-strong-admin-password-2026!",
            id(1),
            &clock,
            &mut rng,
        )
        .expect("bootstrap");

    let (org_empty, org_a, proj_a) = (id(10), id(11), id(20));
    let mut o_empty = OrgRecord::new(org_empty);
    o_empty.admins.insert(admin_id);
    svc.store_mut().put_org(o_empty).unwrap();

    let mut oa = OrgRecord::new(org_a);
    oa.admins.insert(admin_id);
    oa.members.insert(admin_id);
    oa.projects.insert(
        proj_a,
        ProjectRecord {
            id: proj_a,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    oa.direct_grants.insert(
        (admin_id, proj_a),
        BTreeSet::from([Permission::TelemetryRead]),
    );
    svc.store_mut().put_org(oa).unwrap();

    let admin_cred = svc
        .authenticate_session(admin_sess.token.expose(), &clock)
        .expect("admin cred");

    // 1. OrgAdmin works with empty projects AND with explicit project, without implying TelemetryRead.
    let mut empty_org_admin_scope = svc
        .authorize(&admin_cred, org_empty, &[], Permission::OrgAdmin, &clock)
        .expect("org admin on empty org");
    assert!(empty_org_admin_scope.is_org_admin());
    svc.revalidate(Some(&admin_cred), &mut empty_org_admin_scope, &clock)
        .expect("revalidate org admin");

    let mut proj_org_admin_scope = svc
        .authorize(&admin_cred, org_a, &[proj_a], Permission::OrgAdmin, &clock)
        .expect("org admin on org_a");
    assert!(proj_org_admin_scope.is_org_admin());
    assert!(proj_org_admin_scope.allows(proj_a, Permission::OrgAdmin));

    // Worker OrgAdmin scope also carries is_org_admin().
    let worker_admin = svc
        .authorize_worker(org_empty, &[], Permission::OrgAdmin, &clock)
        .expect("worker org admin");
    assert!(worker_admin.is_org_admin());

    // Demoting admin from org.admins MUST fail revalidate immediately (even without bumping policy_epoch).
    svc.store_mut()
        .orgs
        .get_mut(&org_empty)
        .unwrap()
        .admins
        .remove(&admin_id);
    assert_eq!(
        svc.revalidate(Some(&admin_cred), &mut empty_org_admin_scope, &clock)
            .unwrap_err()
            .code(),
        Code::Stale
    );

    // 2. Elevated scope has a distinct VisibilityFingerprint from regular scope on same (org, user, project).
    let reg_scope = svc
        .authorize(
            &admin_cred,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            &clock,
        )
        .expect("regular scope");
    let elev = svc
        .begin_elevation(&admin_cred, "incident", &[org_a], id(40), &clock, &mut rng)
        .expect("elevate");
    let mut elev_scope = svc
        .authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            id(41),
            &clock,
        )
        .expect("elevated scope");
    assert_ne!(reg_scope.fingerprint(), elev_scope.fingerprint());

    // Demoting instance.admin immediately invalidates BOTH existing elevated scope revalidation AND new reads!
    svc.store_mut()
        .users
        .get_mut(&admin_id)
        .unwrap()
        .is_instance_admin = false;
    assert_eq!(
        svc.revalidate(Some(&admin_cred), &mut elev_scope, &clock)
            .unwrap_err()
            .code(),
        Code::Forbidden
    );
    assert_eq!(
        svc.authorize_elevated_read(
            &admin_cred,
            elev.audit_id,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            id(42),
            &clock,
        )
        .unwrap_err()
        .code(),
        Code::Forbidden
    );

    // 3. Session idle timeout clamps compute lease to remaining idle window (2 s < 5 s).
    clock.advance_to(Mono::from_nanos(8 * 1_000_000_000));
    let near_idle_scope = svc
        .authorize(
            &admin_cred,
            org_a,
            &[proj_a],
            Permission::TelemetryRead,
            &clock,
        )
        .expect("scope 2s before idle timeout");
    let lease_remaining = near_idle_scope
        .lease_deadline()
        .expect("lease")
        .since(clock.now_mono());
    assert_eq!(lease_remaining, Duration::from_secs(2));

    // 4. Session rotation immediately invalidates old session & existing scopes; new session works.
    let rotated = svc
        .rotate_session(&admin_cred, &clock, &mut rng)
        .expect("rotate session");
    assert_eq!(
        svc.authenticate_session(admin_sess.token.expose(), &clock)
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        svc.revalidate(Some(&admin_cred), &mut proj_org_admin_scope, &clock)
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let new_cred = svc
        .authenticate_session(rotated.token.expose(), &clock)
        .expect("new session auth");
    svc.revoke_session(&new_cred).expect("logout");
    assert_eq!(
        svc.authenticate_session(rotated.token.expose(), &clock)
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );

    // 5. Empty and oversized passwords are rejected uniformly before user lookup.
    assert_eq!(
        svc.login_local(
            "admin@example.com",
            "",
            None,
            None,
            None,
            None,
            &clock,
            &mut rng,
        )
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        svc.login_local(
            "missing@example.com",
            &"x".repeat(1025),
            None,
            None,
            None,
            None,
            &clock,
            &mut rng,
        )
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );

    // 6. InMemoryAuthStore::sweep_expired respects exact 365-day boundary on audit + elevations.
    let sweep_cfg = SessionConfig::default();
    let elev_exp_ns = elev.expires_at.as_nanos();
    let removed_at_exact = svc.store_mut().sweep_expired(
        Wall::from_nanos(elev_exp_ns + AUDIT_RETENTION_NS),
        &sweep_cfg,
    );
    // At exact 365d after elevation expiry, elevation itself is still retained (>= cutoff).
    assert!(svc.store().elevations.contains_key(&elev.audit_id));
    let _ = removed_at_exact;
    let removed_after = svc.store_mut().sweep_expired(
        Wall::from_nanos(elev_exp_ns + AUDIT_RETENTION_NS + 1),
        &sweep_cfg,
    );
    assert!(removed_after >= 1);
    assert!(!svc.store().elevations.contains_key(&elev.audit_id));
    assert!(svc.store().audit_entries().is_empty());
}
