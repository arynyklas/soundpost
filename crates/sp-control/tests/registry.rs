//! Comprehensive tests for Task 3.4: Auth, Org/Team/Token, Source-Policy, Retention, Action
//! Matrix, and Bounded Audit Export (`sp-control`).

use std::collections::BTreeSet;
use std::path::Path;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, SourceName};
use sp_control::apply::apply_entry;
use sp_control::audit::{AuditAction, AuditRangeGap};
use sp_control::command::{
    Body, Command, CommandError, CommandScope, ControlEntry, Precondition, RecordKey,
};
use sp_control::erase::{ControlErasureMode, VoterDiskId};
use sp_control::registry::{
    AUDIT_RETENTION_WINDOW_NS, Ed25519SigningMeta, LogTemplateSpec, MAX_ELEVATION_LIFETIME_NS,
    MAX_SESSION_LIFETIME_NS, NANOS_PER_DAY, RestrictedRawPolicySpec, RetentionKind,
    SourceClassPolicy, SourceKind, TemplateFieldSpec, WorkflowAction, action_authorized,
    can_read_restricted_source, default_retention_days, resolve_principal_visibility,
    resolve_receipt_deadlines_array, resolve_restricted_raw_deadline, resolve_retention_deadlines,
    validate_https_origin,
};
use sp_control::retry::RetryConfig;
use sp_control::snapshot::{
    CONTROL_SNAPSHOT_CHUNK_TARGET, build_control_snapshot, verify_and_restore_snapshot,
};
use sp_control::state::ControlState;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_model::{Cause, Code, Id, Outcome, Signal};
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn hash_bytes(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    )
}

fn apply_at(
    state: &mut ControlState,
    seq: &mut u64,
    at_ns: i64,
    cmd: Command,
) -> Outcome<sp_control::command::CommandResult> {
    // Also exercise canonical SPCC wire round-trip on every valid command shape.
    if cmd.validate_shape().is_ok() {
        let encoded = cmd.encode().expect("command encode");
        let decoded = Command::decode(&encoded).expect("command decode");
        assert_eq!(decoded, cmd, "SPCC command wire round-trip mismatch");
    }
    *seq += 1;
    let entry = ControlEntry {
        admission_seq: *seq,
        admitted_at_ns: at_ns,
        term: 1,
        index: *seq,
        command: cmd,
    };
    let (out, _, _) = apply_entry(state, &entry);
    out
}

fn signing_meta(seed: u8, at_ns: i64) -> Ed25519SigningMeta {
    Ed25519SigningMeta {
        key_id: format!("ed25519-key-{seed}"),
        public_key: [seed.max(1); 32],
        signature: [seed.wrapping_add(1).max(1); 64],
        signed_at_ns: at_ns,
    }
}

fn structured_template() -> LogTemplateSpec {
    LogTemplateSpec {
        template_id: "http_req".to_owned(),
        revision: 1,
        pattern: "method={method} status={status}".to_owned(),
        fields: vec![TemplateFieldSpec {
            name: "method".to_owned(),
            field_type: "enum".to_owned(),
            allowed_values: vec!["GET".to_owned(), "POST".to_owned()],
            restricted_raw: false,
        }],
    }
}

fn restricted_raw_template() -> LogTemplateSpec {
    LogTemplateSpec {
        template_id: "raw_audit_line".to_owned(),
        revision: 1,
        pattern: "line={raw_line}".to_owned(),
        fields: vec![TemplateFieldSpec {
            name: "raw_line".to_owned(),
            field_type: "restricted_raw".to_owned(),
            allowed_values: Vec::new(),
            restricted_raw: true,
        }],
    }
}

// obligation: O56-1
#[test]
fn bootstrap_admin_creation_succeeds_once_and_conflicts_on_second_attempt() {
    let ctl = id(0xC0, 1);
    let admin1 = id(0x01, 1);
    let admin2 = id(0x01, 2);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    assert_eq!(state.record_version(&RecordKey::Bootstrap), 0);

    let first_cmd = Command {
        id: id(0x10, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Version(RecordKey::Bootstrap, 0),
        body: Body::BootstrapInstance {
            bootstrap_token_hash: hash_bytes(0xAA),
            admin_user_id: admin1,
            admin_email: "admin@example.com".to_owned(),
            password_hash: b"$argon2id$v=19$m=65536,t=3,p=2$salt$hash".to_vec(),
            audit_id: id(0x20, 1),
            request_id: id(0x30, 1),
        },
    };
    let out1 = apply_at(&mut state, &mut seq, 10_000, first_cmd.clone());
    assert!(matches!(out1, Outcome::Applied(_)));
    assert_eq!(state.record_version(&RecordKey::Bootstrap), 1);
    let boot = state.registry().bootstrap().expect("bootstrapped");
    assert_eq!(boot.admin_user_id, admin1);
    assert_eq!(boot.bootstrap_token_hash, hash_bytes(0xAA));
    let user = state.registry().user(admin1).expect("admin user");
    assert!(user.instance_admin && user.enabled);
    assert!(state.instances().get("bootstrap.completed").is_some());

    // Exact retry with the same command ID is idempotent.
    let retry_same = apply_at(&mut state, &mut seq, 11_000, first_cmd);
    assert_eq!(retry_same, out1);

    // Second bootstrap attempt with a new command ID (even with Precondition::None!) MUST Conflict.
    let second_cmd = Command {
        id: id(0x10, 2),
        issued_at_ns: 2_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::None,
        body: Body::BootstrapInstance {
            bootstrap_token_hash: hash_bytes(0xBB),
            admin_user_id: admin2,
            admin_email: "attacker@example.com".to_owned(),
            password_hash: b"$argon2id$v=19$m=65536,t=3,p=2$salt2$hash2".to_vec(),
            audit_id: id(0x20, 2),
            request_id: id(0x30, 2),
        },
    };
    let out2 = apply_at(&mut state, &mut seq, 12_000, second_cmd);
    assert_eq!(out2, Outcome::applied_rejected(Cause::Conflict));
    assert!(state.registry().user(admin2).is_none());
    assert_eq!(
        state
            .registry()
            .bootstrap()
            .expect("still first")
            .admin_user_id,
        admin1
    );

    // Precondition::Global is forbidden on bootstrap (O102-1).
    let global_cmd = Command {
        id: id(0x10, 3),
        issued_at_ns: 3_000,
        scope: CommandScope::InstanceAdmin,
        precondition: Precondition::Global(state.revision()),
        body: Body::BootstrapInstance {
            bootstrap_token_hash: hash_bytes(0xCC),
            admin_user_id: admin2,
            admin_email: "admin3@example.com".to_owned(),
            password_hash: b"hash".to_vec(),
            audit_id: id(0x20, 3),
            request_id: id(0x30, 3),
        },
    };
    assert_eq!(
        global_cmd.validate_shape(),
        Err(CommandError::GlobalPreconditionForbidden)
    );
}

// obligation: O56-1
#[test]
fn concurrent_admin_and_policy_writes_to_distinct_objects_in_same_org_succeed_while_same_object_conflicts()
 {
    let ctl = id(0xC0, 2);
    let org = id(0x01, 2);
    let actor = id(0x09, 2);
    let proj_a = id(0x02, 1);
    let proj_b = id(0x02, 2);
    let team_a = id(0x03, 1);
    let team_b = id(0x03, 2);
    let src_a = id(0x04, 1);
    let src_b = id(0x04, 2);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Seed org and two sources.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_000,
            Command {
                id: id(0x11, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org }, 0),
                body: Body::UpsertOrg {
                    org,
                    name: "acme".to_owned(),
                    enabled: true,
                    actor,
                    audit_id: id(0x21, 1),
                    request_id: id(0x31, 1),
                    reason: "create-org".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Snapshot versions of Project A and Project B BEFORE either write (both at version 0).
    let pa_ver = state.record_version(&RecordKey::RegistryProject {
        org,
        project: proj_a,
    });
    let pb_ver = state.record_version(&RecordKey::RegistryProject {
        org,
        project: proj_b,
    });
    assert_eq!((pa_ver, pb_ver), (0, 0));
    let org_epoch_before = state.authority().org(org).expect("org auth").policy_epoch;

    // Writer 1 writes Project A (bumps org policy_epoch & global revision).
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_000,
            Command {
                id: id(0x11, 2),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryProject {
                        org,
                        project: proj_a
                    },
                    pa_ver
                ),
                body: Body::UpsertProject {
                    org,
                    project: proj_a,
                    name: "proj-a".to_owned(),
                    enabled: true,
                    actor,
                    audit_id: id(0x21, 2),
                    request_id: id(0x31, 2),
                    reason: "create-proj-a".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(state.authority().org(org).expect("org auth").policy_epoch > org_epoch_before);

    // Writer 2 concurrently writes Project B using its pre-read version 0 -> MUST SUCCEED (O56-1)!
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_100,
            Command {
                id: id(0x11, 3),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryProject {
                        org,
                        project: proj_b
                    },
                    pb_ver
                ),
                body: Body::UpsertProject {
                    org,
                    project: proj_b,
                    name: "proj-b".to_owned(),
                    enabled: true,
                    actor,
                    audit_id: id(0x21, 3),
                    request_id: id(0x31, 3),
                    reason: "create-proj-b".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Concurrent Team A and Team B writes using their own pre-read versions both succeed.
    let ta_ver = state.record_version(&RecordKey::RegistryTeam { org, team: team_a });
    let tb_ver = state.record_version(&RecordKey::RegistryTeam { org, team: team_b });
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            3_000,
            Command {
                id: id(0x11, 4),
                issued_at_ns: 3_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTeam { org, team: team_a },
                    ta_ver
                ),
                body: Body::UpsertTeam {
                    org,
                    team: team_a,
                    name: "team-a".to_owned(),
                    members: BTreeSet::from([actor]),
                    projects: BTreeSet::from([proj_a]),
                    permissions: BTreeSet::from([Permission::TelemetryRead]),
                    enabled: true,
                    actor,
                    audit_id: id(0x21, 4),
                    request_id: id(0x31, 4),
                    reason: "create-team-a".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            3_100,
            Command {
                id: id(0x11, 5),
                issued_at_ns: 3_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTeam { org, team: team_b },
                    tb_ver
                ),
                body: Body::UpsertTeam {
                    org,
                    team: team_b,
                    name: "team-b".to_owned(),
                    members: BTreeSet::from([actor]),
                    projects: BTreeSet::from([proj_b]),
                    permissions: BTreeSet::from([Permission::IssuesWrite]),
                    enabled: true,
                    actor,
                    audit_id: id(0x21, 5),
                    request_id: id(0x31, 5),
                    reason: "create-team-b".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Conflicting write to the SAME object (Project A) with stale version 0 MUST return Conflict!
    let conflict = apply_at(
        &mut state,
        &mut seq,
        3_200,
        Command {
            id: id(0x11, 6),
            issued_at_ns: 3_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::RegistryProject {
                    org,
                    project: proj_a,
                },
                0,
            ),
            body: Body::UpsertProject {
                org,
                project: proj_a,
                name: "stale-overwrite".to_owned(),
                enabled: false,
                actor,
                audit_id: id(0x21, 6),
                request_id: id(0x31, 6),
                reason: "stale-write".to_owned(),
            },
        },
    );
    assert_eq!(conflict, Outcome::applied_rejected(Cause::Conflict));
    assert_eq!(
        state.registry().project(org, proj_a).expect("proj a").name,
        "proj-a"
    );

    // Concurrent typed policy writes to two distinct sources in the same org BOTH succeed, while
    // a stale write to the same source policy conflicts!
    for (i, (src, name, cred)) in [(src_a, "src-a", 0x11u8), (src_b, "src-b", 0x22u8)]
        .into_iter()
        .enumerate()
    {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                4_000 + i as i64,
                Command {
                    id: id(0x11, 10 + i as u64),
                    issued_at_ns: 4_000,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistrySource {
                            org,
                            project: proj_a,
                            source: src
                        },
                        0
                    ),
                    body: Body::OnboardSource {
                        org,
                        project: proj_a,
                        source: src,
                        name: name.to_owned(),
                        kind: SourceKind::Private,
                        class: SourceClassPolicy::Structured,
                        allowed_origins: Vec::new(),
                        credential_hash: hash_bytes(cred),
                        actor,
                        audit_id: id(0x21, 10 + i as u64),
                        request_id: id(0x31, 10 + i as u64),
                        reason: "onboard".to_owned(),
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    let pol_a_ver = state.record_version(&RecordKey::RegistryTypedPolicy {
        org,
        project: proj_a,
        source: src_a,
    });
    let pol_b_ver = state.record_version(&RecordKey::RegistryTypedPolicy {
        org,
        project: proj_a,
        source: src_b,
    });
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            5_000,
            Command {
                id: id(0x11, 20),
                issued_at_ns: 5_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTypedPolicy {
                        org,
                        project: proj_a,
                        source: src_a
                    },
                    pol_a_ver
                ),
                body: Body::PublishTypedSourcePolicy {
                    org,
                    project: proj_a,
                    source: src_a,
                    policy_revision: 1,
                    class: SourceClassPolicy::Structured,
                    allowed_signals: vec![Signal::Log, Signal::Metric],
                    templates: vec![structured_template()],
                    restricted_raw: None,
                    source_policy_days: 30,
                    signing: signing_meta(1, 5_000),
                    byte_cap: 10_000,
                    series_cap: 100,
                    field_cap: 50,
                    actor,
                    audit_id: id(0x21, 20),
                    request_id: id(0x31, 20),
                    reason: "publish-a".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            5_100,
            Command {
                id: id(0x11, 21),
                issued_at_ns: 5_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTypedPolicy {
                        org,
                        project: proj_a,
                        source: src_b
                    },
                    pol_b_ver
                ),
                body: Body::PublishTypedSourcePolicy {
                    org,
                    project: proj_a,
                    source: src_b,
                    policy_revision: 1,
                    class: SourceClassPolicy::Structured,
                    allowed_signals: vec![Signal::Log],
                    templates: vec![structured_template()],
                    restricted_raw: None,
                    source_policy_days: 30,
                    signing: signing_meta(2, 5_100),
                    byte_cap: 10_000,
                    series_cap: 100,
                    field_cap: 50,
                    actor,
                    audit_id: id(0x21, 21),
                    request_id: id(0x31, 21),
                    reason: "publish-b".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let pol_a_conflict = apply_at(
        &mut state,
        &mut seq,
        5_200,
        Command {
            id: id(0x11, 22),
            issued_at_ns: 5_200,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::RegistryTypedPolicy {
                    org,
                    project: proj_a,
                    source: src_a,
                },
                pol_a_ver, // stale: now 1
            ),
            body: Body::PublishTypedSourcePolicy {
                org,
                project: proj_a,
                source: src_a,
                policy_revision: 2,
                class: SourceClassPolicy::Structured,
                allowed_signals: vec![Signal::Log],
                templates: vec![structured_template()],
                restricted_raw: None,
                source_policy_days: 30,
                signing: signing_meta(3, 5_200),
                byte_cap: 10_000,
                series_cap: 100,
                field_cap: 50,
                actor,
                audit_id: id(0x21, 22),
                request_id: id(0x31, 22),
                reason: "stale-publish-a".to_owned(),
            },
        },
    );
    assert_eq!(pol_a_conflict, Outcome::applied_rejected(Cause::Conflict));
}

// deferred-obligation (unlanded): P-ingest-3
// obligation: O14-1
#[test]
fn restricted_source_reader_toggle_removes_source_from_that_reader_while_revoked_source_stays_readable_for_others()
 {
    let ctl = id(0xC0, 3);
    let org = id(0x01, 3);
    let project = id(0x02, 3);
    let source = id(0x03, 3);
    let owner = id(0x09, 1);
    let reader_a = id(0x09, 2);
    let reader_b = id(0x09, 3);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Create org, memberships, and RawRead grants for reader_a and reader_b.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_000,
            Command {
                id: id(0x12, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org }, 0),
                body: Body::UpsertOrg {
                    org,
                    name: "sec-org".to_owned(),
                    enabled: true,
                    actor: owner,
                    audit_id: id(0x22, 1),
                    request_id: id(0x32, 1),
                    reason: "init-org".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    for (i, (u, is_admin)) in [(owner, true), (reader_a, false), (reader_b, false)]
        .into_iter()
        .enumerate()
    {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                1_100 + i as i64,
                Command {
                    id: id(0x12, 2 + i as u64),
                    issued_at_ns: 1_100,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistryMembership { org, user: u },
                        0
                    ),
                    body: Body::UpsertMembership {
                        org,
                        user: u,
                        org_admin: is_admin,
                        active: true,
                        actor: owner,
                        audit_id: id(0x22, 2 + i as u64),
                        request_id: id(0x32, 2 + i as u64),
                        reason: "add-member".to_owned(),
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    for (i, reader) in [reader_a, reader_b].into_iter().enumerate() {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                1_200 + i as i64,
                Command {
                    id: id(0x12, 10 + i as u64),
                    issued_at_ns: 1_200,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistryRoleGrant {
                            org,
                            project,
                            principal: reader
                        },
                        0
                    ),
                    body: Body::UpsertRoleGrant {
                        org,
                        project,
                        principal: reader,
                        permissions: BTreeSet::from([
                            Permission::TelemetryRead,
                            Permission::RawRead
                        ]),
                        enabled: true,
                        actor: owner,
                        audit_id: id(0x22, 10 + i as u64),
                        request_id: id(0x32, 10 + i as u64),
                        reason: "grant-raw-read".to_owned(),
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    // Onboard a private restricted_raw source and publish a valid restricted_raw policy.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_000,
            Command {
                id: id(0x12, 20),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project,
                        source
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project,
                    source,
                    name: "raw-audit-log".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x55),
                    actor: owner,
                    audit_id: id(0x22, 20),
                    request_id: id(0x32, 20),
                    reason: "onboard-raw".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_100,
            Command {
                id: id(0x12, 21),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTypedPolicy {
                        org,
                        project,
                        source
                    },
                    0
                ),
                body: Body::PublishTypedSourcePolicy {
                    org,
                    project,
                    source,
                    policy_revision: 1,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_signals: vec![Signal::Log, Signal::Capability, Signal::Loss],
                    templates: vec![restricted_raw_template()],
                    restricted_raw: Some(RestrictedRawPolicySpec {
                        owner,
                        rationale: "incident-forensics".to_owned(),
                        expires_at_ns: 2_100 + 3 * NANOS_PER_DAY,
                        max_bytes: 16_384,
                        retention_days: 5,
                    }),
                    source_policy_days: 5,
                    signing: signing_meta(9, 2_100),
                    byte_cap: 100_000,
                    series_cap: 10,
                    field_cap: 10,
                    actor: owner,
                    audit_id: id(0x22, 21),
                    request_id: id(0x32, 21),
                    reason: "publish-raw-policy".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Enable restricted-source reader grant for BOTH reader_a and reader_b.
    for (i, reader) in [reader_a, reader_b].into_iter().enumerate() {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                2_200 + i as i64,
                Command {
                    id: id(0x12, 30 + i as u64),
                    issued_at_ns: 2_200,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistryRestrictedReader {
                            org,
                            project,
                            source,
                            principal: reader
                        },
                        0
                    ),
                    body: Body::SetRestrictedSourceReader {
                        org,
                        project,
                        source,
                        principal: reader,
                        enabled: true,
                        actor: owner,
                        audit_id: id(0x22, 30 + i as u64),
                        request_id: id(0x32, 30 + i as u64),
                        reason: "enable-reader".to_owned(),
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    let sname = SourceName::new("raw-audit-log").expect("valid source name");
    let vis_a_before = resolve_principal_visibility(&state, org, reader_a);
    let vis_b_before = resolve_principal_visibility(&state, org, reader_b);
    assert!(vis_a_before.allows_restricted_source(project, &sname));
    assert!(vis_b_before.allows_restricted_source(project, &sname));
    assert!(can_read_restricted_source(
        &state, org, project, source, reader_a
    ));
    assert!(can_read_restricted_source(
        &state, org, project, source, reader_b
    ));

    // Verify our visibility fingerprint matches sp_auth::Scope::fingerprint byte-for-byte!
    let expected_scope_a = issue_scope(
        org,
        reader_a,
        PolicyEpoch::new(vis_a_before.policy_epoch),
        &[
            (project, Permission::TelemetryRead),
            (project, Permission::RawRead),
        ],
        &[(project, sname.clone())],
    );
    assert_eq!(
        &vis_a_before.fingerprint,
        expected_scope_a.fingerprint().as_bytes()
    );

    // O14-1: Toggle reader_a's grant OFF -> removes source from reader_a immediately & changes
    // reader_a's fingerprint, while leaving reader_b unchanged!
    let epoch_before_toggle = state.authority().org(org).expect("auth").policy_epoch;
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            3_000,
            Command {
                id: id(0x12, 40),
                issued_at_ns: 3_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRestrictedReader {
                        org,
                        project,
                        source,
                        principal: reader_a
                    },
                    1
                ),
                body: Body::SetRestrictedSourceReader {
                    org,
                    project,
                    source,
                    principal: reader_a,
                    enabled: false,
                    actor: owner,
                    audit_id: id(0x22, 40),
                    request_id: id(0x32, 40),
                    reason: "disable-reader-a".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(state.authority().org(org).expect("auth").policy_epoch > epoch_before_toggle);

    let vis_a_after = resolve_principal_visibility(&state, org, reader_a);
    let vis_b_after = resolve_principal_visibility(&state, org, reader_b);
    assert!(!vis_a_after.allows_restricted_source(project, &sname));
    assert_ne!(
        vis_a_after.fingerprint, vis_a_before.fingerprint,
        "reader A fingerprint MUST change immediately on reader switch OFF"
    );
    assert!(!can_read_restricted_source(
        &state, org, project, source, reader_a
    ));
    assert!(vis_b_after.allows_restricted_source(project, &sname));
    assert_eq!(vis_b_after.fingerprint, vis_b_before.fingerprint);
    assert!(can_read_restricted_source(
        &state, org, project, source, reader_b
    ));

    // Revoking the source stops ingestion credential validity, while leaving revoked-source
    // readability unchanged for authorized reader_b (O14-1)!
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            4_000,
            Command {
                id: id(0x12, 41),
                issued_at_ns: 4_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project,
                        source
                    },
                    2 // version 1 onboard + version 2 policy publish
                ),
                body: Body::RevokeSource {
                    org,
                    project,
                    source,
                    actor: owner,
                    audit_id: id(0x22, 41),
                    request_id: id(0x32, 41),
                    reason: "revoke-source".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .lookup_active_source_by_credential_hash(&hash_bytes(0x55))
            .is_none(),
        "revoked source credential must no longer authenticate"
    );
    assert!(
        can_read_restricted_source(&state, org, project, source, reader_b),
        "revoked source data must stay readable for authorized reader_b (O14-1)"
    );
    assert!(
        !can_read_restricted_source(&state, org, project, source, reader_a),
        "reader_a whose switch is OFF must remain denied"
    );
    // Org admin (owner) has OrgAdmin on org but NO implicit RawRead/TelemetryRead on project!
    let vis_owner = resolve_principal_visibility(&state, org, owner);
    assert!(vis_owner.allows(org, Permission::OrgAdmin));
    assert!(!vis_owner.allows(project, Permission::TelemetryRead));
    assert!(!vis_owner.allows(project, Permission::RawRead));
}

// obligation: O20-1
#[test]
fn action_permission_matrix_enforces_incidents_issues_grouping_org_admin_and_rules_write_boundary()
{
    let org = id(0x01, 4);
    let principal = id(0x09, 4);
    let p1 = id(0x02, 1);
    let p2 = id(0x02, 2);
    let epoch = PolicyEpoch::new(1);

    let make = |grants: &[(Id, Permission)]| issue_scope(org, principal, epoch, grants, &[]);

    // 1. rules.write alone authorizes NO incident, issue, grouping, or org-admin action!
    let rules_only = make(&[(p1, Permission::RulesWrite)]);
    assert!(!action_authorized(
        &rules_only,
        WorkflowAction::IncidentAction { project: p1 }
    ));
    assert!(!action_authorized(
        &rules_only,
        WorkflowAction::IssueAction { project: p1 }
    ));
    assert!(!action_authorized(
        &rules_only,
        WorkflowAction::GroupingMigration { project: p1 }
    ));
    assert!(!action_authorized(
        &rules_only,
        WorkflowAction::OrgAdminAction
    ));

    // Even rules.write + policy.write without issues.write/incidents.write authorizes none!
    let rules_and_policy = make(&[(p1, Permission::RulesWrite), (p1, Permission::PolicyWrite)]);
    assert!(!action_authorized(
        &rules_and_policy,
        WorkflowAction::IncidentAction { project: p1 }
    ));
    assert!(!action_authorized(
        &rules_and_policy,
        WorkflowAction::IssueAction { project: p1 }
    ));
    assert!(!action_authorized(
        &rules_and_policy,
        WorkflowAction::GroupingMigration { project: p1 }
    ));

    // 2. incidents.write authorizes ONLY IncidentAction on that exact project.
    let inc_only = make(&[(p1, Permission::IncidentsWrite)]);
    assert!(action_authorized(
        &inc_only,
        WorkflowAction::IncidentAction { project: p1 }
    ));
    assert!(!action_authorized(
        &inc_only,
        WorkflowAction::IncidentAction { project: p2 }
    ));
    assert!(!action_authorized(
        &inc_only,
        WorkflowAction::IssueAction { project: p1 }
    ));
    assert!(!action_authorized(
        &inc_only,
        WorkflowAction::GroupingMigration { project: p1 }
    ));

    // 3. issues.write alone authorizes IssueAction, NOT IncidentAction or GroupingMigration.
    let iss_only = make(&[(p1, Permission::IssuesWrite)]);
    assert!(action_authorized(
        &iss_only,
        WorkflowAction::IssueAction { project: p1 }
    ));
    assert!(!action_authorized(
        &iss_only,
        WorkflowAction::IssueAction { project: p2 }
    ));
    assert!(!action_authorized(
        &iss_only,
        WorkflowAction::IncidentAction { project: p1 }
    ));
    assert!(!action_authorized(
        &iss_only,
        WorkflowAction::GroupingMigration { project: p1 }
    ));

    // 4. GroupingMigration requires BOTH issues.write AND policy.write on the same project.
    let policy_only = make(&[(p1, Permission::PolicyWrite)]);
    assert!(!action_authorized(
        &policy_only,
        WorkflowAction::GroupingMigration { project: p1 }
    ));
    let split_projects = make(&[(p1, Permission::IssuesWrite), (p2, Permission::PolicyWrite)]);
    assert!(!action_authorized(
        &split_projects,
        WorkflowAction::GroupingMigration { project: p1 }
    ));
    let grouping_both = make(&[(p1, Permission::IssuesWrite), (p1, Permission::PolicyWrite)]);
    assert!(action_authorized(
        &grouping_both,
        WorkflowAction::GroupingMigration { project: p1 }
    ));
    assert!(action_authorized(
        &grouping_both,
        WorkflowAction::IssueAction { project: p1 }
    ));
    assert!(!action_authorized(
        &grouping_both,
        WorkflowAction::IncidentAction { project: p1 }
    ));

    // 5. org.admin holds ALL org actions across projects.
    let org_admin = make(&[(org, Permission::OrgAdmin)]);
    assert!(action_authorized(
        &org_admin,
        WorkflowAction::IncidentAction { project: p1 }
    ));
    assert!(action_authorized(
        &org_admin,
        WorkflowAction::IssueAction { project: p2 }
    ));
    assert!(action_authorized(
        &org_admin,
        WorkflowAction::GroupingMigration { project: p1 }
    ));
    assert!(action_authorized(
        &org_admin,
        WorkflowAction::OrgAdminAction
    ));

    // 6. No other single permission accidentally authorizes any of these actions.
    for perm in Permission::ALL {
        let s = make(&[(p1, perm)]);
        assert_eq!(
            action_authorized(&s, WorkflowAction::IncidentAction { project: p1 }),
            matches!(perm, Permission::IncidentsWrite | Permission::OrgAdmin)
        );
        assert_eq!(
            action_authorized(&s, WorkflowAction::IssueAction { project: p1 }),
            matches!(perm, Permission::IssuesWrite | Permission::OrgAdmin)
        );
        assert_eq!(
            action_authorized(&s, WorkflowAction::GroupingMigration { project: p1 }),
            perm == Permission::OrgAdmin
        );
    }
}

// obligation: O21-1
#[test]
fn retention_deadlines_resolve_from_defaults_and_audited_overrides_never_source_policy_days() {
    let ctl = id(0xC0, 5);
    let org = id(0x01, 5);
    let p1 = id(0x02, 1);
    let p2 = id(0x02, 2);
    let source = id(0x03, 5);
    let actor = id(0x09, 5);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    let now_ns = 100 * NANOS_PER_DAY;

    // 1. Verify design defaults before any overrides.
    assert_eq!(
        default_retention_days(RetentionKind::Signal(Signal::Metric)),
        14
    );
    assert_eq!(
        default_retention_days(RetentionKind::Signal(Signal::Log)),
        14
    );
    assert_eq!(
        default_retention_days(RetentionKind::Signal(Signal::Span)),
        14
    );
    assert_eq!(
        default_retention_days(RetentionKind::Signal(Signal::Error)),
        90
    );
    assert_eq!(
        default_retention_days(RetentionKind::Signal(Signal::ReplayChunk)),
        7
    );
    assert_eq!(default_retention_days(RetentionKind::RestrictedRaw), 1);
    assert_eq!(default_retention_days(RetentionKind::Audit), 365);

    // 2. Publish a source policy with source_policy_days = 180 (must NEVER affect deadlines!).
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            now_ns,
            Command {
                id: id(0x13, 1),
                issued_at_ns: now_ns,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project: p1,
                        source
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project: p1,
                    source,
                    name: "app-logs".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::Structured,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x71),
                    actor,
                    audit_id: id(0x23, 1),
                    request_id: id(0x33, 1),
                    reason: "onboard".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            now_ns,
            Command {
                id: id(0x13, 2),
                issued_at_ns: now_ns,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTypedPolicy {
                        org,
                        project: p1,
                        source
                    },
                    0
                ),
                body: Body::PublishTypedSourcePolicy {
                    org,
                    project: p1,
                    source,
                    policy_revision: 1,
                    class: SourceClassPolicy::Structured,
                    allowed_signals: vec![Signal::Log, Signal::Metric],
                    templates: vec![structured_template()],
                    restricted_raw: None,
                    source_policy_days: 180,
                    signing: signing_meta(5, now_ns),
                    byte_cap: 100_000,
                    series_cap: 100,
                    field_cap: 100,
                    actor,
                    audit_id: id(0x23, 2),
                    request_id: id(0x33, 2),
                    reason: "publish-180d".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Even though source_policy_days = 180, resolved deadlines STILL use design defaults (14d)!
    let defaults_map = resolve_retention_deadlines(
        &state,
        org,
        p1,
        &[
            Signal::Log,
            Signal::Metric,
            Signal::Error,
            Signal::ReplayChunk,
        ],
        now_ns,
    );
    assert_eq!(defaults_map[&Signal::Log], now_ns + 14 * NANOS_PER_DAY);
    assert_eq!(defaults_map[&Signal::Metric], now_ns + 14 * NANOS_PER_DAY);
    assert_eq!(defaults_map[&Signal::Error], now_ns + 90 * NANOS_PER_DAY);
    assert_eq!(
        defaults_map[&Signal::ReplayChunk],
        now_ns + 7 * NANOS_PER_DAY
    );

    // 3. Apply audited org-level override (Log -> 30d) and project-level override on p1 (Log -> 60d),
    //    plus RestrictedRaw org override (5d).
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            now_ns,
            Command {
                id: id(0x13, 3),
                issued_at_ns: now_ns,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRetention {
                        org,
                        project: None,
                        kind: RetentionKind::Signal(Signal::Log)
                    },
                    0
                ),
                body: Body::SetRetentionOverride {
                    org,
                    project: None,
                    kind: RetentionKind::Signal(Signal::Log),
                    days: 30,
                    actor,
                    audit_id: id(0x23, 3),
                    request_id: id(0x33, 3),
                    reason: "org-log-30d".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            now_ns,
            Command {
                id: id(0x13, 4),
                issued_at_ns: now_ns,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRetention {
                        org,
                        project: Some(p1),
                        kind: RetentionKind::Signal(Signal::Log)
                    },
                    0
                ),
                body: Body::SetRetentionOverride {
                    org,
                    project: Some(p1),
                    kind: RetentionKind::Signal(Signal::Log),
                    days: 60,
                    actor,
                    audit_id: id(0x23, 4),
                    request_id: id(0x33, 4),
                    reason: "p1-log-60d".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            now_ns,
            Command {
                id: id(0x13, 5),
                issued_at_ns: now_ns,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRetention {
                        org,
                        project: None,
                        kind: RetentionKind::RestrictedRaw
                    },
                    0
                ),
                body: Body::SetRetentionOverride {
                    org,
                    project: None,
                    kind: RetentionKind::RestrictedRaw,
                    days: 5,
                    actor,
                    audit_id: id(0x23, 5),
                    request_id: id(0x33, 5),
                    reason: "org-raw-5d".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // p1 gets 60d (project override), p2 gets 30d (org override), Metric stays 14d (default).
    let d_p1 = state.resolve_retention_deadlines(org, p1, &[Signal::Log, Signal::Metric], now_ns);
    let d_p2 = state.resolve_retention_deadlines(org, p2, &[Signal::Log, Signal::Metric], now_ns);
    assert_eq!(d_p1[&Signal::Log], now_ns + 60 * NANOS_PER_DAY);
    assert_eq!(d_p2[&Signal::Log], now_ns + 30 * NANOS_PER_DAY);
    assert_eq!(d_p1[&Signal::Metric], now_ns + 14 * NANOS_PER_DAY);
    assert_eq!(
        resolve_restricted_raw_deadline(&state, org, p1, now_ns),
        now_ns + 5 * NANOS_PER_DAY
    );

    let raw_arr = resolve_receipt_deadlines_array(
        &state,
        org,
        p1,
        &[Signal::Log, Signal::Capability],
        true,
        now_ns,
    );
    assert_eq!(
        raw_arr[usize::from(Signal::Log.code())],
        now_ns + 5 * NANOS_PER_DAY
    );
    assert_eq!(
        raw_arr[usize::from(Signal::Capability.code())],
        now_ns + 14 * NANOS_PER_DAY
    );
    assert_eq!(raw_arr[usize::from(Signal::Metric.code())], 0);

    // 4. Out-of-range retention overrides are rejected (0d, >3650d, restricted_raw >7d, audit <365d).
    for (proj, kind, bad_days) in [
        (None, RetentionKind::Signal(Signal::Log), 0u16),
        (None, RetentionKind::Signal(Signal::Log), 3_651u16),
        (None, RetentionKind::RestrictedRaw, 8u16),
        (None, RetentionKind::Audit, 364u16),
        (Some(p1), RetentionKind::Audit, 400u16),
    ] {
        let bad = Command {
            id: id(0x13, 99),
            issued_at_ns: now_ns,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::SetRetentionOverride {
                org,
                project: proj,
                kind,
                days: bad_days,
                actor,
                audit_id: id(0x23, 99),
                request_id: id(0x33, 99),
                reason: "invalid-bounds".to_owned(),
            },
        };
        assert!(
            bad.validate_shape().is_err(),
            "expected ({proj:?}, {kind:?}, {bad_days}) to fail validation"
        );
    }
}

// deferred-obligation (unlanded): P-ingest-3
#[test]
fn source_onboarding_typed_policy_validation_revision_monotonicity_and_credential_rotation() {
    let ctl = id(0xC0, 6);
    let org = id(0x01, 6);
    let project = id(0x02, 6);
    let browser_src = id(0x03, 1);
    let raw_src = id(0x03, 2);
    let actor = id(0x09, 6);
    let outsider = id(0x09, 99);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Seed active membership for actor (not outsider).
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_000,
            Command {
                id: id(0x14, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryMembership { org, user: actor },
                    0
                ),
                body: Body::UpsertMembership {
                    org,
                    user: actor,
                    org_admin: true,
                    active: true,
                    actor,
                    audit_id: id(0x24, 1),
                    request_id: id(0x34, 1),
                    reason: "add-owner".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Browser source rejects http://, wildcard, empty origins, and RestrictedRaw class.
    for (origins, class) in [
        (vec![], SourceClassPolicy::Structured),
        (
            vec!["http://app.example.com".to_owned()],
            SourceClassPolicy::Structured,
        ),
        (
            vec!["https://*.example.com".to_owned()],
            SourceClassPolicy::Structured,
        ),
        (
            vec!["https://app.example.com/path".to_owned()],
            SourceClassPolicy::Structured,
        ),
        (
            vec!["https://app.example.com".to_owned()],
            SourceClassPolicy::RestrictedRaw,
        ),
    ] {
        let bad = Command {
            id: id(0x14, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::OnboardSource {
                org,
                project,
                source: browser_src,
                name: "web-sdk".to_owned(),
                kind: SourceKind::Browser,
                class,
                allowed_origins: origins.clone(),
                credential_hash: hash_bytes(0x31),
                actor,
                audit_id: id(0x24, 2),
                request_id: id(0x34, 2),
                reason: "invalid-browser".to_owned(),
            },
        };
        assert!(
            bad.validate_shape().is_err(),
            "browser source ({origins:?}, {class:?}) must fail validation"
        );
    }

    // Valid browser structured source onboarding succeeds.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_100,
            Command {
                id: id(0x14, 3),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project,
                        source: browser_src
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project,
                    source: browser_src,
                    name: "web-sdk".to_owned(),
                    kind: SourceKind::Browser,
                    class: SourceClassPolicy::Structured,
                    allowed_origins: vec!["https://app.example.com".to_owned()],
                    credential_hash: hash_bytes(0x31),
                    actor,
                    audit_id: id(0x24, 3),
                    request_id: id(0x34, 3),
                    reason: "onboard-browser".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Duplicate onboarding of same source or same credential hash conflicts.
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            2_200,
            Command {
                id: id(0x14, 4),
                issued_at_ns: 2_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::OnboardSource {
                    org,
                    project,
                    source: raw_src,
                    name: "other-src".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x31), // duplicate credential hash
                    actor,
                    audit_id: id(0x24, 4),
                    request_id: id(0x34, 4),
                    reason: "dup-cred".to_owned(),
                },
            }
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );

    // Onboard private restricted_raw source with distinct credential hash.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_300,
            Command {
                id: id(0x14, 5),
                issued_at_ns: 2_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project,
                        source: raw_src
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project,
                    source: raw_src,
                    name: "priv-raw".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x32),
                    actor,
                    audit_id: id(0x24, 5),
                    request_id: id(0x34, 5),
                    reason: "onboard-raw".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Restricted raw policy with non-member owner is Forbidden.
    let bad_owner = apply_at(
        &mut state,
        &mut seq,
        2_400,
        Command {
            id: id(0x14, 6),
            issued_at_ns: 2_400,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::RegistryTypedPolicy {
                    org,
                    project,
                    source: raw_src,
                },
                0,
            ),
            body: Body::PublishTypedSourcePolicy {
                org,
                project,
                source: raw_src,
                policy_revision: 1,
                class: SourceClassPolicy::RestrictedRaw,
                allowed_signals: vec![Signal::Log],
                templates: vec![restricted_raw_template()],
                restricted_raw: Some(RestrictedRawPolicySpec {
                    owner: outsider,
                    rationale: "not-a-member".to_owned(),
                    expires_at_ns: 10 * NANOS_PER_DAY,
                    max_bytes: 4096,
                    retention_days: 7,
                }),
                source_policy_days: 7,
                signing: signing_meta(7, 2_400),
                byte_cap: 10_000,
                series_cap: 10,
                field_cap: 10,
                actor,
                audit_id: id(0x24, 6),
                request_id: id(0x34, 6),
                reason: "bad-owner".to_owned(),
            },
        },
    );
    assert_eq!(bad_owner, Outcome::applied_rejected(Cause::Forbidden));

    // Restricted raw policy with >7d retention or Metric signal fails shape validation.
    let raw_over_7d = Command {
        id: id(0x14, 7),
        issued_at_ns: 2_500,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PublishTypedSourcePolicy {
            org,
            project,
            source: raw_src,
            policy_revision: 1,
            class: SourceClassPolicy::RestrictedRaw,
            allowed_signals: vec![Signal::Log],
            templates: vec![restricted_raw_template()],
            restricted_raw: Some(RestrictedRawPolicySpec {
                owner: actor,
                rationale: "too-long".to_owned(),
                expires_at_ns: 10 * NANOS_PER_DAY,
                max_bytes: 4096,
                retention_days: 8,
            }),
            source_policy_days: 7,
            signing: signing_meta(7, 2_500),
            byte_cap: 10_000,
            series_cap: 10,
            field_cap: 10,
            actor,
            audit_id: id(0x24, 7),
            request_id: id(0x34, 7),
            reason: "over-7d".to_owned(),
        },
    };
    assert!(raw_over_7d.validate_shape().is_err());

    // Publish valid rev 1 then rev 2 on browser_src; skipping to rev 4 conflicts.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            3_000,
            Command {
                id: id(0x14, 8),
                issued_at_ns: 3_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryTypedPolicy {
                        org,
                        project,
                        source: browser_src
                    },
                    0
                ),
                body: Body::PublishTypedSourcePolicy {
                    org,
                    project,
                    source: browser_src,
                    policy_revision: 1,
                    class: SourceClassPolicy::Structured,
                    allowed_signals: vec![Signal::Log, Signal::Error],
                    templates: vec![structured_template()],
                    restricted_raw: None,
                    source_policy_days: 14,
                    signing: signing_meta(3, 3_000),
                    byte_cap: 50_000,
                    series_cap: 100,
                    field_cap: 50,
                    actor,
                    audit_id: id(0x24, 8),
                    request_id: id(0x34, 8),
                    reason: "rev-1".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let skipped = apply_at(
        &mut state,
        &mut seq,
        3_100,
        Command {
            id: id(0x14, 9),
            issued_at_ns: 3_100,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::Version(
                RecordKey::RegistryTypedPolicy {
                    org,
                    project,
                    source: browser_src,
                },
                1,
            ),
            body: Body::PublishTypedSourcePolicy {
                org,
                project,
                source: browser_src,
                policy_revision: 3, // skipped rev 2!
                class: SourceClassPolicy::Structured,
                allowed_signals: vec![Signal::Log],
                templates: vec![structured_template()],
                restricted_raw: None,
                source_policy_days: 14,
                signing: signing_meta(4, 3_100),
                byte_cap: 50_000,
                series_cap: 100,
                field_cap: 50,
                actor,
                audit_id: id(0x24, 9),
                request_id: id(0x34, 9),
                reason: "skip-rev".to_owned(),
            },
        },
    );
    assert_eq!(skipped, Outcome::applied_rejected(Cause::Conflict));

    // Rotate credential hash on browser_src -> old hash stops authenticating, new hash succeeds.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            3_200,
            Command {
                id: id(0x14, 10),
                issued_at_ns: 3_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project,
                        source: browser_src
                    },
                    2
                ),
                body: Body::RotateSourceCredential {
                    org,
                    project,
                    source: browser_src,
                    new_credential_hash: hash_bytes(0x33),
                    actor,
                    audit_id: id(0x24, 10),
                    request_id: id(0x34, 10),
                    reason: "rotate-cred".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .lookup_active_source_by_credential_hash(&hash_bytes(0x31))
            .is_none()
    );
    assert_eq!(
        state
            .registry()
            .lookup_active_source_by_credential_hash(&hash_bytes(0x33))
            .expect("new cred active")
            .source,
        browser_src
    );
}

// obligation: D4-5, O47-1
#[test]
fn sessions_totp_api_tokens_elevation_and_bounded_365d_audit_export_persist_across_reopen_and_snapshot()
 {
    let ctl = id(0xC0, 7);
    let org1 = id(0x01, 1);
    let org2 = id(0x01, 2);
    let proj1 = id(0x02, 1);
    let user = id(0x09, 7);
    let sess1 = id(0x50, 1);
    let sess2 = id(0x50, 2);
    let tok1 = id(0x60, 1);
    let elev1 = id(0x70, 1);

    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 7), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(701), Path::new("ctl"), cfg.clone()).expect("create domain");

    let t0 = 10 * NANOS_PER_DAY;
    let commit = |dom: &mut ControlDomain<SimDisk>, cmd: Command, at_ns: i64| {
        let (out, _) = dom.commit_command(cmd, at_ns, 1).expect("commit");
        out
    };

    // 1. Seed enabled instance_admin user, org1, org2, and active membership for user in org1.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 100),
                issued_at_ns: t0,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user }, 0),
                body: Body::UpsertUser {
                    user,
                    email: "ops-admin@example.com".to_owned(),
                    password_hash: b"$argon2id$ops-admin-hash".to_vec(),
                    instance_admin: true,
                    enabled: true,
                    actor: user,
                    audit_id: id(0x25, 100),
                    request_id: id(0x35, 100),
                    reason: "seed-instance-admin".to_owned(),
                },
            },
            t0
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 1),
                issued_at_ns: t0,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org: org1 }, 0),
                body: Body::UpsertOrg {
                    org: org1,
                    name: "org-one".to_owned(),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x25, 1),
                    request_id: id(0x35, 1),
                    reason: "org1-init".to_owned(),
                },
            },
            t0
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 2),
                issued_at_ns: t0,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org: org2 }, 0),
                body: Body::UpsertOrg {
                    org: org2,
                    name: "org-two".to_owned(),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x25, 2),
                    request_id: id(0x35, 2),
                    reason: "org2-init".to_owned(),
                },
            },
            t0 + 100
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 3),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org1 },
                precondition: Precondition::Version(
                    RecordKey::RegistryMembership { org: org1, user },
                    0
                ),
                body: Body::UpsertMembership {
                    org: org1,
                    user,
                    org_admin: true,
                    active: true,
                    actor: user,
                    audit_id: id(0x25, 3),
                    request_id: id(0x35, 3),
                    reason: "member".to_owned(),
                },
            },
            t0 + 200
        ),
        Outcome::Applied(_)
    ));

    // 2. Session create -> rotate -> verify old revoked and new active.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 4),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: user,
                        session_id: sess1
                    },
                    0
                ),
                body: Body::CreateSession {
                    principal: user,
                    session_id: sess1,
                    session_token_hash: hash_bytes(0xA1),
                    csrf_token_hash: hash_bytes(0xB1),
                    expires_at_ns: t0 + 12 * 3_600 * 1_000_000_000,
                },
            },
            t0 + 300
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 5),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: user,
                        session_id: sess1
                    },
                    1
                ),
                body: Body::RotateSession {
                    principal: user,
                    old_session_id: sess1,
                    new_session_id: sess2,
                    new_session_token_hash: hash_bytes(0xA2),
                    new_csrf_token_hash: hash_bytes(0xB2),
                    new_expires_at_ns: t0 + 12 * 3_600 * 1_000_000_000,
                },
            },
            t0 + 400
        ),
        Outcome::Applied(_)
    ));
    assert!(
        dom.state()
            .registry()
            .lookup_active_session_by_hash(&hash_bytes(0xA1), t0 + 500)
            .is_none()
    );
    assert_eq!(
        dom.state()
            .registry()
            .lookup_active_session_by_hash(&hash_bytes(0xA2), t0 + 500)
            .expect("rotated session active")
            .session_id,
        sess2
    );

    // 3. TOTP enrollment + step replay protection + one-use recovery code consumption.
    let rc1 = hash_bytes(0xC1);
    let rc2 = hash_bytes(0xC2);
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 6),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(RecordKey::RegistryTotp { principal: user }, 0),
                body: Body::SetTotp {
                    principal: user,
                    encrypted_secret_envelope: b"aes256gcm:envelope-ciphertext".to_vec(),
                    key_id: "env-key-1".to_owned(),
                    enabled: true,
                    recovery_code_hashes: vec![rc1, rc2],
                },
            },
            t0 + 500
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 7),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(RecordKey::RegistryTotp { principal: user }, 1),
                body: Body::ConsumeTotpStep {
                    principal: user,
                    step: 500,
                },
            },
            t0 + 600
        ),
        Outcome::Applied(_)
    ));
    // Replaying step 500 MUST Conflict!
    assert_eq!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 8),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(RecordKey::RegistryTotp { principal: user }, 2),
                body: Body::ConsumeTotpStep {
                    principal: user,
                    step: 500,
                },
            },
            t0 + 650
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );
    // Recovery code rc1 works once, then conflicts on second attempt.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 9),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(RecordKey::RegistryTotp { principal: user }, 2),
                body: Body::ConsumeRecoveryCode {
                    principal: user,
                    code_hash: rc1,
                },
            },
            t0 + 700
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 10),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(RecordKey::RegistryTotp { principal: user }, 3),
                body: Body::ConsumeRecoveryCode {
                    principal: user,
                    code_hash: rc1,
                },
            },
            t0 + 750
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );

    // 4. API token issue (keyed hash only; OrgAdmin rejected) + revoke.
    let bad_admin_tok = Command {
        id: id(0x15, 11),
        issued_at_ns: t0,
        scope: CommandScope::OrgScoped { org: org1 },
        precondition: Precondition::None,
        body: Body::IssueApiToken {
            org: org1,
            token_id: tok1,
            principal: user,
            token_hash: hash_bytes(0xD1),
            projects: BTreeSet::from([proj1]),
            permissions: BTreeSet::from([Permission::OrgAdmin]),
            expires_at_ns: t0 + 30 * NANOS_PER_DAY,
            actor: user,
            audit_id: id(0x25, 11),
            request_id: id(0x35, 11),
            reason: "bad-admin-tok".to_owned(),
        },
    };
    assert!(bad_admin_tok.validate_shape().is_err());

    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 12),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org1 },
                precondition: Precondition::Version(
                    RecordKey::RegistryApiToken {
                        org: org1,
                        token_id: tok1
                    },
                    0
                ),
                body: Body::IssueApiToken {
                    org: org1,
                    token_id: tok1,
                    principal: user,
                    token_hash: hash_bytes(0xD1),
                    projects: BTreeSet::from([proj1]),
                    permissions: BTreeSet::from([Permission::TelemetryRead]),
                    expires_at_ns: t0 + 30 * NANOS_PER_DAY,
                    actor: user,
                    audit_id: id(0x25, 12),
                    request_id: id(0x35, 12),
                    reason: "issue-tok".to_owned(),
                },
            },
            t0 + 800
        ),
        Outcome::Applied(_)
    ));
    assert!(
        dom.state()
            .registry()
            .lookup_active_api_token_by_hash(&hash_bytes(0xD1), t0 + 900)
            .is_some()
    );

    // 5. Elevation grant bound to committed audit ID + <= 15m expiry (rejects > 15m).
    let over_15m = Command {
        id: id(0x15, 13),
        issued_at_ns: t0,
        scope: CommandScope::LoginScoped { principal: user },
        precondition: Precondition::None,
        body: Body::GrantElevation {
            elevation_id: elev1,
            principal: user,
            session_id: sess2,
            orgs: BTreeSet::from([org1]),
            ttl_ns: MAX_ELEVATION_LIFETIME_NS + 1,
            audit_id: id(0x25, 13),
            request_id: id(0x35, 13),
            reason: "too-long-elev".to_owned(),
        },
    };
    assert!(over_15m.validate_shape().is_err());

    let elev_audit_id = id(0x25, 14);
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x15, 14),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: user },
                precondition: Precondition::Version(
                    RecordKey::RegistryElevation {
                        elevation_id: elev1
                    },
                    0
                ),
                body: Body::GrantElevation {
                    elevation_id: elev1,
                    principal: user,
                    session_id: sess2,
                    orgs: BTreeSet::from([org1]),
                    ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                    audit_id: elev_audit_id,
                    request_id: id(0x35, 14),
                    reason: "incident-elev".to_owned(),
                },
            },
            t0 + 1_000
        ),
        Outcome::Applied(_)
    ));
    let elev_rec = dom
        .state()
        .registry()
        .elevation(elev1)
        .expect("elevation")
        .clone();
    assert_eq!(elev_rec.audit_id, elev_audit_id);
    assert_eq!(
        dom.state()
            .audits()
            .get(elev_rec.audit_seq)
            .expect("bound audit")
            .action,
        AuditAction::ElevationGrant
    );
    assert!(
        dom.state()
            .registry()
            .active_elevation(
                elev1,
                user,
                sess2,
                org1,
                t0 + 1_000 + MAX_ELEVATION_LIFETIME_NS - 1
            )
            .is_some()
    );
    assert!(
        dom.state()
            .registry()
            .active_elevation(
                elev1,
                user,
                sess2,
                org1,
                t0 + 1_000 + MAX_ELEVATION_LIFETIME_NS
            )
            .is_none(),
        "elevation MUST expire strictly at 15m boundary"
    );

    // 6. Verify bit-for-bit persistence across ControlSnapshot AND ControlDomain reopen!
    let digest_before = dom.state().state_digest();
    let snap = build_control_snapshot(
        cfg.identity.cluster_id,
        1,
        dom.state(),
        CONTROL_SNAPSHOT_CHUNK_TARGET,
    )
    .expect("build snapshot");
    let restored = verify_and_restore_snapshot(&snap, cfg.retry).expect("restore snapshot");
    assert_eq!(restored.state_digest(), digest_before);

    let disk = dom.into_disk().expect("into_disk");
    let (mut reopened, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen domain");
    assert_eq!(reopened.state().state_digest(), digest_before);

    // 7. Monotonic per-org audit sequence assignment & 365-day bounded export (D4-5, O47-1).
    // org1 has 4 committed audits so far (OrgUpsert, MembershipChange, TokenIssue, ElevationGrant),
    // org2 has 1 committed audit (OrgUpsert).
    assert_eq!(reopened.state().audits().last_org_seq(org1), 4);
    assert_eq!(reopened.state().audits().last_org_seq(org2), 1);

    let page_ok = reopened
        .state()
        .audits()
        .export_org_365d(org1, 1, 4, t0 + 2 * NANOS_PER_DAY);
    assert!(page_ok.contiguous);
    assert!(page_ok.missing_ranges.is_empty());
    let seqs: Vec<u64> = page_ok.records.iter().map(|r| r.org_seq).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);

    // Append a 5th audit for org1 at t0 + 370 days; at now = t0 + 370 days, org_seq 1..=4 are
    // older than 365 days -> bounded export returns ONLY org_seq 5 and reports gap [1..=4]!
    let t_late = t0 + 370 * NANOS_PER_DAY;
    assert!(matches!(
        commit(
            &mut reopened,
            Command {
                id: id(0x15, 15),
                issued_at_ns: t_late,
                scope: CommandScope::OrgScoped { org: org1 },
                precondition: Precondition::Version(
                    RecordKey::RegistryApiToken {
                        org: org1,
                        token_id: tok1
                    },
                    1
                ),
                body: Body::RevokeApiToken {
                    org: org1,
                    token_id: tok1,
                    actor: user,
                    audit_id: id(0x25, 15),
                    request_id: id(0x35, 15),
                    reason: "revoke-late".to_owned(),
                },
            },
            t_late
        ),
        Outcome::Applied(_)
    ));
    let page_bounded = reopened
        .state()
        .audits()
        .export_org_365d(org1, 1, 5, t_late);
    assert!(!page_bounded.contiguous);
    assert_eq!(
        page_bounded.missing_ranges,
        vec![AuditRangeGap {
            expected_start: 1,
            expected_end: 4
        }]
    );
    assert_eq!(page_bounded.records.len(), 1);
    assert_eq!(page_bounded.records[0].org_seq, 5);

    // Even if org audit retention is extended to 730 days, ElevationGrant (org_seq 4) is STILL
    // capped at 365 days (O47-1)!
    let page_extended = reopened
        .state()
        .audits()
        .export_org_range(org1, 1, 5, t_late, 730);
    assert!(!page_extended.contiguous);
    assert_eq!(
        page_extended.missing_ranges,
        vec![AuditRangeGap {
            expected_start: 4,
            expected_end: 4
        }]
    );
    let ext_seqs: Vec<u64> = page_extended.records.iter().map(|r| r.org_seq).collect();
    assert_eq!(ext_seqs, vec![1, 2, 3, 5]);

    // PruneExpiredAuthState removes expired sessions, elevations, and elevation audits > 365d
    // while keeping per-org audit sequence strictly monotonic (O47-1).
    let t_prune = t0 + AUDIT_RETENTION_WINDOW_NS + 2 * NANOS_PER_DAY;
    assert!(matches!(
        commit(
            &mut reopened,
            Command {
                id: id(0x15, 16),
                issued_at_ns: t_prune,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::None,
                body: Body::PruneExpiredAuthState { now_ns: t_prune },
            },
            t_prune
        ),
        Outcome::Applied(_)
    ));
    assert!(reopened.state().registry().session(user, sess1).is_none());
    assert!(reopened.state().registry().session(user, sess2).is_none());
    assert!(reopened.state().logins().get(user, sess1).is_none());
    assert!(reopened.state().logins().get(user, sess2).is_none());
    assert!(reopened.state().registry().elevation(elev1).is_none());
    assert!(reopened.state().audits().get(elev_rec.audit_seq).is_none());
    assert_eq!(
        reopened.state().audits().next_org_seq(org1),
        6,
        "pruning must never regress or reuse per-org audit sequence numbers"
    );

    // Verify revoked API token is inactive.
    assert!(
        reopened
            .state()
            .registry()
            .lookup_active_api_token_by_hash(&hash_bytes(0xD1), t0 + 900)
            .is_none()
    );
    let _ = Code::Conflict;
}

// obligation: O56-1, O14-1, D4-5
#[test]
fn revocations_duplicate_email_rejection_non_member_token_refusal_and_empty_audit_ranges() {
    let ctl = id(0xC0, 8);
    let org = id(0x01, 8);
    let proj = id(0x02, 8);
    let team = id(0x03, 8);
    let u1 = id(0x09, 1);
    let u2 = id(0x09, 2);
    let actor = id(0x09, 9);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // Create user u1; creating u2 with the same email (different case) MUST Conflict.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_000,
            Command {
                id: id(0x16, 1),
                issued_at_ns: 1_000,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user: u1 }, 0),
                body: Body::UpsertUser {
                    user: u1,
                    email: "Alice@Example.com".to_owned(),
                    password_hash: b"$argon2id$hash1".to_vec(),
                    instance_admin: false,
                    enabled: true,
                    actor,
                    audit_id: id(0x26, 1),
                    request_id: id(0x36, 1),
                    reason: "create-u1".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            1_100,
            Command {
                id: id(0x16, 2),
                issued_at_ns: 1_100,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user: u2 }, 0),
                body: Body::UpsertUser {
                    user: u2,
                    email: "alice@example.com".to_owned(),
                    password_hash: b"$argon2id$hash2".to_vec(),
                    instance_admin: false,
                    enabled: true,
                    actor,
                    audit_id: id(0x26, 2),
                    request_id: id(0x36, 2),
                    reason: "dup-email".to_owned(),
                },
            }
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );

    // Non-member cannot receive an API token (Forbidden).
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            1_200,
            Command {
                id: id(0x16, 3),
                issued_at_ns: 1_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::None,
                body: Body::IssueApiToken {
                    org,
                    token_id: id(0x60, 8),
                    principal: u1,
                    token_hash: hash_bytes(0xE1),
                    projects: BTreeSet::from([proj]),
                    permissions: BTreeSet::from([Permission::TelemetryRead]),
                    expires_at_ns: 100 * NANOS_PER_DAY,
                    actor,
                    audit_id: id(0x26, 3),
                    request_id: id(0x36, 3),
                    reason: "non-member-token".to_owned(),
                },
            }
        ),
        Outcome::applied_rejected(Cause::Forbidden)
    );

    // Add membership + team + direct role grant for u1 -> verify visibility -> revoke team, grant, membership.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_000,
            Command {
                id: id(0x16, 4),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryMembership { org, user: u1 },
                    0
                ),
                body: Body::UpsertMembership {
                    org,
                    user: u1,
                    org_admin: false,
                    active: true,
                    actor,
                    audit_id: id(0x26, 4),
                    request_id: id(0x36, 4),
                    reason: "add-member".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_100,
            Command {
                id: id(0x16, 5),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::RegistryTeam { org, team }, 0),
                body: Body::UpsertTeam {
                    org,
                    team,
                    name: "ops".to_owned(),
                    members: BTreeSet::from([u1]),
                    projects: BTreeSet::from([proj]),
                    permissions: BTreeSet::from([Permission::IncidentsWrite]),
                    enabled: true,
                    actor,
                    audit_id: id(0x26, 5),
                    request_id: id(0x36, 5),
                    reason: "add-team".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_200,
            Command {
                id: id(0x16, 6),
                issued_at_ns: 2_200,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRoleGrant {
                        org,
                        project: proj,
                        principal: u1
                    },
                    0
                ),
                body: Body::UpsertRoleGrant {
                    org,
                    project: proj,
                    principal: u1,
                    permissions: BTreeSet::from([Permission::TelemetryRead]),
                    enabled: true,
                    actor,
                    audit_id: id(0x26, 6),
                    request_id: id(0x36, 6),
                    reason: "add-grant".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let v1 = state.resolve_principal_visibility(org, u1);
    assert!(v1.allows(proj, Permission::IncidentsWrite));
    assert!(v1.allows(proj, Permission::TelemetryRead));

    // Revoke team -> IncidentsWrite vanishes while direct TelemetryRead stays.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_300,
            Command {
                id: id(0x16, 7),
                issued_at_ns: 2_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::RegistryTeam { org, team }, 1),
                body: Body::RevokeTeam {
                    org,
                    team,
                    actor,
                    audit_id: id(0x26, 7),
                    request_id: id(0x36, 7),
                    reason: "disable-team".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let v2 = state.resolve_principal_visibility(org, u1);
    assert!(!v2.allows(proj, Permission::IncidentsWrite));
    assert!(v2.allows(proj, Permission::TelemetryRead));

    // Revoke membership -> ALL permissions vanish immediately.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_400,
            Command {
                id: id(0x16, 8),
                issued_at_ns: 2_400,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryMembership { org, user: u1 },
                    1
                ),
                body: Body::RevokeMembership {
                    org,
                    user: u1,
                    actor,
                    audit_id: id(0x26, 8),
                    request_id: id(0x36, 8),
                    reason: "revoke-member".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let v3 = state.resolve_principal_visibility(org, u1);
    assert!(v3.project_grants.is_empty());

    // RevokeRoleGrant & Session/Elevation revocations work cleanly.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_500,
            Command {
                id: id(0x16, 9),
                issued_at_ns: 2_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRoleGrant {
                        org,
                        project: proj,
                        principal: u1
                    },
                    1
                ),
                body: Body::RevokeRoleGrant {
                    org,
                    project: proj,
                    principal: u1,
                    actor,
                    audit_id: id(0x26, 9),
                    request_id: id(0x36, 9),
                    reason: "revoke-grant".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        !state
            .registry()
            .role_grant(org, proj, u1)
            .expect("rg")
            .enabled
    );

    // Empty/degenerate audit export ranges behave safely.
    let empty_zero = state.audits().export_org_365d(org, 0, 5, 10_000);
    assert!(empty_zero.records.is_empty() && empty_zero.contiguous);
    let empty_inv = state.audits().export_org_365d(org, 5, 2, 10_000);
    assert!(empty_inv.records.is_empty() && empty_inv.contiguous);
    let tail_missing = state.audits().export_org_365d(org, 1, 10, 10_000);
    assert!(!tail_missing.contiguous);
    assert_eq!(
        tail_missing.missing_ranges,
        vec![AuditRangeGap {
            expected_start: 7,
            expected_end: 10
        }]
    );
}

// obligation: D4-5, O47-1
#[test]
fn elevation_requires_enabled_instance_admin_and_invalidates_on_session_revoke_rotate_and_expiry() {
    let ctl = id(0xC0, 9);
    let org = id(0x01, 9);
    let regular_user = id(0x09, 1);
    let admin_user = id(0x09, 2);
    let unknown_user = id(0x09, 3);
    let s_reg = id(0x50, 1);
    let s_adm1 = id(0x50, 2);
    let s_adm2 = id(0x50, 3);
    let s_unk = id(0x50, 4);
    let e_bad1 = id(0x70, 1);
    let e_bad2 = id(0x70, 2);
    let e_good = id(0x70, 3);
    let e_good2 = id(0x70, 4);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;
    let t0 = 5 * NANOS_PER_DAY;

    // Seed regular user (instance_admin = false) and admin user (instance_admin = true).
    for (i, (u, email, is_admin)) in [
        (regular_user, "regular@example.com", false),
        (admin_user, "admin@example.com", true),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                t0 + i as i64,
                Command {
                    id: id(0x17, 1 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::InstanceAdmin,
                    precondition: Precondition::Version(RecordKey::RegistryUser { user: u }, 0),
                    body: Body::UpsertUser {
                        user: u,
                        email: email.to_owned(),
                        password_hash: b"$argon2id$hash".to_vec(),
                        instance_admin: is_admin,
                        enabled: true,
                        actor: admin_user,
                        audit_id: id(0x27, 1 + i as u64),
                        request_id: id(0x37, 1 + i as u64),
                        reason: "create-user".to_owned(),
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    // Session exceeding MAX_SESSION_LIFETIME_NS (12h) or already expired MUST be rejected.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 10,
            Command {
                id: id(0x17, 10),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::None,
                body: Body::CreateSession {
                    principal: admin_user,
                    session_id: s_adm1,
                    session_token_hash: hash_bytes(0x11),
                    csrf_token_hash: hash_bytes(0x21),
                    expires_at_ns: t0 + 10 + MAX_SESSION_LIFETIME_NS + 1,
                },
            }
        ),
        Outcome::AppliedRejected { .. }
    ));

    // Create valid sessions for regular, admin, and unknown principal.
    for (i, (p, sid, th, ch, exp)) in [
        (regular_user, s_reg, 0x11u8, 0x21u8, t0 + 100 + 60_000),
        (
            admin_user,
            s_adm1,
            0x12u8,
            0x22u8,
            t0 + 100 + MAX_SESSION_LIFETIME_NS,
        ),
        (unknown_user, s_unk, 0x13u8, 0x23u8, t0 + 100 + 60_000),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            apply_at(
                &mut state,
                &mut seq,
                t0 + 100 + i as i64,
                Command {
                    id: id(0x17, 20 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::LoginScoped { principal: p },
                    precondition: Precondition::Version(
                        RecordKey::LoginSession {
                            principal: p,
                            session_id: sid
                        },
                        0
                    ),
                    body: Body::CreateSession {
                        principal: p,
                        session_id: sid,
                        session_token_hash: hash_bytes(th),
                        csrf_token_hash: hash_bytes(ch),
                        expires_at_ns: exp,
                    },
                }
            ),
            Outcome::Applied(_)
        ));
    }

    // Duplicate session_token_hash MUST Conflict!
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 150,
            Command {
                id: id(0x17, 25),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::None,
                body: Body::CreateSession {
                    principal: admin_user,
                    session_id: id(0x50, 99),
                    session_token_hash: hash_bytes(0x12),
                    csrf_token_hash: hash_bytes(0x29),
                    expires_at_ns: t0 + 150 + 60_000,
                },
            }
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );

    // Rotating an ALREADY-EXPIRED session MUST be Forbidden!
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 100 + 60_001,
            Command {
                id: id(0x17, 26),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: regular_user
                },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: regular_user,
                        session_id: s_reg
                    },
                    1
                ),
                body: Body::RotateSession {
                    principal: regular_user,
                    old_session_id: s_reg,
                    new_session_id: id(0x50, 55),
                    new_session_token_hash: hash_bytes(0x55),
                    new_csrf_token_hash: hash_bytes(0x56),
                    new_expires_at_ns: t0 + 100 + 120_000,
                },
            }
        ),
        Outcome::applied_rejected(Cause::Forbidden)
    );

    // Non-instance_admin user AND nonexistent user attempting GrantElevation MUST be Forbidden!
    for (i, (p, sid, eid)) in [(regular_user, s_reg, e_bad1), (unknown_user, s_unk, e_bad2)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(
            apply_at(
                &mut state,
                &mut seq,
                t0 + 200 + i as i64,
                Command {
                    id: id(0x17, 30 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::LoginScoped { principal: p },
                    precondition: Precondition::None,
                    body: Body::GrantElevation {
                        elevation_id: eid,
                        principal: p,
                        session_id: sid,
                        orgs: BTreeSet::from([org]),
                        ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                        audit_id: id(0x27, 30 + i as u64),
                        request_id: id(0x37, 30 + i as u64),
                        reason: "unauthorized-elev".to_owned(),
                    },
                }
            ),
            Outcome::applied_rejected(Cause::Forbidden)
        );
    }

    // Enabled instance_admin with active session succeeds.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 300,
            Command {
                id: id(0x17, 40),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::Version(
                    RecordKey::RegistryElevation {
                        elevation_id: e_good
                    },
                    0
                ),
                body: Body::GrantElevation {
                    elevation_id: e_good,
                    principal: admin_user,
                    session_id: s_adm1,
                    orgs: BTreeSet::from([org]),
                    ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                    audit_id: id(0x27, 40),
                    request_id: id(0x37, 40),
                    reason: "authorized-elev".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .active_elevation(e_good, admin_user, s_adm1, org, t0 + 301)
            .is_some()
    );

    // Rotating s_adm1 -> s_adm2 revokes s_adm1 AND invalidates e_good bound to s_adm1!
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 400,
            Command {
                id: id(0x17, 41),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: admin_user,
                        session_id: s_adm1
                    },
                    1
                ),
                body: Body::RotateSession {
                    principal: admin_user,
                    old_session_id: s_adm1,
                    new_session_id: s_adm2,
                    new_session_token_hash: hash_bytes(0x19),
                    new_csrf_token_hash: hash_bytes(0x29),
                    new_expires_at_ns: t0 + 400 + MAX_SESSION_LIFETIME_NS,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .active_elevation(e_good, admin_user, s_adm1, org, t0 + 401)
            .is_none()
    );
    assert!(state.registry().elevation(e_good).expect("e_good").revoked);

    // Grant e_good2 on s_adm2, then RevokeSession(s_adm2) -> e_good2 MUST become revoked & inactive!
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 500,
            Command {
                id: id(0x17, 42),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::Version(
                    RecordKey::RegistryElevation {
                        elevation_id: e_good2
                    },
                    0
                ),
                body: Body::GrantElevation {
                    elevation_id: e_good2,
                    principal: admin_user,
                    session_id: s_adm2,
                    orgs: BTreeSet::from([org]),
                    ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                    audit_id: id(0x27, 42),
                    request_id: id(0x37, 42),
                    reason: "elev-2".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .active_elevation(e_good2, admin_user, s_adm2, org, t0 + 501)
            .is_some()
    );
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            t0 + 600,
            Command {
                id: id(0x17, 43),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped {
                    principal: admin_user
                },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: admin_user,
                        session_id: s_adm2
                    },
                    1
                ),
                body: Body::RevokeSession {
                    principal: admin_user,
                    session_id: s_adm2,
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        state
            .registry()
            .active_elevation(e_good2, admin_user, s_adm2, org, t0 + 601)
            .is_none()
    );
    assert!(
        state
            .registry()
            .elevation(e_good2)
            .expect("e_good2")
            .revoked
    );
}

// obligation: D4-5, O47-1
#[test]
fn prune_highest_elevation_audit_preserves_monotonic_global_and_org_seq_across_reopen_and_snapshot()
{
    let ctl = id(0xC0, 10);
    let org = id(0x01, 10);
    let admin = id(0x09, 10);
    let sess = id(0x50, 10);
    let elev = id(0x70, 10);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 10), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(710), Path::new("ctl"), cfg.clone()).expect("create");
    let t0 = 10 * NANOS_PER_DAY;
    let commit = |dom: &mut ControlDomain<SimDisk>, cmd: Command, at_ns: i64| {
        let (out, _) = dom.commit_command(cmd, at_ns, 1).expect("commit");
        out
    };

    // Create enabled instance_admin user (global seq 1 in ctl org) + session + ElevationGrant (global seq 2, org seq 1 — the HIGHEST audit in both!).
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x18, 1),
                issued_at_ns: t0,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user: admin }, 0),
                body: Body::UpsertUser {
                    user: admin,
                    email: "root@example.com".to_owned(),
                    password_hash: b"$argon2id$root".to_vec(),
                    instance_admin: true,
                    enabled: true,
                    actor: admin,
                    audit_id: id(0x28, 1),
                    request_id: id(0x38, 1),
                    reason: "init-root".to_owned(),
                },
            },
            t0
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x18, 2),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: admin },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: admin,
                        session_id: sess
                    },
                    0
                ),
                body: Body::CreateSession {
                    principal: admin,
                    session_id: sess,
                    session_token_hash: hash_bytes(0x71),
                    csrf_token_hash: hash_bytes(0x72),
                    expires_at_ns: t0 + MAX_SESSION_LIFETIME_NS,
                },
            },
            t0 + 100
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x18, 3),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: admin },
                precondition: Precondition::Version(
                    RecordKey::RegistryElevation { elevation_id: elev },
                    0
                ),
                body: Body::GrantElevation {
                    elevation_id: elev,
                    principal: admin,
                    session_id: sess,
                    orgs: BTreeSet::from([org]),
                    ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                    audit_id: id(0x28, 3),
                    request_id: id(0x38, 3),
                    reason: "only-org-audit".to_owned(),
                },
            },
            t0 + 200
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(dom.state().audits().last_seq(), 2);
    assert_eq!(dom.state().audits().last_org_seq(org), 1);

    // Prune after >365 days -> deletes global seq 2 (which is also org's ONLY and highest audit org_seq 1!).
    let t_prune = t0 + AUDIT_RETENTION_WINDOW_NS + 2 * NANOS_PER_DAY;
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x18, 4),
                issued_at_ns: t_prune,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::None,
                body: Body::PruneExpiredAuthState { now_ns: t_prune },
            },
            t_prune
        ),
        Outcome::Applied(_)
    ));
    assert!(dom.state().audits().get(2).is_none());
    // In memory: neither global seq nor org_seq regressed!
    assert_eq!(dom.state().audits().next_seq(), 3);
    assert_eq!(dom.state().audits().next_org_seq(org), 2);

    // Snapshot restore MUST ALSO preserve both HWMs!
    let snap = build_control_snapshot(
        cfg.identity.cluster_id,
        1,
        dom.state(),
        CONTROL_SNAPSHOT_CHUNK_TARGET,
    )
    .expect("snapshot");
    let restored = verify_and_restore_snapshot(&snap, cfg.retry).expect("restore");
    assert_eq!(restored.audits().next_seq(), 3);
    assert_eq!(restored.audits().next_org_seq(org), 2);

    // Force a cut, close, and reopen from redb -> MUST STILL preserve both HWMs!
    dom.cut_now().expect("cut");
    let disk = dom.into_disk().expect("into_disk");
    let (mut reopened, _) =
        ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    assert_eq!(reopened.state().audits().next_seq(), 3);
    assert_eq!(reopened.state().audits().next_org_seq(org), 2);

    // Next committed audit for `org` MUST receive global seq 3 and org_seq 2 (NEVER reusing 2 / 1)!
    assert!(matches!(
        commit(
            &mut reopened,
            Command {
                id: id(0x18, 5),
                issued_at_ns: t_prune + 100,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org }, 0),
                body: Body::UpsertOrg {
                    org,
                    name: "org-after-prune".to_owned(),
                    enabled: true,
                    actor: admin,
                    audit_id: id(0x28, 5),
                    request_id: id(0x38, 5),
                    reason: "post-prune-audit".to_owned(),
                },
            },
            t_prune + 100
        ),
        Outcome::Applied(_)
    ));
    let newest = reopened.state().audits().get(3).expect("global seq 3");
    assert_eq!(newest.seq, 3);
    assert_eq!(newest.org_seq, 2);

    // Export up to u64::MAX must not overflow when reporting the trailing gap.
    let huge = reopened
        .state()
        .audits()
        .export_org_365d(org, 2, u64::MAX, t_prune + 200);
    assert_eq!(huge.records.len(), 1);
    assert_eq!(
        huge.missing_ranges,
        vec![AuditRangeGap {
            expected_start: 3,
            expected_end: u64::MAX
        }]
    );
}

// deferred-obligation (unlanded): P-ingest-3
// obligation: O14-1
#[test]
fn disabled_scopes_duplicate_source_names_strict_origins_and_policy_size_bounds() {
    let ctl = id(0xC0, 11);
    let org = id(0x01, 11);
    let proj = id(0x02, 11);
    let src1 = id(0x03, 1);
    let src2 = id(0x03, 2);
    let user = id(0x09, 11);
    let mut state = ControlState::new(ctl, RetryConfig::default());
    let mut seq = 0u64;

    // 1. Strict HTTPS origin validation rejects malformed host/port combinations.
    assert!(validate_https_origin("https://app.example.com"));
    assert!(validate_https_origin("https://app.example.com:8443"));
    assert!(validate_https_origin("https://[::1]:443"));
    for bad in [
        "https://:443",
        "https://example.com:",
        "https://example.com:0",
        "https://example.com:99999",
        "https://example.com:abc",
        "https://..example.com",
        "https://-bad.example.com",
        "https://example.com/path",
        "http://example.com",
    ] {
        assert!(!validate_https_origin(bad), "origin {bad:?} must fail");
    }

    // 2. UpsertTeam and UpsertRoleGrant reject Permission::InstanceAdmin.
    let bad_team = Command {
        id: id(0x19, 1),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertTeam {
            org,
            team: id(0x04, 1),
            name: "escalate".to_owned(),
            members: BTreeSet::from([user]),
            projects: BTreeSet::from([proj]),
            permissions: BTreeSet::from([Permission::InstanceAdmin]),
            enabled: true,
            actor: user,
            audit_id: id(0x29, 1),
            request_id: id(0x39, 1),
            reason: "bad".to_owned(),
        },
    };
    assert!(bad_team.validate_shape().is_err());

    let bad_grant = Command {
        id: id(0x19, 2),
        issued_at_ns: 1_000,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::UpsertRoleGrant {
            org,
            project: proj,
            principal: user,
            permissions: BTreeSet::from([Permission::InstanceAdmin]),
            enabled: true,
            actor: user,
            audit_id: id(0x29, 2),
            request_id: id(0x39, 2),
            reason: "bad".to_owned(),
        },
    };
    assert!(bad_grant.validate_shape().is_err());

    // 3. Seed org, project, user, membership, grant, and source -> verify disabling project/user/org revokes visibility.
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_000,
            Command {
                id: id(0x19, 10),
                issued_at_ns: 1_000,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryOrg { org }, 0),
                body: Body::UpsertOrg {
                    org,
                    name: "o".to_owned(),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x29, 10),
                    request_id: id(0x39, 10),
                    reason: "org".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_100,
            Command {
                id: id(0x19, 11),
                issued_at_ns: 1_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryProject { org, project: proj },
                    0
                ),
                body: Body::UpsertProject {
                    org,
                    project: proj,
                    name: "p".to_owned(),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x29, 11),
                    request_id: id(0x39, 11),
                    reason: "proj".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_200,
            Command {
                id: id(0x19, 12),
                issued_at_ns: 1_200,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user }, 0),
                body: Body::UpsertUser {
                    user,
                    email: "u@example.com".to_owned(),
                    password_hash: b"hash".to_vec(),
                    instance_admin: false,
                    enabled: true,
                    actor: user,
                    audit_id: id(0x29, 12),
                    request_id: id(0x39, 12),
                    reason: "user".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_300,
            Command {
                id: id(0x19, 13),
                issued_at_ns: 1_300,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(RecordKey::RegistryMembership { org, user }, 0),
                body: Body::UpsertMembership {
                    org,
                    user,
                    org_admin: false,
                    active: true,
                    actor: user,
                    audit_id: id(0x29, 13),
                    request_id: id(0x39, 13),
                    reason: "mem".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_400,
            Command {
                id: id(0x19, 14),
                issued_at_ns: 1_400,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryRoleGrant {
                        org,
                        project: proj,
                        principal: user
                    },
                    0
                ),
                body: Body::UpsertRoleGrant {
                    org,
                    project: proj,
                    principal: user,
                    permissions: BTreeSet::from([Permission::TelemetryRead, Permission::RawRead]),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x29, 14),
                    request_id: id(0x39, 14),
                    reason: "grant".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));

    // Duplicate source name in same (org, project) conflicts (prevents O14-1 SourceName collision).
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            1_500,
            Command {
                id: id(0x19, 15),
                issued_at_ns: 1_500,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project: proj,
                        source: src1
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project: proj,
                    source: src1,
                    name: "raw-one".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x41),
                    actor: user,
                    audit_id: id(0x29, 15),
                    request_id: id(0x39, 15),
                    reason: "src1".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert_eq!(
        apply_at(
            &mut state,
            &mut seq,
            1_600,
            Command {
                id: id(0x19, 16),
                issued_at_ns: 1_600,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org,
                        project: proj,
                        source: src2
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org,
                    project: proj,
                    source: src2,
                    name: "raw-one".to_owned(), // duplicate name in same project!
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::RestrictedRaw,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x42),
                    actor: user,
                    audit_id: id(0x29, 16),
                    request_id: id(0x39, 16),
                    reason: "src2-dup".to_owned(),
                },
            }
        ),
        Outcome::applied_rejected(Cause::Conflict)
    );

    // Oversized TypedSourcePolicy (> RegistryLedger::MAX_VALUE_BYTES = 8192) & duplicate signals fail validation!
    let huge_templates: Vec<LogTemplateSpec> = (0..20)
        .map(|i| LogTemplateSpec {
            template_id: format!("tpl-{i:02}"),
            revision: 1,
            pattern: "p".repeat(120),
            fields: (0..6)
                .map(|j| TemplateFieldSpec {
                    name: format!("field_{j}"),
                    field_type: "enum".to_owned(),
                    allowed_values: vec!["val_0123456789".to_owned(), "val_abcdefghij".to_owned()],
                    restricted_raw: false,
                })
                .collect(),
        })
        .collect();
    let oversized_pol = Command {
        id: id(0x19, 17),
        issued_at_ns: 1_700,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PublishTypedSourcePolicy {
            org,
            project: proj,
            source: src1,
            policy_revision: 1,
            class: SourceClassPolicy::Structured,
            allowed_signals: vec![Signal::Log],
            templates: huge_templates,
            restricted_raw: None,
            source_policy_days: 14,
            signing: signing_meta(1, 1_700),
            byte_cap: 1000,
            series_cap: 10,
            field_cap: 10,
            actor: user,
            audit_id: id(0x29, 17),
            request_id: id(0x39, 17),
            reason: "too-big".to_owned(),
        },
    };
    assert!(matches!(
        oversized_pol.validate_shape(),
        Err(CommandError::Oversized {
            kind: "typed_policy_record",
            ..
        })
    ));

    let dup_sig_pol = Command {
        id: id(0x19, 18),
        issued_at_ns: 1_700,
        scope: CommandScope::OrgScoped { org },
        precondition: Precondition::None,
        body: Body::PublishTypedSourcePolicy {
            org,
            project: proj,
            source: src1,
            policy_revision: 1,
            class: SourceClassPolicy::Structured,
            allowed_signals: vec![Signal::Log, Signal::Log],
            templates: vec![structured_template()],
            restricted_raw: None,
            source_policy_days: 14,
            signing: signing_meta(1, 1_700),
            byte_cap: 1000,
            series_cap: 10,
            field_cap: 10,
            actor: user,
            audit_id: id(0x29, 18),
            request_id: id(0x39, 18),
            reason: "dup-sig".to_owned(),
        },
    };
    assert!(dup_sig_pol.validate_shape().is_err());

    // Disabling project immediately hides project grants; re-enabling restores; disabling user bumps org epoch & hides all visibility!
    assert!(
        state
            .resolve_principal_visibility(org, user)
            .allows(proj, Permission::TelemetryRead)
    );
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_000,
            Command {
                id: id(0x19, 20),
                issued_at_ns: 2_000,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryProject { org, project: proj },
                    1
                ),
                body: Body::UpsertProject {
                    org,
                    project: proj,
                    name: "p".to_owned(),
                    enabled: false,
                    actor: user,
                    audit_id: id(0x29, 20),
                    request_id: id(0x39, 20),
                    reason: "disable-proj".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(
        !state
            .resolve_principal_visibility(org, user)
            .allows(proj, Permission::TelemetryRead)
    );

    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_100,
            Command {
                id: id(0x19, 21),
                issued_at_ns: 2_100,
                scope: CommandScope::OrgScoped { org },
                precondition: Precondition::Version(
                    RecordKey::RegistryProject { org, project: proj },
                    2
                ),
                body: Body::UpsertProject {
                    org,
                    project: proj,
                    name: "p".to_owned(),
                    enabled: true,
                    actor: user,
                    audit_id: id(0x29, 21),
                    request_id: id(0x39, 21),
                    reason: "enable-proj".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    let epoch_before_user_disable = state.authority().org(org).expect("auth").policy_epoch;
    assert!(matches!(
        apply_at(
            &mut state,
            &mut seq,
            2_200,
            Command {
                id: id(0x19, 22),
                issued_at_ns: 2_200,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user }, 1),
                body: Body::UpsertUser {
                    user,
                    email: "u@example.com".to_owned(),
                    password_hash: b"hash".to_vec(),
                    instance_admin: false,
                    enabled: false,
                    actor: user,
                    audit_id: id(0x29, 22),
                    request_id: id(0x39, 22),
                    reason: "disable-user".to_owned(),
                },
            }
        ),
        Outcome::Applied(_)
    ));
    assert!(state.authority().org(org).expect("auth").policy_epoch > epoch_before_user_disable);
    assert!(
        state
            .resolve_principal_visibility(org, user)
            .project_grants
            .is_empty()
    );
}

// obligation: O41-1, O56-1
#[test]
fn control_domain_scrub_erased_scopes_removes_all_registry_records_and_nested_refs() {
    let ctl = id(0xC0, 12);
    let org_keep = id(0x01, 1);
    let org_dead = id(0x01, 2);
    let proj_keep = id(0x02, 1);
    let proj_dead = id(0x02, 2);
    let team_keep = id(0x03, 1);
    let admin = id(0x09, 1);
    let sess = id(0x50, 1);
    let tok_keep = id(0x60, 1);
    let tok_proj_dead = id(0x60, 2);
    let tok_org_dead = id(0x60, 3);
    let elev_both = id(0x70, 1);
    let elev_dead_only = id(0x70, 2);
    let src_dead_proj = id(0x04, 1);
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xAA, 12), 1, 1, ctl),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 8 * 1024 * 1024,
        initial_layout: None,
    };
    let mut dom =
        ControlDomain::create(sim_disk(712), Path::new("ctl"), cfg.clone()).expect("create");
    let t0 = 5 * NANOS_PER_DAY;
    let commit = |dom: &mut ControlDomain<SimDisk>, cmd: Command, at_ns: i64| {
        let (out, _) = dom.commit_command(cmd, at_ns, 1).expect("commit");
        out
    };

    // Seed admin user, session, two orgs, two projects in org_keep, team spanning both projects,
    // tokens, elevations, source, retention overrides.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 1),
                issued_at_ns: t0,
                scope: CommandScope::InstanceAdmin,
                precondition: Precondition::Version(RecordKey::RegistryUser { user: admin }, 0),
                body: Body::UpsertUser {
                    user: admin,
                    email: "scrub-admin@example.com".to_owned(),
                    password_hash: b"hash".to_vec(),
                    instance_admin: true,
                    enabled: true,
                    actor: admin,
                    audit_id: id(0x2A, 1),
                    request_id: id(0x3A, 1),
                    reason: "admin".to_owned(),
                },
            },
            t0
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 2),
                issued_at_ns: t0,
                scope: CommandScope::LoginScoped { principal: admin },
                precondition: Precondition::Version(
                    RecordKey::LoginSession {
                        principal: admin,
                        session_id: sess
                    },
                    0
                ),
                body: Body::CreateSession {
                    principal: admin,
                    session_id: sess,
                    session_token_hash: hash_bytes(0x81),
                    csrf_token_hash: hash_bytes(0x82),
                    expires_at_ns: t0 + MAX_SESSION_LIFETIME_NS,
                },
            },
            t0 + 10
        ),
        Outcome::Applied(_)
    ));
    for (i, (org, name)) in [(org_keep, "keep"), (org_dead, "dead")]
        .into_iter()
        .enumerate()
    {
        assert!(matches!(
            commit(
                &mut dom,
                Command {
                    id: id(0x1A, 10 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::InstanceAdmin,
                    precondition: Precondition::Version(RecordKey::RegistryOrg { org }, 0),
                    body: Body::UpsertOrg {
                        org,
                        name: name.to_owned(),
                        enabled: true,
                        actor: admin,
                        audit_id: id(0x2A, 10 + i as u64),
                        request_id: id(0x3A, 10 + i as u64),
                        reason: "org".to_owned(),
                    },
                },
                t0 + 20 + i as i64
            ),
            Outcome::Applied(_)
        ));
        assert!(matches!(
            commit(
                &mut dom,
                Command {
                    id: id(0x1A, 20 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistryMembership { org, user: admin },
                        0
                    ),
                    body: Body::UpsertMembership {
                        org,
                        user: admin,
                        org_admin: true,
                        active: true,
                        actor: admin,
                        audit_id: id(0x2A, 20 + i as u64),
                        request_id: id(0x3A, 20 + i as u64),
                        reason: "mem".to_owned(),
                    },
                },
                t0 + 30 + i as i64
            ),
            Outcome::Applied(_)
        ));
    }
    for (i, (proj, name)) in [(proj_keep, "pkeep"), (proj_dead, "pdead")]
        .into_iter()
        .enumerate()
    {
        assert!(matches!(
            commit(
                &mut dom,
                Command {
                    id: id(0x1A, 30 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::OrgScoped { org: org_keep },
                    precondition: Precondition::Version(
                        RecordKey::RegistryProject {
                            org: org_keep,
                            project: proj
                        },
                        0
                    ),
                    body: Body::UpsertProject {
                        org: org_keep,
                        project: proj,
                        name: name.to_owned(),
                        enabled: true,
                        actor: admin,
                        audit_id: id(0x2A, 30 + i as u64),
                        request_id: id(0x3A, 30 + i as u64),
                        reason: "proj".to_owned(),
                    },
                },
                t0 + 40 + i as i64
            ),
            Outcome::Applied(_)
        ));
    }
    // Team in org_keep references BOTH proj_keep and proj_dead.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 40),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org_keep },
                precondition: Precondition::Version(
                    RecordKey::RegistryTeam {
                        org: org_keep,
                        team: team_keep
                    },
                    0
                ),
                body: Body::UpsertTeam {
                    org: org_keep,
                    team: team_keep,
                    name: "shared-team".to_owned(),
                    members: BTreeSet::from([admin]),
                    projects: BTreeSet::from([proj_keep, proj_dead]),
                    permissions: BTreeSet::from([Permission::TelemetryRead]),
                    enabled: true,
                    actor: admin,
                    audit_id: id(0x2A, 40),
                    request_id: id(0x3A, 40),
                    reason: "team".to_owned(),
                },
            },
            t0 + 50
        ),
        Outcome::Applied(_)
    ));
    // API tokens: (1) multi-project in org_keep, (2) proj_dead-only in org_keep, (3) in org_dead.
    for (i, (org, tid, projs, hash_tag)) in [
        (
            org_keep,
            tok_keep,
            BTreeSet::from([proj_keep, proj_dead]),
            0x91u8,
        ),
        (org_keep, tok_proj_dead, BTreeSet::from([proj_dead]), 0x92u8),
        (org_dead, tok_org_dead, BTreeSet::new(), 0x93u8),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            commit(
                &mut dom,
                Command {
                    id: id(0x1A, 50 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::OrgScoped { org },
                    precondition: Precondition::Version(
                        RecordKey::RegistryApiToken { org, token_id: tid },
                        0
                    ),
                    body: Body::IssueApiToken {
                        org,
                        token_id: tid,
                        principal: admin,
                        token_hash: hash_bytes(hash_tag),
                        projects: projs,
                        permissions: BTreeSet::from([Permission::TelemetryRead]),
                        expires_at_ns: t0 + 10 * NANOS_PER_DAY,
                        actor: admin,
                        audit_id: id(0x2A, 50 + i as u64),
                        request_id: id(0x3A, 50 + i as u64),
                        reason: "tok".to_owned(),
                    },
                },
                t0 + 60 + i as i64
            ),
            Outcome::Applied(_)
        ));
    }
    // Elevations: one spanning both orgs, one targeting org_dead only.
    for (i, (eid, orgs)) in [
        (elev_both, BTreeSet::from([org_keep, org_dead])),
        (elev_dead_only, BTreeSet::from([org_dead])),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            commit(
                &mut dom,
                Command {
                    id: id(0x1A, 60 + i as u64),
                    issued_at_ns: t0,
                    scope: CommandScope::LoginScoped { principal: admin },
                    precondition: Precondition::Version(
                        RecordKey::RegistryElevation { elevation_id: eid },
                        0
                    ),
                    body: Body::GrantElevation {
                        elevation_id: eid,
                        principal: admin,
                        session_id: sess,
                        orgs,
                        ttl_ns: MAX_ELEVATION_LIFETIME_NS,
                        audit_id: id(0x2A, 60 + i as u64),
                        request_id: id(0x3A, 60 + i as u64),
                        reason: "elev".to_owned(),
                    },
                },
                t0 + 70 + i as i64
            ),
            Outcome::Applied(_)
        ));
    }
    // Source in proj_dead.
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 70),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org_keep },
                precondition: Precondition::Version(
                    RecordKey::RegistrySource {
                        org: org_keep,
                        project: proj_dead,
                        source: src_dead_proj
                    },
                    0
                ),
                body: Body::OnboardSource {
                    org: org_keep,
                    project: proj_dead,
                    source: src_dead_proj,
                    name: "dead-src".to_owned(),
                    kind: SourceKind::Private,
                    class: SourceClassPolicy::Structured,
                    allowed_origins: Vec::new(),
                    credential_hash: hash_bytes(0x94),
                    actor: admin,
                    audit_id: id(0x2A, 70),
                    request_id: id(0x3A, 70),
                    reason: "src".to_owned(),
                },
            },
            t0 + 80
        ),
        Outcome::Applied(_)
    ));

    // Begin erasure ops for org_dead AND (org_keep, proj_dead), then run ControlDomain::scrub_erased_scopes!
    let voters = vec![VoterDiskId {
        voter: 1,
        incarnation: 1,
    }];
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 80),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org_dead },
                precondition: Precondition::None,
                body: Body::BeginErasureOp {
                    op_id: id(0xE0, 1),
                    coverage_epoch: 1,
                    group: id(0xD0, 1),
                    mode: ControlErasureMode::RetireOrg { org: org_dead },
                    deny_fence_index: 10,
                    deny_epoch: 1,
                    initial_voters: voters.clone(),
                },
            },
            t0 + 90
        ),
        Outcome::Applied(_)
    ));
    assert!(matches!(
        commit(
            &mut dom,
            Command {
                id: id(0x1A, 81),
                issued_at_ns: t0,
                scope: CommandScope::OrgScoped { org: org_keep },
                precondition: Precondition::None,
                body: Body::BeginErasureOp {
                    op_id: id(0xE0, 2),
                    coverage_epoch: 1,
                    group: id(0xD0, 1),
                    mode: ControlErasureMode::RetireProject {
                        org: org_keep,
                        project: proj_dead,
                    },
                    deny_fence_index: 11,
                    deny_epoch: 2,
                    initial_voters: voters,
                },
            },
            t0 + 91
        ),
        Outcome::Applied(_)
    ));

    let report = dom.scrub_erased_scopes().expect("scrub_erased_scopes");
    assert!(report.records_scrubbed >= 8);

    // Reopen from disk to prove scrubbed filtered generation persists durably!
    let disk = dom.into_disk().expect("into_disk");
    let (reopened, _) = ControlDomain::open_existing(disk, Path::new("ctl"), cfg).expect("reopen");
    let reg = reopened.state().registry();

    assert!(reg.org(org_dead).is_none());
    assert!(reg.membership(org_dead, admin).is_none());
    assert!(reg.api_token(org_dead, tok_org_dead).is_none());
    assert!(reg.project(org_keep, proj_dead).is_none());
    assert!(reg.source(org_keep, proj_dead, src_dead_proj).is_none());
    assert!(reg.api_token(org_keep, tok_proj_dead).is_none());
    assert!(reg.elevation(elev_dead_only).is_none());

    // Surviving records MUST have zero dangling references to erased org/project!
    assert!(reg.org(org_keep).is_some());
    assert!(reg.project(org_keep, proj_keep).is_some());
    assert_eq!(
        reg.team(org_keep, team_keep).expect("team").projects,
        BTreeSet::from([proj_keep])
    );
    assert_eq!(
        reg.api_token(org_keep, tok_keep)
            .expect("tok_keep")
            .projects,
        BTreeSet::from([proj_keep])
    );
    assert_eq!(
        reg.elevation(elev_both).expect("elev_both").orgs,
        BTreeSet::from([org_keep])
    );
}
