//! The scope seam: what a scope allows, what its fingerprint covers, who can make a scope or a capability.
//!
//! The type-system half of "cannot be built outside `sp-auth`" and "cannot be deserialized" is proven by the
//! `compile_fail` doctests of `src/scope.rs` and `src/capability.rs` (a doctest cannot cite a ledger row). The tests
//! below that read the sources are structural complements of those doctests, not a replacement: they pin the shape that
//! makes the doctests fail to compile (private fields, private constructors, no decoding trait, no serde).

use std::collections::HashMap;

use sp_auth::testing::{issue_erase, issue_maintenance, issue_scope};
use sp_auth::{Permission, PolicyEpoch, SourceName, VisibilityFingerprint};
use sp_model::{Id, sha256};

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16]).expect("a nonzero id")
}

fn source(name: &str) -> SourceName {
    SourceName::new(name).expect("a valid source name")
}

const SCOPE_RS: &str = include_str!("../src/scope.rs");
const CAPABILITY_RS: &str = include_str!("../src/capability.rs");
const TESTING_RS: &str = include_str!("../src/testing.rs");
const LIB_RS: &str = include_str!("../src/lib.rs");
const MANIFEST: &str = include_str!("../Cargo.toml");

/// The lines of the manifest that are not blank or comments.
fn manifest() -> Vec<&'static str> {
    MANIFEST
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The lines of a source file that are code: no blank lines, no comments (doc comments included).
fn code(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect()
}

/// The code lines of the braces or parentheses of `pub struct <name>` (the declaration through its closing line).
fn struct_body<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let lines = code(text);
    let start = lines
        .iter()
        .position(|l| l.starts_with(&format!("pub struct {name}")))
        .unwrap_or_else(|| panic!("no `pub struct {name}`"));
    let mut body = Vec::new();
    for line in &lines[start..] {
        body.push(*line);
        if line.ends_with(';') || *line == "}" {
            break;
        }
    }
    body
}

/// For every `pub fn` of `text`, the text of its signature (up to the body or the semicolon).
fn pub_fn_signatures(text: &str) -> Vec<String> {
    let joined = code(text).join(" ");
    joined
        .match_indices("pub fn ")
        .map(|(at, _)| {
            let rest = &joined[at..];
            let end = rest.find(['{', ';']).unwrap_or(rest.len());
            rest[..end].to_owned()
        })
        .collect()
}

// obligation: C02-1
#[test]
fn a_scope_cannot_be_built_outside_sp_auth() {
    // Private fields: a struct literal outside the crate cannot name them (doctest, E0451).
    for (text, name) in [
        (SCOPE_RS, "Scope"),
        (SCOPE_RS, "VisibilityFingerprint"),
        (CAPABILITY_RS, "EraseCapability"),
        (CAPABILITY_RS, "MaintenanceCapability"),
    ] {
        for line in struct_body(text, name) {
            let field = line.trim_start_matches("pub struct ");
            assert!(
                !field.contains("pub ") && !field.contains("(pub"),
                "{name} has a public field: {line}"
            );
        }
    }
    // No public function of the issuing modules returns a scope or a capability (doctest, E0624 for `issue`); the
    // constructors are `pub(crate)`.
    for (file, text) in [("scope.rs", SCOPE_RS), ("capability.rs", CAPABILITY_RS)] {
        for signature in pub_fn_signatures(text) {
            let returns = signature.split_once("->").map_or("", |(_, r)| r);
            for made in ["Scope", "EraseCapability", "MaintenanceCapability"] {
                assert!(
                    !returns.contains(made),
                    "{file}: a public function returns a {made}: {signature}"
                );
            }
        }
        for line in code(text).iter().filter(|l| l.contains("fn issue(")) {
            assert!(
                line.starts_with("pub(crate) fn issue("),
                "{file}: `issue` is not crate-private: {line}"
            );
        }
    }
    // The one in-crate caller that makes scopes for outsiders is `testing`, behind the feature (see below).
    assert!(TESTING_RS.contains("Scope::issue("));
}

// obligation: C02-1, C02-7
#[test]
fn a_scope_cannot_be_deserialized() {
    // Phase 3 adds `serde` to `sp-auth` for config/OIDC/audit DTOs, so C02-7 replaces the Phase 1
    // "no serde in Cargo.toml" stand-in with `compile_fail` doctests + a positive control proving
    // Scope, VisibilityFingerprint, EraseCapability, and MaintenanceCapability do not implement
    // `serde::de::DeserializeOwned`, while these seam files remain free of any decoding trait.
    for (file, text, symbol) in [
        (
            "scope.rs",
            SCOPE_RS,
            "assert_deserialize::<sp_auth::Scope>()",
        ),
        (
            "scope.rs",
            SCOPE_RS,
            "assert_deserialize::<sp_auth::VisibilityFingerprint>()",
        ),
        (
            "capability.rs",
            CAPABILITY_RS,
            "assert_deserialize::<sp_auth::EraseCapability>()",
        ),
        (
            "capability.rs",
            CAPABILITY_RS,
            "assert_deserialize::<sp_auth::MaintenanceCapability>()",
        ),
    ] {
        assert!(
            text.contains(symbol),
            "{file}: missing C02-7 compile_fail Deserialize guard `{symbol}`"
        );
    }
    assert!(
        SCOPE_RS.contains("assert_deserialize::<Control>()")
            && SCOPE_RS.contains("assert_deserialize::<sp_auth::config::InstallConfig>()"),
        "scope.rs: missing C02-7 positive control doctest"
    );
    for (file, text) in [
        ("scope.rs", SCOPE_RS),
        ("capability.rs", CAPABILITY_RS),
        ("testing.rs", TESTING_RS),
        ("lib.rs", LIB_RS),
    ] {
        for line in code(text) {
            for banned in [
                "serde",
                "Deserialize",
                "Default",
                "FromStr",
                "TryFrom",
                "From<",
            ] {
                assert!(
                    !line.contains(banned),
                    "{file}: `{banned}` in code, a way to make a scope from outside: {line}"
                );
            }
        }
    }
}

// obligation: C02-1
#[test]
fn a_scope_has_no_caller_settable_wildcard() {
    let (org, principal, a, b) = (id(1), id(2), id(3), id(4));
    // The grants are exact: holding one permission on one project allows that permission there and nothing else,
    // `org.admin` and `instance.admin` included.
    for held in Permission::ALL {
        let scope = issue_scope(org, principal, PolicyEpoch::new(1), &[(a, held)], &[]);
        for asked in Permission::ALL {
            assert_eq!(
                scope.allows(a, asked),
                asked == held,
                "holding {held:?} on a project must allow exactly {held:?}, asked {asked:?}"
            );
            assert!(
                !scope.allows(b, asked),
                "a grant on one project allowed {asked:?} on another"
            );
        }
    }
    // Every permission on one project is still nothing on the next, and no named source follows from it.
    let every = Permission::ALL.map(|p| (a, p));
    let scope = issue_scope(org, principal, PolicyEpoch::new(1), &every, &[]);
    for asked in Permission::ALL {
        assert!(scope.allows(a, asked) && !scope.allows(b, asked));
    }
    assert!(!scope.allows_source(a, &source("app")));
}

// obligation: C02-3
#[test]
fn a_scope_without_the_project_grant_allows_nothing() {
    let (org, principal) = (id(1), id(2));
    // An organization member with no grant at all.
    let member = issue_scope(org, principal, PolicyEpoch::new(1), &[], &[]);
    for project in [id(3), id(4), org, principal, id(0xff)] {
        for action in Permission::ALL {
            assert!(
                !member.allows(project, action),
                "organization membership alone allowed {action:?}"
            );
        }
        assert!(!member.allows_source(project, &source("app")));
    }
    // A scope with grants on one project allows nothing on a project it has no grant for, and the project's own IDs
    // (the org and the principal) are not projects.
    let other = issue_scope(
        org,
        principal,
        PolicyEpoch::new(1),
        &[(id(3), Permission::TelemetryRead)],
        &[(id(3), source("app"))],
    );
    for action in Permission::ALL {
        assert!(!other.allows(id(4), action));
        assert!(!other.allows(org, action));
        assert!(!other.allows(principal, action));
    }
    assert!(!other.allows_source(id(4), &source("app")));
}

// obligation: C02-3
#[test]
fn a_named_source_needs_raw_read_and_its_own_reader_grant() {
    let (org, principal, project, elsewhere) = (id(1), id(2), id(3), id(4));
    let app = source("app");
    let db = source("db");
    let epoch = PolicyEpoch::new(1);
    // raw.read alone reads no named source.
    let raw_only = issue_scope(
        org,
        principal,
        epoch,
        &[(project, Permission::RawRead)],
        &[],
    );
    assert!(!raw_only.allows_source(project, &app));
    // The reader grant alone, without raw.read on the project, reads nothing (and grants no other permission).
    let grant_only = issue_scope(org, principal, epoch, &[], &[(project, app.clone())]);
    assert!(!grant_only.allows_source(project, &app));
    let telemetry = issue_scope(
        org,
        principal,
        epoch,
        &[(project, Permission::TelemetryRead)],
        &[(project, app.clone())],
    );
    assert!(!telemetry.allows_source(project, &app));
    // Both, for that source on that project only.
    let both = issue_scope(
        org,
        principal,
        epoch,
        &[(project, Permission::RawRead)],
        &[(project, app.clone())],
    );
    assert!(both.allows_source(project, &app));
    assert!(!both.allows_source(project, &db));
    assert!(!both.allows_source(elsewhere, &app));
}

// obligation: C02-2
#[test]
fn a_scope_binds_its_policy_epoch_and_fingerprint() {
    let (org, principal, project) = (id(1), id(2), id(3));
    let grants = [
        (project, Permission::TelemetryRead),
        (project, Permission::RawRead),
    ];
    let sources = [(project, source("app"))];
    let scope = issue_scope(org, principal, PolicyEpoch::new(7), &grants, &sources);
    assert_eq!(scope.org(), org);
    assert_eq!(scope.principal(), principal);
    assert_eq!(scope.policy_epoch(), PolicyEpoch::new(7));
    assert_eq!(scope.policy_epoch().get(), 7);
    // A later issue of the same entitlements binds its own epoch and the same visibility.
    let later = issue_scope(org, principal, PolicyEpoch::new(8), &grants, &sources);
    assert_eq!(later.policy_epoch().get(), 8);
    assert_ne!(later.policy_epoch(), scope.policy_epoch());
    assert_eq!(later.fingerprint(), scope.fingerprint());
    // The fingerprint is carried with the scope, copies keep it, and it prints as 64 lowercase hex digits.
    assert_eq!(scope.clone().fingerprint(), scope.fingerprint());
    let text = scope.fingerprint().to_string();
    assert_eq!(text.len(), 64);
    assert!(text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    // A different principal in the same org with the same entitlements has another fingerprint; so does another org.
    assert_ne!(
        issue_scope(org, id(9), PolicyEpoch::new(7), &grants, &sources).fingerprint(),
        scope.fingerprint()
    );
    assert_ne!(
        issue_scope(id(9), principal, PolicyEpoch::new(7), &grants, &sources).fingerprint(),
        scope.fingerprint()
    );
}

// obligation: C02-2
#[test]
fn the_fingerprint_changes_with_every_effective_entitlement() {
    let (p1, p2) = (id(3), id(4));
    let grants = [
        (p1, Permission::TelemetryRead),
        (p1, Permission::RawRead),
        (p1, Permission::OrgAdmin),
        (p2, Permission::TelemetryRead),
        (p2, Permission::RawRead),
        (p2, Permission::OrgAdmin),
    ];
    let sources = [(p1, source("app")), (p1, source("db")), (p2, source("app"))];
    let bits = grants.len() + sources.len();
    let mut seen: HashMap<VisibilityFingerprint, (u8, u8, usize)> = HashMap::new();
    for (org_byte, principal_byte) in [(1u8, 2u8), (1, 5), (6, 2), (6, 5)] {
        for mask in 0..(1usize << bits) {
            let granted: Vec<_> = (0..grants.len())
                .filter(|i| (mask >> i) & 1 == 1)
                .map(|i| grants[i])
                .collect();
            let readable: Vec<_> = (0..sources.len())
                .filter(|i| (mask >> (grants.len() + i)) & 1 == 1)
                .map(|i| sources[i].clone())
                .collect();
            let scope = issue_scope(
                id(org_byte),
                id(principal_byte),
                PolicyEpoch::new(1),
                &granted,
                &readable,
            );
            let here = (org_byte, principal_byte, mask);
            if let Some(there) = seen.insert(scope.fingerprint(), here) {
                panic!(
                    "(org, principal, entitlement set) {here:?} and {there:?} share a fingerprint"
                );
            }
        }
    }
    assert_eq!(seen.len(), 4 * (1 << bits));
}

// obligation: C02-2
#[test]
fn the_fingerprint_does_not_depend_on_the_order_or_repeats_of_grants() {
    let (org, principal, p1, p2) = (id(1), id(2), id(3), id(4));
    let epoch = PolicyEpoch::new(1);
    let forward = issue_scope(
        org,
        principal,
        epoch,
        &[
            (p1, Permission::TelemetryRead),
            (p2, Permission::ReplayRead),
            (p1, Permission::RawRead),
        ],
        &[(p1, source("app")), (p2, source("db"))],
    );
    let shuffled = issue_scope(
        org,
        principal,
        epoch,
        &[
            (p1, Permission::RawRead),
            (p1, Permission::TelemetryRead),
            (p2, Permission::ReplayRead),
            (p1, Permission::RawRead),
        ],
        &[(p2, source("db")), (p1, source("app")), (p2, source("db"))],
    );
    assert_eq!(forward.fingerprint(), shuffled.fingerprint());
    for action in Permission::ALL {
        for project in [p1, p2] {
            assert_eq!(
                forward.allows(project, action),
                shuffled.allows(project, action)
            );
        }
    }
}

// obligation: C02-2
#[test]
fn the_fingerprint_is_the_documented_digest_of_the_entitlements() {
    // The encoding of the module documentation of `scope.rs`, written out again here from that text.
    let (org, principal, p3, p4) = (id(1), id(2), id(3), id(4));
    let scope = issue_scope(
        org,
        principal,
        PolicyEpoch::new(5),
        &[
            (p4, Permission::ReplayRead),
            (p3, Permission::RawRead),
            (p3, Permission::TelemetryRead),
        ],
        &[(p3, source("db")), (p3, source("app"))],
    );
    let mut input = Vec::new();
    input.extend_from_slice(b"sp-auth/visibility-fingerprint/v1");
    input.extend_from_slice(&[1; 16]);
    input.extend_from_slice(&[2; 16]);
    input.extend_from_slice(&3u64.to_be_bytes());
    for (project, code) in [(3u8, 0u8), (3, 2), (4, 5)] {
        input.extend_from_slice(&[project; 16]);
        input.push(code);
    }
    input.extend_from_slice(&2u64.to_be_bytes());
    for name in ["app", "db"] {
        input.extend_from_slice(&[3; 16]);
        input.extend_from_slice(&(name.len() as u32).to_be_bytes());
        input.extend_from_slice(name.as_bytes());
    }
    assert_eq!(scope.fingerprint().as_bytes(), &sha256(&input));
}

// obligation: C02-2
#[test]
fn a_source_name_is_a_short_printable_token() {
    let long = "n".repeat(128);
    for good in ["app", "a", "x.y-z_0", long.as_str()] {
        assert_eq!(SourceName::new(good).expect("valid").as_str(), good);
    }
    let too_long = "n".repeat(129);
    for bad in [
        "",
        "has space",
        "tab\t",
        "new\nline",
        "caf\u{e9}",
        too_long.as_str(),
    ] {
        assert!(SourceName::new(bad).is_err(), "{bad:?} must be refused");
    }
}

// obligation: O109-10
#[test]
fn capabilities_are_issued_through_sp_auth_and_name_their_principal() {
    let (org, principal) = (id(1), id(2));
    let erase = issue_erase(org, principal, PolicyEpoch::new(9));
    assert_eq!(erase.org(), org);
    assert_eq!(erase.principal(), principal);
    assert_eq!(erase.policy_epoch(), PolicyEpoch::new(9));
    let maintenance = issue_maintenance(id(7));
    assert_eq!(maintenance.principal(), id(7));
}

// obligation: O109-10
#[test]
fn a_capability_cannot_be_built_outside_sp_auth() {
    // Private fields and a crate-private constructor (doctests of `capability.rs`: E0451 and E0624).
    for name in ["EraseCapability", "MaintenanceCapability"] {
        for line in struct_body(CAPABILITY_RS, name) {
            let field = line.trim_start_matches("pub struct ");
            assert!(!field.contains("pub "), "{name} has a public field: {line}");
        }
    }
    for line in code(CAPABILITY_RS)
        .iter()
        .filter(|l| l.contains("fn issue("))
    {
        assert!(line.starts_with("pub(crate) fn issue("), "{line}");
    }
    for signature in pub_fn_signatures(CAPABILITY_RS) {
        let returns = signature.split_once("->").map_or("", |(_, r)| r);
        assert!(
            !returns.contains("Capability"),
            "a public function returns a capability: {signature}"
        );
    }
}

// obligation: O109-10
#[test]
fn the_testing_issuance_path_exists_only_behind_the_testing_feature() {
    // The feature is declared, empty and not a default feature.
    let manifest = manifest();
    let at = manifest
        .iter()
        .position(|l| *l == "[features]")
        .expect("a [features] table");
    let features: Vec<&str> = manifest[at + 1..]
        .iter()
        .copied()
        .take_while(|l| !l.starts_with('['))
        .collect();
    assert_eq!(features, ["testing = []"]);
    // The module is declared once, directly under the cfg of that feature, and nothing else in the crate names it.
    let lib = code(LIB_RS);
    let declared: Vec<usize> = (0..lib.len())
        .filter(|&i| lib[i].contains("mod testing"))
        .collect();
    assert_eq!(declared.len(), 1);
    assert_eq!(lib[declared[0]], "pub mod testing;");
    assert_eq!(lib[declared[0] - 1], "#[cfg(feature = \"testing\")]");
    for (file, text) in [("scope.rs", SCOPE_RS), ("capability.rs", CAPABILITY_RS)] {
        for line in code(text) {
            assert!(
                !line.contains("testing")
                    || line == "#[cfg_attr(not(feature = \"testing\"), allow(dead_code))]",
                "{file} refers to the testing feature outside the dead-code allowance: {line}"
            );
        }
    }
    // These tests reach the issuance functions through the dev-dependency edge of the crate on itself, and that edge
    // is the one that enables the feature.
    assert!(
        MANIFEST.contains("[dev-dependencies]")
            && MANIFEST.contains("sp-auth = { path = \".\", features = [\"testing\"] }")
    );
    let normal = &MANIFEST[MANIFEST
        .find("[dependencies]")
        .expect("a [dependencies] table")
        ..MANIFEST.find("[dev-dependencies]").expect("a dev table")];
    assert!(!normal.contains("testing"));
}
