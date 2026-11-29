//! Tests of the CI files (Task 0.6): `.github/workflows/rust.yml`, its local toolchain action, the sim-smoke script and
//! the branch restriction of the Go workflows. No YAML parser is vendored (docs/support/rust-dependencies.md), so the
//! files are read as lines; their layout (two-space indentation, one `run:` per step) is part of what is checked.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn read(relative: &str) -> String {
    let path = root().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// The jobs of a workflow, in file order: the name and the trimmed lines of each.
fn jobs(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#') {
            break;
        }
        let is_job = line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
            && !line.trim_start().starts_with('#');
        if is_job {
            out.push((line.trim().trim_end_matches(':').to_owned(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line.trim().to_owned());
        }
    }
    out
}

/// The `run:` commands of a job, one per step.
fn commands(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|l| {
            l.strip_prefix("- run: ")
                .or_else(|| l.strip_prefix("run: "))
        })
        .collect()
}

const REQUIRED: [(&str, &str); 11] = [
    ("fmt", "cargo fmt --all --check"),
    (
        "clippy",
        "cargo clippy --workspace --all-targets --locked --offline -- -D warnings",
    ),
    ("build", "cargo build --workspace --locked --offline"),
    ("test", "cargo test --workspace --locked --offline"),
    ("deny", "cargo deny --locked check"),
    ("deps", "cargo xtask deps check"),
    ("notices", "cargo xtask notices --check"),
    ("obligations", "cargo xtask obligations check"),
    ("lint-seams", "cargo xtask lint-seams"),
    ("digest", "cargo xtask source-digest"),
    ("sim-smoke", "bash .github/scripts/sim-smoke.sh"),
];

// obligation: I-ci-1
#[test]
fn the_rust_workflow_defines_exactly_the_required_jobs_with_their_commands() {
    let text = read(".github/workflows/rust.yml");
    let found = jobs(&text);
    let names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
    let wanted: Vec<&str> = REQUIRED.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, wanted, "the jobs of rust.yml");
    for ((name, lines), (_, command)) in found.iter().zip(REQUIRED) {
        assert!(
            lines.iter().any(|l| l == "runs-on: ubuntu-24.04"),
            "job {name} must run on the hosted Linux runner"
        );
        assert!(
            lines
                .iter()
                .any(|l| l == "- uses: ./.github/actions/rust-toolchain"),
            "job {name} must install the pinned toolchain through the local action"
        );
        assert!(
            commands(lines).contains(&command),
            "job {name} must run `{command}`; its commands are {:?}",
            commands(lines)
        );
    }
}

// obligation: I-ci-1
#[test]
fn every_cargo_build_command_of_the_rust_workflow_is_locked_and_offline_except_the_tool_install() {
    let text = read(".github/workflows/rust.yml");
    for (name, lines) in jobs(&text) {
        for command in commands(&lines) {
            let builds = ["cargo build", "cargo test", "cargo clippy"]
                .iter()
                .any(|p| command.starts_with(p));
            if builds {
                assert!(
                    format!("{command} ").contains(" --locked ")
                        && format!("{command} ").contains(" --offline "),
                    "job {name}: `{command}` must be --locked --offline (the vendored sources only)"
                );
            }
        }
    }
}

// obligation: I-ci-1
#[test]
fn third_party_actions_are_pinned_by_commit_sha_and_the_toolchain_comes_from_the_pin_file() {
    let mut files = vec![".github/actions/rust-toolchain/action.yml".to_owned()];
    for entry in fs::read_dir(root().join(".github/workflows")).expect("workflows") {
        let name = entry.expect("entry").file_name();
        files.push(format!(".github/workflows/{}", name.to_string_lossy()));
    }
    let mut checked = 0;
    for file in &files {
        for line in read(file).lines() {
            let Some(value) = line.trim().trim_start_matches("- ").strip_prefix("uses: ") else {
                continue;
            };
            if value.starts_with("./") {
                continue;
            }
            let (action, comment) = value.split_once(" # ").unwrap_or((value, ""));
            let (_, sha) = action
                .split_once('@')
                .unwrap_or_else(|| panic!("{file}: `{value}` has no @ref"));
            assert!(
                sha.len() == 40
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{file}: `{value}` is not pinned by a full commit SHA"
            );
            assert!(
                comment.starts_with('v'),
                "{file}: `{value}` names no version"
            );
            checked += 1;
        }
    }
    assert!(checked >= 3, "only {checked} pinned actions were found");

    // The toolchain version appears in rust-toolchain.toml alone: the workflow and its action read it from there.
    let pin = read("rust-toolchain.toml");
    let channel = pin
        .lines()
        .find_map(|l| l.strip_prefix("channel = \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("rust-toolchain.toml pins a channel");
    assert!(
        channel.split('.').count() == 3,
        "{channel} is not an exact x.y.z"
    );
    let workflow = read(".github/workflows/rust.yml");
    assert!(
        !workflow.contains(channel),
        "rust.yml names the toolchain version"
    );
    let action = read(".github/actions/rust-toolchain/action.yml");
    assert!(
        !action.contains(channel),
        "the toolchain action names the version"
    );
    assert!(
        action.contains("rust-toolchain.toml") && action.contains("rustup toolchain install"),
        "the toolchain action must install what rust-toolchain.toml pins"
    );
}

// obligation: I-ci-1
#[test]
fn cargo_deny_is_pinned_at_the_version_of_the_toolchain_document_and_installed_locked() {
    let doc = read("docs/support/rust-toolchain.md");
    let documented = doc
        .lines()
        .find(|l| l.starts_with("| `cargo-deny` |"))
        .and_then(|l| l.split('|').nth(2))
        .map(str::trim)
        .expect("a cargo-deny row in rust-toolchain.md");
    let workflow = read(".github/workflows/rust.yml");
    let pinned = workflow
        .lines()
        .find_map(|l| l.trim().strip_prefix("CARGO_DENY_VERSION: \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("CARGO_DENY_VERSION in rust.yml");
    assert_eq!(pinned, documented);
    assert!(
        workflow.contains(
            "cargo install --locked --version \"$CARGO_DENY_VERSION\" --root \"$HOME/.cargo-tools\" cargo-deny"
        ),
        "cargo-deny must be installed locked at the pinned version"
    );
    assert!(
        workflow.contains("= \"cargo-deny $CARGO_DENY_VERSION\""),
        "the installed version must be checked"
    );
}

/// The lines of the `on:` block of a workflow, trimmed, without comments.
fn on_block(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line == "on:" {
            inside = true;
        } else if inside {
            if !line.starts_with(' ') && !line.is_empty() {
                break;
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                out.push(trimmed.to_owned());
            }
        }
    }
    out
}

// obligation: I-ci-1
#[test]
fn the_go_workflows_run_on_the_go_reference_branch_only() {
    let restricted = [
        "pull_request:",
        "branches: [go-reference]",
        "push:",
        "branches: [go-reference]",
    ];
    for (file, dispatch) in [
        ("tests.yml", false),
        ("verify.yml", false),
        ("conformance.yml", true),
        ("qualification.yml", true),
    ] {
        let mut wanted: Vec<&str> = restricted.to_vec();
        if dispatch {
            wanted.push("workflow_dispatch:");
        }
        assert_eq!(
            on_block(&read(&format!(".github/workflows/{file}"))),
            wanted,
            "{file}"
        );
    }
    // release.yml is manual only: it has no branch trigger to restrict.
    let release = on_block(&read(".github/workflows/release.yml"));
    assert_eq!(
        release.first().map(String::as_str),
        Some("workflow_dispatch:")
    );
    assert!(
        !release.iter().any(|l| l == "push:" || l == "pull_request:"),
        "release.yml must stay manual"
    );
    // the Rust workflow is the one that does not run on go-reference
    let rust = on_block(&read(".github/workflows/rust.yml"));
    assert_eq!(
        rust.iter()
            .filter(|l| *l == "branches-ignore: [go-reference]")
            .count(),
        2
    );
}

// obligation: I-ci-1
#[test]
fn sim_smoke_declares_an_empty_registry_instead_of_passing_silently() {
    let dir = std::env::temp_dir().join(format!("sp-ci-test-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    let suites = dir.join("suites.md");
    fs::write(
        &suites,
        "| suite | evidence kind | owning crate | seeds |\n|---|---|---|---|\n| kill-suite | process-kill | sp-x | — |\n\n| suite | test |\n|---|---|\n| kill-suite | a.rs::t |\n",
    )
    .expect("write suites");
    let out = Command::new("bash")
        .arg(root().join(".github/scripts/sim-smoke.sh"))
        .env("SUITES_FILE", &suites)
        .output()
        .expect("run bash");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("no sim suite is registered"),
        "the emptiness must be declared: {stdout}"
    );
}
