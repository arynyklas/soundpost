//! Black-box tests of `cargo xtask obligations`: each test builds a small repository tree in a temporary directory
//! and runs the built `xtask` binary on it with `--root`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const HEADER: &str = "| ID | source | statement | evidence kind | owning task | tests |\n|---|---|---|---|---|---|\n";

/// The spec document every fixture row points at: line 2 is a heading, line 3 carries the snippet.
const SPEC: &str =
    "# Spec\n## 6. Wire admission\nLine three says an ACK waits for durable commit.\n";

struct Tree {
    dir: PathBuf,
}

impl Tree {
    /// A repository with the README (`landed` tasks, current `phase`), the spec, an empty discrepancy table and the
    /// crate `x` whose test file is `crates/x/tests/t.rs`.
    fn new(name: &str, landed: &str, phase: u8) -> Tree {
        let dir =
            std::env::temp_dir().join(format!("xtask-obligations-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tree = Tree { dir };
        tree.write(
            "docs/obligations/README.md",
            &format!("# Obligations\n\nLanded tasks: {landed}\nCurrent phase: {phase}\n\n| alias | path |\n|---|---|\n| `spec` | `docs/spec.md` |\n"),
        );
        tree.write("docs/spec.md", SPEC);
        tree.write(
            "docs/obligations/discrepancies.md",
            "| ID | observation | spec text | ruling | regression test |\n|---|---|---|---|---|\n",
        );
        tree.write(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        tree
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, text).expect("write file");
    }

    fn ledger(&self, rows: &[String]) {
        self.write(
            "docs/obligations/infrastructure.md",
            &format!("{HEADER}{}\n", rows.join("\n")),
        );
    }

    /// Test functions in `crates/x/tests/t.rs`: each `(citation, name)` becomes a cited `#[test]` function; an empty
    /// citation leaves the function uncited.
    fn tests(&self, fns: &[(&str, &str)]) {
        let mut text = String::new();
        for (cite, name) in fns {
            if !cite.is_empty() {
                text.push_str(&format!("// obligation: {cite}\n"));
            }
            text.push_str(&format!("#[test]\nfn {name}() {{}}\n"));
        }
        self.write("crates/x/tests/t.rs", &text);
    }

    fn xtask(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("obligations")
            .args(args)
            .arg("--root")
            .arg(&self.dir)
            .env_remove("SP_BUILD_DIGEST")
            .output()
            .expect("run xtask");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn check(&self) -> (bool, String) {
        self.xtask(&["check"])
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn row(id: &str, kind: &str, owner: &str, tests: &str) -> String {
    format!(
        "| {id} | spec#§6; spec#L3\"ACK waits for durable commit\" | the statement of {id} | {kind} | {owner} | {tests} |"
    )
}

fn assert_fails(result: (bool, String), needle: &str) {
    let (ok, text) = result;
    assert!(
        !ok,
        "expected a failure mentioning `{needle}`, got success: {text}"
    );
    assert!(text.contains(needle), "expected `{needle}` in: {text}");
}

fn assert_passes(result: (bool, String)) {
    let (ok, text) = result;
    assert!(ok, "expected success, got: {text}");
}

const T: &str = "crates/x/tests/t.rs";

// obligation: I-oblig-1
#[test]
fn a_landed_row_without_a_citing_test_fails() {
    let tree = Tree::new("landed-uncited", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "production test", "0.2", "—")]);
    assert_fails(
        tree.check(),
        "I-x-1 is owned by a landed task but no test cites it",
    );
}

// obligation: I-oblig-1
#[test]
fn a_landed_row_with_its_citing_test_passes() {
    let tree = Tree::new("landed-cited", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1", "cited")]);
    assert_passes(tree.check());
}

// obligation: I-oblig-2
#[test]
fn a_test_citing_an_unknown_id_fails() {
    let tree = Tree::new("unknown-id", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1, I-nope-1", "cited")]);
    assert_fails(tree.check(), "cites unknown obligation I-nope-1");
}

// obligation: I-oblig-3
#[test]
fn a_wrong_evidence_kind_fails() {
    let tree = Tree::new("wrong-kind", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);
    tree.tests(&[("I-x-1", "cited")]);
    assert_fails(
        tree.check(),
        "is production test evidence but I-x-1 asks for sim evidence",
    );

    // The same test, declared as the kind the row asks for, passes.
    tree.tests(&[("I-x-1 kind=sim", "cited")]);
    assert_passes(tree.check());

    // A TLA+ invariant is model evidence, never sim evidence.
    tree.write("models/m/M.tla", "\\* obligation: I-x-1\nInv == TRUE\n");
    tree.tests(&[("I-x-1 kind=sim", "cited")]);
    tree.ledger(&[row(
        "I-x-1",
        "sim",
        "0.2",
        &format!("{T}::cited, models/m/M.tla::Inv"),
    )]);
    assert_fails(
        tree.check(),
        "is model evidence but I-x-1 asks for sim evidence",
    );
}

// obligation: I-oblig-3
#[test]
fn a_row_needs_every_listed_evidence_kind() {
    let tree = Tree::new("every-kind", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "sim + process-kill",
        "0.2",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1 kind=sim", "cited")]);
    assert_fails(tree.check(), "I-x-1 has no process-kill evidence cited");

    tree.ledger(&[row(
        "I-x-1",
        "sim + process-kill",
        "0.2",
        &format!("{T}::cited, {T}::killed"),
    )]);
    tree.tests(&[
        ("I-x-1 kind=sim", "cited"),
        ("I-x-1 kind=process-kill", "killed"),
    ]);
    assert_passes(tree.check());
}

// obligation: I-oblig-4
#[test]
fn a_duplicate_id_fails() {
    let tree = Tree::new("duplicate", "0.2, 0.7", 0);
    tree.ledger(&[
        row("I-x-1", "production test", "0.8", "—"),
        row("I-x-1", "production test", "0.8", "—"),
    ]);
    assert_fails(tree.check(), "duplicate ID I-x-1");
}

// obligation: I-oblig-5
#[test]
fn a_row_of_an_unlanded_task_may_be_uncited() {
    let tree = Tree::new("unlanded", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "production test", "0.8", "—")]);
    assert_passes(tree.check());
}

// obligation: I-oblig-5
#[test]
fn a_citation_of_an_unlanded_tasks_row_fails() {
    let tree = Tree::new("cite-unlanded", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.8",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1", "cited")]);
    assert_fails(
        tree.check(),
        "cites I-x-1, whose owning task has not landed",
    );
}

// obligation: I-oblig-6
#[test]
fn a_stale_source_reference_fails() {
    let tree = Tree::new("stale", "0.2, 0.7", 0);
    let stale =
        |source: &str| format!("| I-x-1 | {source} | a statement | production test | 0.8 | — |");

    tree.ledger(&[stale("spec#§6")]);
    assert_passes(tree.check());

    // The line moved: the text is still there, so the reference still resolves (the line number is a hint).
    tree.ledger(&[stale("spec#L2\"ACK waits for durable commit\"")]);
    assert_passes(tree.check());
    // The text was edited or removed: it is nowhere in the document.
    tree.ledger(&[stale("spec#L3\"an edited sentence\"")]);
    assert_fails(tree.check(), "stale source reference");
    tree.ledger(&[stale("spec#L40\"anything\"")]);
    assert_fails(tree.check(), "there is no line 40");

    // The heading was renamed or removed, the alias is unknown, the file is gone.
    tree.ledger(&[stale("spec#§7")]);
    assert_fails(tree.check(), "no heading or table row `7`");
    tree.ledger(&[stale("other#§6")]);
    assert_fails(tree.check(), "not in the README alias table");
    tree.write("docs/spec.md", "# Spec\n");
    tree.ledger(&[stale("spec#§6")]);
    assert_fails(tree.check(), "stale source reference");

    // `§7` is not satisfied by `7.1`, `§7.1` is.
    tree.write("docs/spec.md", "# Spec\n### 7.1 Stable write ordering\n");
    tree.ledger(&[stale("spec#§7")]);
    assert_fails(tree.check(), "no heading or table row `7`");
    tree.ledger(&[stale("spec#§7.1")]);
    assert_passes(tree.check());
}

// obligation: I-oblig-6
#[test]
fn an_owner_decision_reference_is_checked_for_its_form() {
    let tree = Tree::new("decision", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "production test", "0.8", "—").replace("spec#§6", "decision:D110")]);
    assert_passes(tree.check());
    tree.ledger(&[row("I-x-1", "production test", "0.8", "—").replace("spec#§6", "decision:110")]);
    assert_fails(tree.check(), "is not decision:D<number>");
}

// obligation: I-oblig-6
#[test]
fn a_task_anchor_and_a_ruling_reference_resolve_by_text() {
    let tree = Tree::new("anchors", "0.2, 0.7", 0);
    tree.write("docs/spec.md", "# Spec\n### Task 1.3: Roots\n");
    let with =
        |source: &str| format!("| I-x-1 | {source} | a statement | production test | 0.8 | — |");
    tree.ledger(&[with("spec#task-1.3")]);
    assert_passes(tree.check());
    tree.ledger(&[with("spec#task-1.4")]);
    assert_fails(tree.check(), "no heading `Task 1.4`");

    tree.ledger(&[with("ruling:R-1")]);
    assert_fails(tree.check(), "lists no ruling `R-1`");
    let readme = fs::read_to_string(tree.dir.join("docs/obligations/README.md")).expect("readme");
    tree.write(
        "docs/obligations/README.md",
        &format!("{readme}\n- R-1: a ruling\n"),
    );
    assert_passes(tree.check());
    tree.ledger(&[with("ruling:1")]);
    assert_fails(tree.check(), "is not ruling:R-<number>");
}

// obligation: I-oblig-7, O110-10
#[test]
fn a_discrepancy_needs_a_ruling_spec_text_and_an_existing_regression_test() {
    let tree = Tree::new("discrepancy", "0.2, 0.7", 0);
    tree.ledger(&[]);
    tree.tests(&[("", "regression")]);
    let table = |ruling: &str, spec: &str, regression: &str| {
        format!(
            "| ID | observation | spec text | ruling | regression test |\n|---|---|---|---|---|\n| X-hash-1 | the Go build differs | {spec} | {ruling} | {regression} |\n"
        )
    };
    let good_spec = "spec#L3\"ACK waits for durable commit\"";
    let good_test = format!("{T}::regression");

    tree.write(
        "docs/obligations/discrepancies.md",
        &table("Rust matches spec", good_spec, &good_test),
    );
    assert_passes(tree.check());
    tree.write(
        "docs/obligations/discrepancies.md",
        &table("spec silent: owner D112", good_spec, &good_test),
    );
    assert_passes(tree.check());

    tree.write(
        "docs/obligations/discrepancies.md",
        &table("pending", good_spec, &good_test),
    );
    assert_fails(tree.check(), "X-hash-1 has no ruling");
    tree.write(
        "docs/obligations/discrepancies.md",
        &table("", good_spec, &good_test),
    );
    assert_fails(tree.check(), "X-hash-1 has no ruling");

    tree.write(
        "docs/obligations/discrepancies.md",
        &table("Go matches spec", "", &good_test),
    );
    assert_fails(tree.check(), "X-hash-1 has no spec text reference");
    tree.write(
        "docs/obligations/discrepancies.md",
        &table("Go matches spec", "spec#L3\"changed\"", &good_test),
    );
    assert_fails(tree.check(), "stale spec text reference");

    tree.write(
        "docs/obligations/discrepancies.md",
        &table("Go matches spec", good_spec, "—"),
    );
    assert_fails(tree.check(), "names no existing regression test");
    tree.write(
        "docs/obligations/discrepancies.md",
        &table("Go matches spec", good_spec, &format!("{T}::missing")),
    );
    assert_fails(tree.check(), "names no existing regression test");
}

// obligation: I-oblig-10
#[test]
fn a_tests_column_that_disagrees_with_the_citations_fails() {
    let tree = Tree::new("tests-column", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1", "cited"), ("I-x-1", "another")]);
    assert_fails(tree.check(), "the tests column of I-x-1 lists");

    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited, {T}::another, {T}::phantom"),
    )]);
    assert_fails(tree.check(), "the tests column of I-x-1 lists");

    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited, {T}::another"),
    )]);
    assert_passes(tree.check());
}

// obligation: I-oblig-10
#[test]
fn a_citation_must_sit_immediately_above_a_test_function() {
    let tree = Tree::new("placement", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "production test", "0.2", "—")]);

    tree.write(
        "crates/x/tests/t.rs",
        "// obligation: I-x-1\nfn helper() {}\n",
    );
    assert_fails(tree.check(), "which is not a #[test] function");

    tree.write(
        "crates/x/tests/t.rs",
        "// obligation: I-x-1\n\n#[test]\nfn separated() {}\n",
    );
    assert_fails(
        tree.check(),
        "must sit immediately above a #[test] function",
    );

    tree.write(
        "crates/x/tests/t.rs",
        "// obligation: not an id\n#[test]\nfn malformed() {}\n",
    );
    assert_fails(tree.check(), "is not an obligation ID");

    // Other comments and attributes between the citation and the function are fine.
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::spaced"),
    )]);
    tree.write(
        "crates/x/tests/t.rs",
        "// obligation: I-x-1\n// a note\n#[test]\n#[ignore = \"slow\"]\nasync fn spaced() {}\n",
    );
    assert_passes(tree.check());
}

// obligation: I-oblig-10
#[test]
fn an_inventory_row_of_a_started_phase_fails() {
    let tree = Tree::new("inventory", "0.2, 0.7", 1);
    tree.ledger(&[row("I-x-1", "inventory", "P2", "—")]);
    assert_passes(tree.check());
    tree.ledger(&[row("I-x-1", "inventory", "P1", "—")]);
    assert_fails(tree.check(), "inventory row of phase 1, which has started");
    tree.ledger(&[row("I-x-1", "inventory", "1.4", "—")]);
    assert_fails(tree.check(), "must be owned by a later phase");
}

// obligation: I-oblig-10
#[test]
fn a_retired_row_must_say_what_retired_it() {
    let tree = Tree::new("retired", "0.2, 0.7", 0);
    let retired =
        |statement: &str| format!("| I-x-1 | decision:D109 | {statement} | retired | — | — |");
    tree.ledger(&[retired("Retired by D109: Go-only mechanism")]);
    assert_passes(tree.check());
    tree.ledger(&[retired("No longer needed")]);
    assert_fails(tree.check(), "must start `Retired by");
}

// obligation: I-oblig-10
#[test]
fn a_row_must_be_in_the_ledger_file_of_its_prefix() {
    let tree = Tree::new("prefix", "0.2, 0.7", 0);
    tree.ledger(&[row("D6-1", "production test", "0.8", "—")]);
    assert_fails(tree.check(), "belongs in the ledger file of its prefix");
    tree.ledger(&[row("not an id", "production test", "0.8", "—")]);
    assert_fails(tree.check(), "is not a valid obligation ID");
}

// obligation: I-oblig-11
#[test]
fn the_repository_ledger_passes_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["obligations", "check", "--root"])
        .arg(&root)
        .output()
        .expect("run xtask");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "the repository ledger fails its own check:\n{text}"
    );
}

// The gate executes cited tests through `cargo test`; these tests put a fake `cargo` (a shell script that prints the
// libtest lines for the filters it is given) in its place.
#[cfg(unix)]
mod gate {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    // A freshly written script must not be exec'd while another test thread is forking with its write fd open.
    static SERIAL: Mutex<()> = Mutex::new(());

    const FAKE_CARGO: &str = "#!/bin/sh\necho \"$@\" >> \"$0.log\"\nseen=0\nfor a in \"$@\"; do\n  if [ \"$seen\" = 1 ]; then\n    case \"$a\" in\n      zero_*) ;;\n      failing_*) echo \"test t::tests::$a ... FAILED\" ;;\n      ignored_*) echo \"test t::tests::$a ... ignored, not run\" ;;\n      *) echo \"test t::tests::$a ... ok\" ;;\n    esac\n  fi\n  if [ \"$a\" = \"--\" ]; then seen=1; fi\ndone\nexit 0\n";

    struct Gate {
        tree: Tree,
        cargo: PathBuf,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Gate {
        fn new(name: &str, landed: &str, phase: u8) -> Gate {
            let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let tree = Tree::new(name, landed, phase);
            tree.write("cargo", FAKE_CARGO);
            let cargo = tree.dir.join("cargo");
            fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755))
                .expect("chmod fake cargo");
            Gate {
                tree,
                cargo,
                _guard: guard,
            }
        }

        fn run(&self, args: &[&str]) -> (bool, String) {
            let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
                .args(["obligations", "run"])
                .args(args)
                .arg("--root")
                .arg(&self.tree.dir)
                .env("CARGO", &self.cargo)
                .env_remove("SP_BUILD_DIGEST")
                .output()
                .expect("run xtask");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), text)
        }

        fn result_file(&self, phase: u8) -> String {
            fs::read_to_string(
                self.tree
                    .dir
                    .join(format!("target/obligations-phase-{phase}.json")),
            )
            .expect("result file")
        }

        fn cargo_log(&self) -> String {
            fs::read_to_string(self.tree.dir.join("cargo.log")).unwrap_or_default()
        }
    }

    // obligation: I-oblig-8
    #[test]
    fn the_gate_runs_every_cited_test_and_writes_the_result_file() {
        let gate = Gate::new("gate-pass", "0.2, 0.7", 0);
        gate.tree.ledger(&[
            row(
                "I-x-1",
                "production test",
                "0.2",
                &format!("{T}::first, {T}::second"),
            ),
            row("I-x-2", "production test", "1.4", "—"),
        ]);
        gate.tree.tests(&[("I-x-1", "first"), ("I-x-1", "second")]);

        // Phase 0 does not need the phase 1 row; the cited tests ran through one cargo invocation per target.
        let (ok, text) = gate.run(&["--phase", "0", "--build-digest", "abc123"]);
        assert!(ok, "{text}");
        assert!(text.contains("2 cited tests passed"), "{text}");
        let log = gate.cargo_log();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(
            log.contains("test --locked --offline -p x --test t -- first second"),
            "{log}"
        );
        let json = gate.result_file(0);
        assert!(json.contains("\"build_digest\": \"abc123\""), "{json}");
        assert!(json.contains("\"row\": \"I-x-1\""), "{json}");
        assert!(json.contains("crates/x/tests/t.rs::first"), "{json}");
        assert!(json.contains("\"result\": \"pass\""), "{json}");
        assert!(!json.contains("I-x-2"), "{json}");

        // Phase 1 includes the uncited phase 1 row, so its gate fails and says so.
        assert_fails(gate.run(&["--phase", "1"]), "I-x-2 is uncited");
    }

    // obligation: I-oblig-8
    #[test]
    fn a_filter_matching_zero_tests_fails_the_gate() {
        let gate = Gate::new("gate-zero", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::zero_matches, {T}::runs"),
        )]);
        gate.tree
            .tests(&[("I-x-1", "zero_matches"), ("I-x-1", "runs")]);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("the filter `zero_matches` matched zero tests"),
            "{text}"
        );
        assert!(gate.result_file(0).contains("\"result\": \"not run\""));
    }

    // obligation: I-oblig-8
    #[test]
    fn a_failing_or_ignored_test_fails_the_gate() {
        let gate = Gate::new("gate-fail", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::failing_one, {T}::ignored_one"),
        )]);
        gate.tree
            .tests(&[("I-x-1", "failing_one"), ("I-x-1", "ignored_one")]);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(text.contains("`failing_one` reported FAILED"), "{text}");
        assert!(text.contains("`ignored_one` is ignored"), "{text}");
    }

    // obligation: I-oblig-8
    #[test]
    fn the_gate_fails_on_an_uncited_row_even_when_its_task_has_not_landed() {
        let gate = Gate::new("gate-uncited", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-1", "production test", "0.8", "—")]);
        assert_passes(gate.tree.check());
        assert_fails(gate.run(&["--phase", "0"]), "I-x-1 is uncited");
    }

    // obligation: I-oblig-8
    #[test]
    fn the_gate_fails_on_an_unitemized_inventory_row() {
        let gate = Gate::new("gate-inventory", "0.2, 0.7", 0);
        gate.tree.ledger(&[row("I-x-1", "inventory", "P2", "—")]);
        assert_passes(gate.tree.check());
        let (ok, text) = gate.run(&["--phase", "1"]);
        assert!(ok, "{text}");
        assert_fails(gate.run(&["--phase", "2"]), "itemize it before the gate");
    }

    // obligation: I-oblig-9
    #[test]
    fn an_unregistered_runner_fails_with_runner_not_available() {
        let gate = Gate::new("gate-runner", "0.2, 0.7", 0);
        gate.tree.ledger(&[
            row("I-x-1", "model", "0.2", "models/m/M.tla::Inv"),
            row("I-x-2", "qualification", "0.2", &format!("{T}::drill")),
        ]);
        gate.tree
            .write("models/m/M.tla", "\\* obligation: I-x-1\nInv == TRUE\n");
        gate.tree.tests(&[("I-x-2 kind=qualification", "drill")]);

        // The ledger itself is consistent: the TLA+ citation and the qualification citation both count.
        assert_passes(gate.tree.check());

        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("I-x-1: models/m/M.tla::Inv (model): runner not available"),
            "{text}"
        );
        assert!(
            text.contains(
                "I-x-2: crates/x/tests/t.rs::drill (qualification): runner not available"
            ),
            "{text}"
        );
        assert!(
            gate.result_file(0)
                .contains("\"result\": \"runner not available\"")
        );
        assert_eq!(
            gate.cargo_log(),
            "",
            "no cargo invocation for kinds without a runner"
        );
    }

    // obligation: I-oblig-9
    #[test]
    fn the_cargo_kinds_share_one_runner() {
        let gate = Gate::new("gate-kinds", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "sim + process-kill + production test",
            "0.2",
            &format!("{T}::a_sim, {T}::a_kill, {T}::a_plain"),
        )]);
        gate.tree.tests(&[
            ("I-x-1 kind=sim", "a_sim"),
            ("I-x-1 kind=process-kill", "a_kill"),
            ("I-x-1", "a_plain"),
        ]);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(text.contains("3 cited tests passed"), "{text}");
    }
}
