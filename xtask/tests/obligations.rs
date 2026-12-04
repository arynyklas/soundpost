//! Black-box tests of `cargo xtask obligations`: each test builds a small repository tree in a temporary directory
//! and runs the built `xtask` binary on it with `--root`.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const HEADER: &str = "| ID | source | statement | evidence kind | owning task | tests |\n|---|---|---|---|---|---|\n";

const DISCREPANCY_HEADER: &str = "| ID | observation | spec text | ruling | obligation | regression test |\n|---|---|---|---|---|---|\n";

/// The spec document every fixture row points at: line 2 is a heading, line 3 carries the snippet.
const SPEC: &str =
    "# Spec\n## 6. Wire admission\nLine three says an ACK waits for durable commit.\n";

const SOURCE: &str = "spec#§6; spec#L3\"ACK waits for durable commit\"";

/// The suite table of the fixture: `s1` (sim) and `s2` (process-kill), both owned by crate `x`.
const SUITE_ROWS: &str = "| s1 | sim | x | 3 |\n| s2 | process-kill | x | — |\n";

struct Tree {
    dir: PathBuf,
    /// Rows of the suite table (`suites.md`, first table).
    suite_rows: RefCell<String>,
    /// `(suite, test)` registrations written to `suites.md`: `None` registers every test that `tests` cites with
    /// `suite=` (a fixture that is correct by construction), `Some` pins the registry (negative tests).
    registry: RefCell<Option<Vec<(String, String)>>>,
    /// The registrations that follow from the tests written last.
    cited: RefCell<Vec<(String, String)>>,
}

impl Tree {
    /// A repository with the README (`landed` tasks, current `phase`), the spec, an empty discrepancy table, the
    /// suites `s1` (sim) and `s2` (process-kill), every source inventory with one row, and the crate `x` whose test
    /// file is `crates/x/tests/t.rs`.
    fn new(name: &str, landed: &str, phase: u8) -> Tree {
        let dir =
            std::env::temp_dir().join(format!("xtask-obligations-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tree = Tree {
            dir,
            suite_rows: RefCell::new(SUITE_ROWS.to_owned()),
            registry: RefCell::new(None),
            cited: RefCell::new(Vec::new()),
        };
        tree.write(
            "docs/obligations/README.md",
            &format!("# Obligations\n\nLanded tasks: {landed}\nCurrent phase: {phase}\n\n| alias | path |\n|---|---|\n| `spec` | `docs/spec.md` |\n"),
        );
        tree.write("docs/spec.md", SPEC);
        tree.write("docs/obligations/discrepancies.md", DISCREPANCY_HEADER);
        tree.flush_suites();
        for (file, id) in [
            ("requirements", "R01-1"),
            ("design", "D6-1"),
            ("contracts", "C01-1"),
            ("protocol", "P-ingest-1"),
        ] {
            tree.write(
                &format!("docs/obligations/{file}.md"),
                &format!("{HEADER}| {id} | spec#§6 | a statement | inventory | P5 | — |\n"),
            );
        }
        tree.write(
            "docs/obligations/decisions.md",
            &format!("{HEADER}| O1-1 | decision:D1 | a statement | inventory | P5 | — |\n"),
        );
        tree.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
        );
        tree.write(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        );
        tree.write("crates/x/src/lib.rs", "");
        tree
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, text).expect("write file");
    }

    /// Makes the tree a git work tree whose `.gitignore` reads `ignored`: the gate computes the source digest of the
    /// tree it evaluates, which is defined on a work tree. What the gate, the fake tools and the tests write while a
    /// gate runs or between two runs must be ignored; it is not part of the digest.
    fn git_repo(&self, ignored: &str) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["init", "-q"])
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git init: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        self.write(".gitignore", ignored);
    }

    /// The source digest of the tree as `xtask source-digest` prints it.
    fn digest(&self) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("source-digest")
            .arg("--root")
            .arg(&self.dir)
            .output()
            .expect("run xtask");
        assert!(
            out.status.success(),
            "source-digest: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf-8")
            .trim()
            .to_owned()
    }

    /// Writes `suites.md`: the suite table, then the registry of tests per suite.
    fn flush_suites(&self) {
        let registry = self.registry.borrow();
        let registered = registry.as_ref().unwrap_or(&*self.cited.borrow()).clone();
        let mut text = format!(
            "| suite | evidence kind | owning crate | seeds |\n|---|---|---|---|\n{}\n| suite | test |\n|---|---|\n",
            self.suite_rows.borrow()
        );
        for (suite, test) in registered {
            text.push_str(&format!("| {suite} | {test} |\n"));
        }
        self.write("docs/obligations/suites.md", &text);
    }

    /// Replaces the suite table (a body of `| suite | kind | crate |` rows).
    fn suites(&self, rows: &str) {
        *self.suite_rows.borrow_mut() = rows.to_owned();
        self.flush_suites();
    }

    /// Pins the registry of tests per suite instead of registering what `tests` cites.
    fn register(&self, entries: &[(&str, &str)]) {
        *self.registry.borrow_mut() = Some(
            entries
                .iter()
                .map(|(s, t)| ((*s).to_owned(), (*t).to_owned()))
                .collect(),
        );
        self.flush_suites();
    }

    /// The infrastructure ledger: `rows` plus a base inventory row so that the file is never empty.
    fn ledger(&self, rows: &[String]) {
        self.write(
            "docs/obligations/infrastructure.md",
            &format!(
                "{HEADER}{}\n| I-base-1 | spec#§6 | a statement | inventory | P5 | — |\n",
                rows.join("\n")
            ),
        );
    }

    /// Test functions in `crates/x/tests/t.rs`: each `(citation, name)` becomes a cited `#[test]` function; an empty
    /// citation leaves the function uncited.
    fn tests(&self, fns: &[(&str, &str)]) {
        let mut text = String::new();
        let mut cited = Vec::new();
        for (cite, name) in fns {
            if !cite.is_empty() {
                text.push_str(&format!("// obligation: {cite}\n"));
            }
            if let Some(suite) = cite
                .split(|c: char| c == ',' || c.is_whitespace())
                .find_map(|t| t.strip_prefix("suite="))
            {
                cited.push((suite.to_owned(), format!("crates/x/tests/t.rs::{name}")));
            }
            text.push_str(&format!("#[test]\nfn {name}() {{}}\n"));
        }
        self.write("crates/x/tests/t.rs", &text);
        *self.cited.borrow_mut() = cited;
        self.flush_suites();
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
    format!("| {id} | {SOURCE} | the statement of {id} | {kind} | {owner} | {tests} |")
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

// obligation: I-oblig-1
#[test]
fn the_task_1_6b_the_plan_added_is_a_landed_and_owning_task_and_no_other_lettered_task_is() {
    let tree = Tree::new("lettered-task", "0.2, 1.6, 1.6b", 1);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "1.6b",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1", "cited")]);
    assert_passes(tree.check());
    // the task 1.8b the plan added after the Task 1.8 review is one too
    let tree = Tree::new("lettered-task-8b", "0.2, 1.8, 1.8b", 1);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "1.8b",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1", "cited")]);
    assert_passes(tree.check());
    for (n, owner) in ["1.7b", "0.1b", "1.6c", "1.6B", "1.b"]
        .into_iter()
        .enumerate()
    {
        let tree = Tree::new(&format!("lettered-task-{n}"), "0.2, 1.6, 1.6b", 1);
        tree.ledger(&[row("I-x-1", "production test", owner, "—")]);
        assert_fails(tree.check(), "is not an owning task");
    }
    let tree = Tree::new("lettered-landed", "1.7b", 1);
    tree.ledger(&[row("I-x-1", "production test", "1.6", "—")]);
    assert_fails(tree.check(), "`1.7b` is not a task of the plan");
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

    // The same test, declared as the kind the row asks for (in a registered suite), passes.
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited")]);
    assert_passes(tree.check());

    // A TLA+ invariant is model evidence, never sim evidence.
    tree.write("models/m/M.tla", "\\* obligation: I-x-1\nInv == TRUE\n");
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
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited")]);
    assert_fails(tree.check(), "I-x-1 has no process-kill evidence cited");

    tree.ledger(&[row(
        "I-x-1",
        "sim + process-kill",
        "0.2",
        &format!("{T}::cited, {T}::killed"),
    )]);
    tree.tests(&[
        ("I-x-1 kind=sim suite=s1", "cited"),
        ("I-x-1 kind=process-kill suite=s2", "killed"),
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
    tree.write(
        "docs/spec.md",
        "# Spec\n## 6. Wire admission\n### 7.1 Stable write ordering\n",
    );
    tree.ledger(&[stale("spec#§7")]);
    assert_fails(tree.check(), "no heading or table row `7`");
    tree.ledger(&[stale("spec#§7.1")]);
    assert_passes(tree.check());
}

// obligation: I-oblig-6
#[test]
fn a_quoted_snippet_must_sit_near_its_line_under_the_same_heading() {
    let tree = Tree::new("window", "0.2, 0.7", 0);
    let with =
        |source: &str| format!("| I-x-1 | {source} | a statement | production test | 0.8 | — |");

    // Same text in another section: not the passage the row cites.
    tree.write(
        "docs/spec.md",
        "# Spec\n## 6. Wire admission\n## A\nalpha\n## B\nbeta\n",
    );
    tree.ledger(&[with("spec#L6\"beta\"")]);
    assert_passes(tree.check());
    tree.ledger(&[with("spec#L4\"beta\"")]);
    assert_fails(
        tree.check(),
        "is not within 60 lines of line 4 under its heading",
    );

    // Same section but far from the hint.
    let filler = "filler\n".repeat(100);
    tree.write(
        "docs/spec.md",
        &format!("# Spec\n## 6. Wire admission\n## A\nalpha\n{filler}beta\n"),
    );
    tree.ledger(&[with("spec#L4\"beta\"")]);
    assert_fails(
        tree.check(),
        "is not within 60 lines of line 4 under its heading",
    );
    tree.ledger(&[with("spec#L100\"beta\"")]);
    assert_passes(tree.check());
}

// obligation: I-oblig-6
#[test]
fn an_owner_decision_reference_must_be_in_the_decision_inventory() {
    let tree = Tree::new("decision", "0.2, 0.7", 0);
    let with = |source: &str| row("I-x-1", "production test", "0.8", "—").replace(SOURCE, source);
    tree.ledger(&[with("decision:D1")]);
    assert_passes(tree.check());
    tree.ledger(&[with("decision:110")]);
    assert_fails(tree.check(), "is not decision:D<number>");
    tree.ledger(&[with("decision:D9999")]);
    assert_fails(tree.check(), "D9999 is not in the decision inventory");
}

// obligation: I-oblig-6
#[test]
fn a_task_anchor_and_a_ruling_reference_resolve_by_text() {
    let tree = Tree::new("anchors", "0.2, 0.7", 0);
    tree.write(
        "docs/spec.md",
        "# Spec\n## 6. Wire admission\n### Task 1.3: Roots\n",
    );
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
fn a_discrepancy_needs_an_exact_ruling_spec_text_and_a_cited_regression_test() {
    let tree = Tree::new("discrepancy", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::regression"),
    )]);
    tree.tests(&[("I-x-1", "regression"), ("", "unrelated")]);
    let table = |ruling: &str, spec: &str, obligation: &str, regression: &str| {
        format!(
            "{DISCREPANCY_HEADER}| X-hash-1 | the Go build differs | {spec} | {ruling} | {obligation} | {regression} |\n"
        )
    };
    let good_spec = "spec#L3\"ACK waits for durable commit\"";
    let good_test = format!("{T}::regression");
    let write = |t: String| tree.write("docs/obligations/discrepancies.md", &t);

    write(table("Rust matches spec", good_spec, "I-x-1", &good_test));
    assert_passes(tree.check());
    write(table("Go matches spec", good_spec, "I-x-1", &good_test));
    assert_passes(tree.check());
    // A spec-silent record cites the decision that settles it, not just any existing passage.
    write(table(
        "spec silent: owner D1",
        "decision:D1",
        "I-x-1",
        &good_test,
    ));
    assert_passes(tree.check());
    write(table(
        "spec silent: owner D1",
        &format!("{good_spec}; decision:D1"),
        "I-x-1",
        &good_test,
    ));
    assert_passes(tree.check());
    write(table(
        "spec silent: owner D1",
        good_spec,
        "I-x-1",
        &good_test,
    ));
    assert_fails(tree.check(), "so its spec text must cite `decision:D1`");
    // A plain match cites a spec passage, not only a decision.
    write(table("Go matches spec", "decision:D1", "I-x-1", &good_test));
    assert_fails(tree.check(), "so its spec text must cite a spec passage");

    // Only the exact grammar is a ruling, and its decision must be in the inventory.
    for bad in [
        "pending",
        "",
        "spec silent discussion 1",
        "spec silent: owner D99",
        "spec silent: owner D",
        "rust matches spec",
        "controller ruling R-1",
    ] {
        write(table(bad, good_spec, "I-x-1", &good_test));
        assert_fails(tree.check(), "X-hash-1 has no ruling");
    }
    let readme = fs::read_to_string(tree.dir.join("docs/obligations/README.md")).expect("readme");
    tree.write(
        "docs/obligations/README.md",
        &format!("{readme}\n- R-1: a ruling\n"),
    );
    write(table(
        "controller ruling R-1",
        "ruling:R-1",
        "I-x-1",
        &good_test,
    ));
    assert_passes(tree.check());
    write(table(
        "controller ruling R-1",
        good_spec,
        "I-x-1",
        &good_test,
    ));
    assert_fails(tree.check(), "so its spec text must cite `ruling:R-1`");

    write(table("Go matches spec", "", "I-x-1", &good_test));
    assert_fails(tree.check(), "X-hash-1 has no spec text reference");
    write(table(
        "Go matches spec",
        "spec#L3\"changed\"",
        "I-x-1",
        &good_test,
    ));
    assert_fails(tree.check(), "stale spec text reference");
    write(table(
        "Go matches spec",
        "decision:D9999",
        "I-x-1",
        &good_test,
    ));
    assert_fails(tree.check(), "stale spec text reference");

    // The record names an obligation, and the regression test is a test citing it.
    write(table("Go matches spec", good_spec, "I-nope-1", &good_test));
    assert_fails(tree.check(), "names no evidence obligation owned by a task");
    write(table("Go matches spec", good_spec, "I-base-1", &good_test));
    assert_fails(tree.check(), "names no evidence obligation owned by a task");
    write(table("Go matches spec", good_spec, "I-x-1", "—"));
    assert_fails(tree.check(), "is not a test citing obligation I-x-1");
    write(table(
        "Go matches spec",
        good_spec,
        "I-x-1",
        &format!("{T}::unrelated"),
    ));
    assert_fails(tree.check(), "is not a test citing obligation I-x-1");
    write(table(
        "Go matches spec",
        good_spec,
        "I-x-1",
        &format!("{T}::missing"),
    ));
    assert_fails(tree.check(), "is not a test citing obligation I-x-1");

    // A discrepancy ID is unique.
    write(format!(
        "{}| X-hash-1 | again | {good_spec} | Go matches spec | I-x-1 | {good_test} |\n",
        table("Go matches spec", good_spec, "I-x-1", &good_test)
    ));
    assert_fails(tree.check(), "duplicate ID X-hash-1");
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
fn a_citation_inside_a_block_comment_or_a_string_is_not_a_citation() {
    let tree = Tree::new("literal", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::real"),
    )]);
    // A block-commented citation and test cannot stand in for the same-named real test below it.
    tree.write(
        "crates/x/tests/t.rs",
        "/*\n// obligation: I-x-1\n#[test]\nfn real() {}\n*/\n#[test]\nfn real() {}\n",
    );
    assert_fails(
        tree.check(),
        "I-x-1 is owned by a landed task but no test cites it",
    );
    // Nor can one inside a raw string or a string literal.
    tree.write(
        "crates/x/tests/t.rs",
        "const A: &str = r#\"\n// obligation: I-x-1\n#[test]\nfn real() {}\n\"#;\n#[test]\nfn real() {}\n",
    );
    assert_fails(
        tree.check(),
        "I-x-1 is owned by a landed task but no test cites it",
    );
    // A real citation after the comment counts.
    tree.write(
        "crates/x/tests/t.rs",
        "/* a note */\n// obligation: I-x-1\n#[test]\nfn real() {}\n",
    );
    assert_passes(tree.check());
}

// obligation: I-oblig-13
#[test]
fn a_module_declared_both_inline_and_as_a_file_is_ambiguous() {
    let tree = Tree::new("collision", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        "crates/x/src/ghost.rs::probe",
    )]);
    // `#[cfg(any())] mod ghost;` is not compiled and the inline `mod ghost` is, so the file would be credited for a
    // test it does not contain; the walk refuses to guess which declaration is compiled.
    tree.write(
        "crates/x/src/lib.rs",
        "#[cfg(any())]\nmod ghost;\nmod ghost {\n    #[test]\n    fn probe() {}\n}\n",
    );
    tree.write(
        "crates/x/src/ghost.rs",
        "// obligation: I-x-1\n#[test]\nfn probe() {}\n",
    );
    assert_fails(
        tree.check(),
        "`mod ghost` is declared more than once in crates/x/src/lib.rs",
    );
}

// obligation: I-oblig-13
#[test]
fn two_test_declarations_with_one_full_path_in_a_target_are_refused() {
    let tree = Tree::new("duplicate-tests", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::probe"),
    )]);
    // One active test and a cfg-disabled one of the same name: `-- --list` shows `probe` either way, so it could
    // credit the other declaration than the one that is cited.
    tree.write(
        "crates/x/tests/t.rs",
        "#[cfg(any())]\n#[test]\nfn probe() {}\n// obligation: I-x-1\n#[test]\nfn probe() {}\n",
    );
    assert_fails(
        tree.check(),
        "two #[test] functions resolve to `probe` in x (in crates/x/tests/t.rs and crates/x/tests/t.rs)",
    );
    // Cited or not, and inside an inline module as well.
    tree.ledger(&[]);
    tree.write(
        "crates/x/tests/t.rs",
        "mod m {\n    #[test]\n    #[ignore = \"slow\"]\n    fn p() {}\n    #[cfg(any())]\n    #[test]\n    fn p() {}\n}\n",
    );
    assert_fails(tree.check(), "two #[test] functions resolve to `m::p` in x");
    // The same name in another module, another file's module path or another target is a different test.
    tree.write(
        "crates/x/tests/t.rs",
        "mod m {\n    #[test]\n    fn p() {}\n}\nmod n {\n    #[test]\n    fn p() {}\n}\n#[test]\nfn p() {}\n",
    );
    tree.write("crates/x/tests/u.rs", "#[test]\nfn p() {}\n");
    assert_passes(tree.check());
}

// obligation: I-oblig-13
#[test]
fn a_cfg_disabled_module_is_not_credited_by_the_real_test_listing() {
    let tree = Tree::new("real-list", "0.2, 0.7", 0);
    tree.git_repo("/target/\n/Cargo.lock\n");
    tree.ledger(&[
        row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::on::probe"),
        ),
        row(
            "I-x-2",
            "production test",
            "0.2",
            &format!("{T}::off::probe"),
        ),
    ]);
    tree.write(
        "crates/x/tests/t.rs",
        "mod on {\n    // obligation: I-x-1\n    #[test]\n    fn probe() {}\n}\n#[cfg(any())]\nmod off {\n    // obligation: I-x-2\n    #[test]\n    fn probe() {}\n}\n",
    );
    // The same check passes statically (both are cited): only the real compile tells them apart.
    let real = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let locked = Command::new(&real)
        .current_dir(&tree.dir)
        .args(["generate-lockfile", "--offline"])
        .status()
        .expect("run cargo generate-lockfile");
    assert!(locked.success());
    assert_passes(tree.check());
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["obligations", "run", "--phase", "0", "--root"])
        .arg(&tree.dir)
        .env("CARGO_TARGET_DIR", tree.dir.join("target"))
        .env_remove("SP_BUILD_DIGEST")
        .output()
        .expect("run xtask");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("I-x-2: crates/x/tests/t.rs::off::probe (production test): not run"),
        "{text}"
    );
    assert!(text.contains("compiled out or does not exist"), "{text}");
    assert!(!text.contains("I-x-1:"), "{text}");
    let json =
        fs::read_to_string(tree.dir.join("target/obligations-phase-0.json")).expect("result");
    assert!(json.contains("crates/x/tests/t.rs::on::probe"), "{json}");
    assert!(json.contains("\"result\": \"pass\""), "{json}");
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
    let retired = |statement: &str| format!("| I-x-1 | spec#§6 | {statement} | retired | — | — |");
    tree.ledger(&[retired("Retired by D1: Go-only mechanism")]);
    assert_passes(tree.check());
    tree.ledger(&[retired("No longer needed")]);
    assert_fails(tree.check(), "must start `Retired by");
}

// obligation: I-oblig-10
#[test]
fn a_row_must_be_in_the_ledger_file_of_its_prefix() {
    let tree = Tree::new("prefix", "0.2, 0.7", 0);
    tree.ledger(&[row("D6-2", "production test", "0.8", "—")]);
    assert_fails(tree.check(), "belongs in the ledger file of its prefix");
    tree.ledger(&[row("not an id", "production test", "0.8", "—")]);
    assert_fails(tree.check(), "is not a valid obligation ID");
}

// obligation: I-oblig-12
#[test]
fn sim_and_process_kill_citations_need_a_registered_suite_of_their_kind() {
    let tree = Tree::new("suites", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);

    tree.tests(&[("I-x-1 kind=sim", "cited")]);
    assert_fails(tree.check(), "must name a registered suite");
    tree.tests(&[("I-x-1 kind=sim suite=nope", "cited")]);
    assert_fails(tree.check(), "suite nope is not registered in suites.md");
    tree.tests(&[("I-x-1 kind=sim suite=s2", "cited")]);
    assert_fails(
        tree.check(),
        "suite s2 is registered as process-kill evidence, not sim",
    );
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited")]);
    assert_passes(tree.check());

    // A suite names simulator or crash-point evidence only.
    tree.ledger(&[row(
        "I-x-1",
        "production test",
        "0.2",
        &format!("{T}::cited"),
    )]);
    tree.tests(&[("I-x-1 suite=s1", "cited")]);
    assert_fails(
        tree.check(),
        "belongs to sim and process-kill citations only",
    );

    // A model checker or drill is not a suite either.
    tree.suites("| s1 | model | x | 3 |\n");
    assert_fails(tree.check(), "a suite is a lowercase name");
}

// obligation: I-oblig-12
#[test]
fn a_suite_must_name_a_package_of_the_workspace() {
    let tree = Tree::new("suite-package", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited")]);
    assert_passes(tree.check());
    tree.suites("| s1 | sim | ghost | 3 |\n");
    assert_fails(
        tree.check(),
        "suite s1 names crate ghost, which is not a package of the workspace",
    );
}

const CITED: &str = "crates/x/tests/t.rs::cited";
const KILLED: &str = "crates/x/tests/t.rs::killed";

// obligation: I-sim-11
#[test]
fn a_sim_or_process_kill_test_the_registry_does_not_list_is_refused() {
    let tree = Tree::new("registry-unlisted", "0.2, 0.7", 0);
    tree.ledger(&[row(
        "I-x-1",
        "sim + process-kill",
        "0.2",
        &format!("{T}::cited, {T}::killed"),
    )]);
    let fns = [
        ("I-x-1 kind=sim suite=s1", "cited"),
        ("I-x-1 kind=process-kill suite=s2", "killed"),
    ];
    tree.tests(&fns);
    assert_passes(tree.check());

    // The registry lists no test of either suite.
    tree.register(&[]);
    let (ok, text) = tree.check();
    assert!(!ok, "{text}");
    assert!(
        text.contains("crates/x/tests/t.rs::cited is not registered in suite s1 (suites.md)"),
        "{text}"
    );
    assert!(
        text.contains("crates/x/tests/t.rs::killed is not registered in suite s2 (suites.md)"),
        "{text}"
    );

    // A test listed under another suite does not belong to the one it cites.
    tree.register(&[("s2", CITED), ("s2", KILLED)]);
    assert_fails(
        tree.check(),
        "crates/x/tests/t.rs::cited is not registered in suite s1 (suites.md)",
    );

    // Listing exactly the cited tests passes.
    tree.register(&[("s1", CITED), ("s2", KILLED)]);
    assert_passes(tree.check());
}

// obligation: I-sim-11
#[test]
fn membership_is_by_registration_not_by_the_crate_that_owns_the_suite() {
    let tree = Tree::new("registry-crate", "0.2, 0.7", 0);
    tree.write(
        "crates/y/Cargo.toml",
        "[package]\nname = \"y\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    );
    tree.write("crates/y/src/lib.rs", "");
    tree.suites("| s1 | sim | x | 3 |\n| s3 | sim | y | 3 |\n");
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);
    // A test of crate x registered in the suite that crate y owns is a member of it.
    tree.tests(&[("I-x-1 kind=sim suite=s3", "cited")]);
    assert_passes(tree.check());
    // The registry, not the crate, decides: the same test unregistered is refused.
    tree.register(&[("s1", CITED)]);
    assert_fails(
        tree.check(),
        "crates/x/tests/t.rs::cited is not registered in suite s3 (suites.md)",
    );
}

// obligation: I-sim-11
#[test]
fn a_registered_test_that_no_citation_names_in_that_suite_is_refused() {
    let tree = Tree::new("registry-ghost", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited"), ("", "bystander")]);
    assert_passes(tree.check());

    // A name no test carries.
    tree.register(&[("s1", CITED), ("s1", "crates/x/tests/t.rs::ghost")]);
    assert_fails(
        tree.check(),
        "crates/x/tests/t.rs::ghost is registered in suite s1 but no test cites that suite",
    );
    // A test that exists but is not a member (no citation of the suite).
    tree.register(&[("s1", CITED), ("s1", "crates/x/tests/t.rs::bystander")]);
    assert_fails(
        tree.check(),
        "crates/x/tests/t.rs::bystander is registered in suite s1 but no test cites that suite",
    );
}

// obligation: I-sim-11
#[test]
fn a_malformed_duplicate_or_foreign_registration_is_refused() {
    let tree = Tree::new("registry-shape", "0.2, 0.7", 0);
    tree.ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::cited"))]);
    tree.tests(&[("I-x-1 kind=sim suite=s1", "cited")]);
    let good = CITED;

    tree.register(&[("s1", good), ("s1", good)]);
    assert_fails(tree.check(), "registered twice in suite s1");
    tree.register(&[("s1", good), ("nope", good)]);
    assert_fails(
        tree.check(),
        "registers a test in suite nope, which is not a suite",
    );
    tree.register(&[("s1", good), ("s1", "cited")]);
    assert_fails(tree.check(), "is not a test path (`path/to/file.rs::name`)");
    tree.register(&[("s1", good), ("s1", "crates/x/tests/t.txt::cited")]);
    assert_fails(tree.check(), "is not a test path (`path/to/file.rs::name`)");
}

// obligation: I-oblig-13
#[test]
fn a_cited_file_must_be_reachable_from_a_cargo_target_root() {
    let tree = Tree::new("reach", "0.2, 0.7", 0);
    let cite = "crates/x/src/ghost.rs::probe";
    tree.ledger(&[row("I-x-1", "production test", "0.2", cite)]);
    // The file exists and cites a test, but only an inline `mod ghost` is compiled: the file is not.
    tree.write(
        "crates/x/src/lib.rs",
        "mod ghost {\n    #[test]\n    fn probe() {}\n}\n",
    );
    tree.write(
        "crates/x/src/ghost.rs",
        "// obligation: I-x-1\n#[test]\nfn probe() {}\n",
    );
    assert_fails(
        tree.check(),
        "crates/x/src/ghost.rs is not reachable from any Cargo target root",
    );
    // Declared as a module, the file is compiled and the citation resolves.
    tree.write("crates/x/src/lib.rs", "mod ghost;\n");
    assert_passes(tree.check());
    // A declaration with no file behind it is a layout error, not a guess.
    tree.write("crates/x/src/lib.rs", "mod ghost;\nmod missing;\n");
    assert_fails(
        tree.check(),
        "`mod missing;` in crates/x/src/lib.rs has no file missing.rs or missing/mod.rs",
    );
    // A `#[path]` attribute is not followed.
    tree.write(
        "crates/x/src/lib.rs",
        "#[path = \"ghost.rs\"]\nmod ghost;\n",
    );
    assert_fails(tree.check(), "uses #[path");
}

// obligation: I-oblig-13
#[test]
fn a_file_compiled_into_two_targets_is_ambiguous() {
    let tree = Tree::new("ambiguous", "0.2, 0.7", 0);
    let cite = "crates/x/tests/common/mod.rs::shared";
    tree.ledger(&[row("I-x-1", "production test", "0.2", cite)]);
    tree.write("crates/x/tests/a.rs", "mod common;\n");
    tree.write("crates/x/tests/b.rs", "mod common;\n");
    tree.write(
        "crates/x/tests/common/mod.rs",
        "// obligation: I-x-1\n#[test]\nfn shared() {}\n",
    );
    assert_fails(
        tree.check(),
        "crates/x/tests/common/mod.rs is compiled into several targets",
    );
    // Used by one target only, it resolves.
    tree.write("crates/x/tests/b.rs", "");
    assert_passes(tree.check());
}

// obligation: I-oblig-14
#[test]
fn an_empty_ledger_or_a_missing_source_inventory_fails() {
    let tree = Tree::new("inventories", "0.2, 0.7", 0);
    tree.ledger(&[]);
    assert_passes(tree.check());

    // A source inventory with no rows.
    tree.write("docs/obligations/design.md", HEADER);
    assert_fails(
        tree.check(),
        "design.md: no rows; every source inventory is required",
    );
    // A source inventory that is gone.
    fs::remove_file(tree.dir.join("docs/obligations/contracts.md")).expect("remove");
    assert_fails(
        tree.check(),
        "contracts.md: no rows; every source inventory is required",
    );
    // The whole ledger empty.
    for file in [
        "requirements",
        "design",
        "contracts",
        "protocol",
        "infrastructure",
        "decisions",
    ] {
        tree.write(&format!("docs/obligations/{file}.md"), HEADER);
    }
    assert_fails(tree.check(), "infrastructure.md: no rows");
}

// obligation: I-oblig-14
#[test]
fn the_decision_inventory_covers_every_decision_up_to_the_highest() {
    let tree = Tree::new("decisions", "0.2, 0.7", 0);
    tree.write(
        "docs/obligations/decisions.md",
        &format!("{HEADER}| O1-1 | decision:D1 | a statement | inventory | P5 | — |\n| O3-1 | decision:D3 | a statement | inventory | P5 | — |\n"),
    );
    assert_fails(tree.check(), "no row for D2");
    tree.write(
        "docs/obligations/decisions.md",
        &format!("{HEADER}| O1-1 | decision:D1 | a statement | inventory | P5 | — |\n| O2-1 | decision:D1 | a statement | inventory | P5 | — |\n"),
    );
    assert_fails(tree.check(), "O2-1 must cite decision:D2");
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

/// A well-formed digest that is the digest of no fixture tree.
const FOREIGN_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// The gate executes cited tests through `cargo test`; these tests put a fake `cargo` (a shell script that prints the
// libtest lines for the exact paths it is given, as far as `$0.tests` lists them) in its place.
#[cfg(unix)]
mod gate {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    // A freshly written script must not be exec'd while another test thread is forking with its write fd open.
    static SERIAL: Mutex<()> = Mutex::new(());

    const FAKE_CARGO: &str = "#!/bin/sh\nif [ \"$1\" = metadata ]; then exec \"$SP_REAL_CARGO\" \"$@\"; fi\necho \"$@\" >> \"$0.log\"\nfor a in \"$@\"; do\n  if [ \"$a\" = \"--list\" ]; then\n    while read -r t || [ -n \"$t\" ]; do echo \"$t: test\"; done < \"$0.tests\"\n    exit 0\n  fi\ndone\necho \"digest=${SP_BUILD_DIGEST-unset} seed=${SP_SIM_SEED-unset} suite=${SP_SIM_SUITE-unset} campaign=${SP_SIM_CAMPAIGN-unset}\" >> \"$0.env\"\nfor a in \"$@\"; do\n  if [ -n \"$SP_SIM_EVIDENCE\" ] && [ -f \"$0.evidence.$a\" ]; then cat \"$0.evidence.$a\" >> \"$SP_SIM_EVIDENCE\"; fi\ndone\nseen=0\nfor a in \"$@\"; do\n  if [ \"$seen\" = 1 ] && [ \"$a\" != \"--exact\" ]; then\n    if grep -qx \"$a\" \"$0.tests\"; then\n      case \"$a\" in\n        *failing_*) echo \"test $a ... FAILED\" ;;\n        *ignored_*) echo \"test $a ... ignored, not run\" ;;\n        *) echo \"test $a ... ok\" ;;\n      esac\n    fi\n  fi\n  if [ \"$a\" = \"--\" ]; then seen=1; fi\ndone\nif [ -f \"$0.exit\" ]; then exit \"$(cat \"$0.exit\")\"; fi\nexit 0\n";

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
            let gate = Gate {
                tree,
                cargo,
                _guard: guard,
            };
            gate.exists(&[]);
            // The gate evaluates a git work tree. The fake cargo's files, the tool outputs and everything the model
            // tests rewrite between runs are not part of the tree's digest.
            gate.tree
                .git_repo("/cargo\n/cargo.*\n/target/\n/tools/\n/models/\n/Cargo.lock\n");
            gate
        }

        /// The exact libtest paths the fake harness knows: any other filter matches no test.
        fn exists(&self, paths: &[&str]) {
            self.tree.write("cargo.tests", &paths.join("\n"));
        }

        /// What the test `name` reports as the campaigns it ran (lines of `SP_SIM_EVIDENCE`, when it runs).
        fn evidence(&self, name: &str, records: &str) {
            self.tree.write(&format!("cargo.evidence.{name}"), records);
        }

        /// The environment of each test run of the fake cargo: digest and replay variables as it saw them.
        fn env_log(&self) -> String {
            fs::read_to_string(self.tree.dir.join("cargo.env")).unwrap_or_default()
        }

        /// The source digest of the tree the gate evaluates.
        fn digest(&self) -> String {
            self.tree.digest()
        }

        fn run_raw(&self, args: &[&str]) -> (bool, String) {
            self.run_with_env(args, None)
        }

        /// A gate run with `SP_BUILD_DIGEST` set to `env_digest`, when given.
        fn run_with_env(&self, args: &[&str], env_digest: Option<&str>) -> (bool, String) {
            let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
            command
                .args(["obligations", "run"])
                .args(args)
                .arg("--root")
                .arg(&self.tree.dir)
                .env("CARGO", &self.cargo)
                .env(
                    "SP_REAL_CARGO",
                    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()),
                )
                // A developer's replay variables must not reach the evidence runs.
                .env("SP_SIM_SEED", "5")
                .env("SP_SIM_SUITE", "s1")
                .env("SP_SIM_CAMPAIGN", "0..1");
            match env_digest {
                Some(digest) => command.env("SP_BUILD_DIGEST", digest),
                None => command.env_remove("SP_BUILD_DIGEST"),
            };
            let out = command.output().expect("run xtask");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), text)
        }

        /// A gate run with a build digest.
        fn run(&self, args: &[&str]) -> (bool, String) {
            let digest = self.digest();
            let mut all = args.to_vec();
            all.extend(["--build-digest", &digest]);
            self.run_raw(&all)
        }

        fn result_file(&self, phase: u8) -> String {
            fs::read_to_string(
                self.tree
                    .dir
                    .join(format!("target/obligations-phase-{phase}.json")),
            )
            .expect("result file")
        }

        /// The test runs the fake cargo was asked for (without the `--list` calls before them).
        fn cargo_log(&self) -> String {
            fs::read_to_string(self.tree.dir.join("cargo.log"))
                .unwrap_or_default()
                .lines()
                .filter(|l| !l.contains("--list"))
                .map(|l| format!("{l}\n"))
                .collect()
        }

        /// The `--list` calls.
        fn list_log(&self) -> String {
            fs::read_to_string(self.tree.dir.join("cargo.log"))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains("--list"))
                .map(|l| format!("{l}\n"))
                .collect()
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
        gate.exists(&["first", "second"]);

        // Phase 0 does not need the phase 1 row; the cited tests ran through one cargo invocation per target.
        let (ok, text) = gate.run_raw(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(text.contains("2 cited tests passed"), "{text}");
        let log = gate.cargo_log();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(
            log.contains("test --locked --offline -p x --test t -- --exact first second"),
            "{log}"
        );
        let json = gate.result_file(0);
        assert!(
            json.contains(&format!("\"build_digest\": \"{}\"", gate.digest())),
            "{json}"
        );
        assert!(json.contains("\"row\": \"I-x-1\""), "{json}");
        assert!(json.contains("crates/x/tests/t.rs::first"), "{json}");
        assert!(json.contains("\"runner\": \"cargo\""), "{json}");
        assert!(json.contains("\"result\": \"pass\""), "{json}");
        assert!(!json.contains("I-x-2"), "{json}");

        // Phase 1 includes the uncited phase 1 row, so its gate fails and says so.
        assert_fails(gate.run(&["--phase", "1"]), "I-x-2 is uncited");
    }

    // obligation: I-oblig-8
    #[test]
    fn a_malformed_build_digest_fails_the_gate() {
        let gate = Gate::new("gate-digest-form", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::first"),
        )]);
        gate.tree.tests(&[("I-x-1", "first")]);
        gate.exists(&["first"]);
        // Only the source digest's form is accepted: 64 lowercase hex digits.
        for bad in [
            "d1",
            "abc123",
            &FOREIGN_DIGEST.to_uppercase(),
            &format!("{FOREIGN_DIGEST}0"),
            &FOREIGN_DIGEST[..63],
            &FOREIGN_DIGEST.replace('a', "g"),
        ] {
            let want = "the build digest must be the source digest: 64 lowercase hex digits";
            assert_fails(gate.run_raw(&["--phase", "0", "--build-digest", bad]), want);
            assert_fails(gate.run_with_env(&["--phase", "0"], Some(bad)), want);
        }
    }

    // obligation: I-digest-6
    #[test]
    fn the_gate_binds_its_result_to_the_digest_of_the_evaluated_tree() {
        let gate = Gate::new("gate-digest-bound", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::first"),
        )]);
        gate.tree.tests(&[("I-x-1", "first")]);
        gate.exists(&["first"]);
        let digest = gate.digest();
        let foreign = |text: &str| {
            text.contains(&format!(
                "is not the source digest of the evaluated tree, {digest}"
            ))
        };

        // Nothing typed: the gate computes the digest of its tree and records it.
        let (ok, text) = gate.run_raw(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(
            gate.result_file(0)
                .contains(&format!("\"build_digest\": \"{digest}\"")),
            "{}",
            gate.result_file(0)
        );
        // The digest of the tree, given by flag or by environment, is accepted.
        assert_passes(gate.run(&["--phase", "0"]));
        assert_passes(gate.run_with_env(&["--phase", "0"], Some(&digest)));
        // Any other digest, well formed or not, is refused naming the real one.
        let (ok, text) = gate.run_raw(&["--phase", "0", "--build-digest", FOREIGN_DIGEST]);
        assert!(!ok && foreign(&text), "{text}");
        let (ok, text) = gate.run_with_env(&["--phase", "0"], Some(FOREIGN_DIGEST));
        assert!(!ok && foreign(&text), "{text}");

        // Another tree has another digest: the result names it, and the first tree's digest is refused for it.
        gate.tree
            .write("docs/spec.md", &format!("{SPEC}One more line.\n"));
        let edited = gate.digest();
        assert_ne!(edited, digest);
        let (ok, text) = gate.run_raw(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(
            gate.result_file(0)
                .contains(&format!("\"build_digest\": \"{edited}\"")),
            "{}",
            gate.result_file(0)
        );
        let (ok, text) = gate.run_raw(&["--phase", "0", "--build-digest", &digest]);
        assert!(
            !ok && text.contains(&format!(
                "is not the source digest of the evaluated tree, {edited}"
            )),
            "{text}"
        );
    }

    // obligation: I-digest-6
    #[test]
    fn a_tree_that_changes_while_the_gate_runs_is_refused() {
        let gate = Gate::new("gate-digest-moving", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::first"),
        )]);
        gate.tree.tests(&[("I-x-1", "first")]);
        gate.exists(&["first"]);
        // A cargo that leaves a file in the tree whenever it lists or runs a test.
        gate.tree.write(
            "cargo",
            &FAKE_CARGO.replacen(
                "#!/bin/sh\n",
                "#!/bin/sh\nif [ \"$1\" != metadata ]; then echo x > \"${0%/*}/changed.txt\"; fi\n",
                1,
            ),
        );
        let (ok, text) = gate.run_raw(&["--phase", "0"]);
        assert!(
            !ok && text.contains("the source tree changed while the gate ran"),
            "{text}"
        );
        assert!(
            !gate
                .tree
                .dir
                .join("target/obligations-phase-0.json")
                .exists(),
            "no result is written for a tree that no longer exists"
        );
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
        gate.exists(&["runs"]);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("`zero_matches` is not in the compiled test list"),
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
        gate.exists(&["failing_one", "ignored_one"]);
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

    // obligation: I-oblig-13
    #[test]
    fn a_cfg_disabled_test_is_not_credited_for_a_same_named_test_in_another_module() {
        let gate = Gate::new("gate-same-name", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::a::same"),
        )]);
        gate.tree.write(
            "crates/x/tests/t.rs",
            "mod a {\n    // obligation: I-x-1\n    #[cfg(any())]\n    #[test]\n    fn same() {}\n}\nmod b {\n    #[test]\n    fn same() {}\n}\n",
        );
        // The real test is `b::same`; `a::same` is compiled out.
        gate.exists(&["b::same"]);
        assert_passes(gate.tree.check());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("`a::same` is not in the compiled test list"),
            "{text}"
        );
        // It was listed for, and never run.
        assert_eq!(gate.cargo_log(), "", "nothing was run");
        assert!(
            gate.list_log()
                .contains("test --locked --offline -p x --test t -- --list"),
            "{}",
            gate.list_log()
        );

        // Citing the module that really runs the test passes, by its exact path.
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::b::same"),
        )]);
        gate.tree.write(
            "crates/x/tests/t.rs",
            "mod a {\n    #[cfg(any())]\n    #[test]\n    fn same() {}\n}\nmod b {\n    // obligation: I-x-1\n    #[test]\n    fn same() {}\n}\n",
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
    }

    // obligation: I-oblig-13
    #[test]
    fn a_test_is_identified_by_the_modules_of_its_file_and_of_its_source() {
        let gate = Gate::new("gate-modules", "0.2, 0.7", 0);
        gate.tree.write("crates/x/src/lib.rs", "mod deps;\n");
        gate.tree.write(
            "crates/x/src/deps.rs",
            "mod tests {\n    const A: &str = \"}}\";\n    const B: char = '}';\n    const C: &str = r#\"}\"#;\n    // obligation: I-x-1\n    #[test]\n    fn unit() {}\n}\n",
        );
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            "crates/x/src/deps.rs::tests::unit",
        )]);
        gate.exists(&["deps::tests::unit"]);
        assert_passes(gate.tree.check());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(
            gate.cargo_log()
                .contains("-p x --lib -- --exact deps::tests::unit"),
            "{}",
            gate.cargo_log()
        );
    }

    // obligation: I-oblig-13
    #[test]
    fn a_package_with_a_lib_and_a_bin_runs_each_cited_file_in_its_own_target() {
        let gate = Gate::new("gate-lib-bin", "0.2, 0.7", 0);
        gate.tree.write(
            "crates/x/src/lib.rs",
            "// obligation: I-x-1\n#[test]\nfn from_lib() {}\n",
        );
        gate.tree.write(
            "crates/x/src/main.rs",
            "fn main() {}\n// obligation: I-x-1\n#[test]\nfn from_bin() {}\n",
        );
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            "crates/x/src/lib.rs::from_lib, crates/x/src/main.rs::from_bin",
        )]);
        gate.exists(&["from_lib", "from_bin"]);
        assert_passes(gate.tree.check());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        let log = gate.cargo_log();
        assert!(log.contains("-p x --lib -- --exact from_lib"), "{log}");
        assert!(log.contains("-p x --bin x -- --exact from_bin"), "{log}");
        assert!(!log.contains("--lib -- --exact from_bin"), "{log}");
    }

    // obligation: I-oblig-13
    #[test]
    fn a_module_file_below_an_inline_module_and_a_mod_rs_resolve_by_their_declarations() {
        let gate = Gate::new("gate-nested", "0.2, 0.7", 0);
        gate.tree.write(
            "crates/x/src/lib.rs",
            "mod outer {\n    mod inner;\n}\nmod dir;\n",
        );
        gate.tree.write(
            "crates/x/src/outer/inner.rs",
            "// obligation: I-x-1\n#[test]\nfn probe() {}\n",
        );
        gate.tree.write("crates/x/src/dir/mod.rs", "mod leaf;\n");
        gate.tree.write(
            "crates/x/src/dir/leaf.rs",
            "// obligation: I-x-1\n#[test]\nfn leafy() {}\n",
        );
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            "crates/x/src/dir/leaf.rs::leafy, crates/x/src/outer/inner.rs::probe",
        )]);
        gate.exists(&["outer::inner::probe", "dir::leaf::leafy"]);
        assert_passes(gate.tree.check());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        let log = gate.cargo_log();
        assert!(log.contains("dir::leaf::leafy"), "{log}");
        assert!(log.contains("outer::inner::probe"), "{log}");
    }

    // obligation: I-oblig-13
    #[test]
    fn a_non_zero_cargo_exit_fails_even_when_every_cited_line_says_ok() {
        let gate = Gate::new("gate-exit", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::first"),
        )]);
        gate.tree.tests(&[("I-x-1", "first")]);
        gate.exists(&["first"]);
        gate.tree.write("cargo.exit", "101");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(text.contains("cargo test exited with"), "{text}");
    }

    // obligation: I-oblig-13
    #[test]
    fn a_failing_sibling_explains_a_non_zero_exit_and_the_passing_test_still_passes() {
        let gate = Gate::new("gate-sibling", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::first, {T}::failing_one"),
        )]);
        gate.tree
            .tests(&[("I-x-1", "first"), ("I-x-1", "failing_one")]);
        gate.exists(&["first", "failing_one"]);
        gate.tree.write("cargo.exit", "101");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(text.contains("`failing_one` reported FAILED"), "{text}");
        assert!(!text.contains("cargo test exited with"), "{text}");
    }

    // obligation: I-oblig-9
    #[test]
    fn a_qualification_test_without_an_evidence_file_is_not_run() {
        let gate = Gate::new("gate-runner", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-2", "qualification", "0.2", &format!("{T}::drill"))]);
        gate.tree.tests(&[("I-x-2 kind=qualification", "drill")]);

        // The ledger itself is consistent: the qualification citation counts.
        assert_passes(gate.tree.check());

        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("I-x-2: crates/x/tests/t.rs::drill (qualification): not run"),
            "{text}"
        );
        assert!(text.contains("no evidence file"), "{text}");
        let json = gate.result_file(0);
        assert!(json.contains("\"result\": \"not run\""), "{json}");
        assert!(json.contains("\"runner\": \"evidence\""), "{json}");
        assert_eq!(
            gate.cargo_log(),
            "",
            "no cargo invocation for the evidence runner"
        );
    }

    /// The matrix `xtask/src/models.rs` pins (`REQUIRED`), restated: configuration, expectation.
    const MATRIX: [(&str, &str); 22] = [
        ("correct", "pass"),
        ("early_ack", "violates NoReleaseBeforeSync"),
        ("apply_before_sync", "violates ReleasedIsDurable"),
        (
            "tail_as_torn",
            "violates RecoveryNeverDropsAProvenDurableFrame",
        ),
        (
            "tail_as_torn_slot",
            "violates RecoveryNeverDropsAProvenDurableFrame",
        ),
        (
            "ignore_older_bad_slot",
            "violates RecoveryNeverDropsAProvenDurableFrame",
        ),
        (
            "serve_before_current_synced",
            "violates OnlyCurrentGenerationServed",
        ),
        ("root_not_synced", "violates OnlyCurrentGenerationServed"),
        (
            "recovery_ignores_truncate",
            "violates RecoveryNeverDropsAProvenDurableFrame",
        ),
        (
            "truncate_not_certified_before_append",
            "violates RecoveryNeverDropsAProvenDurableFrame",
        ),
        (
            "reach_release_after_live_sync",
            "reaches Unreachable_ReleaseAfterLiveSync",
        ),
        (
            "reach_release_after_recovery_proof",
            "reaches Unreachable_ReleaseAfterRecoveryProof",
        ),
        (
            "reach_replay_after_crash",
            "reaches Unreachable_ReplayAfterCrash",
        ),
        (
            "reach_recovery_truncates_tail",
            "reaches Unreachable_RecoveryTruncatesTail",
        ),
        ("reach_slot_reuse", "reaches Unreachable_SlotReuse"),
        (
            "reach_generation_switch_completes",
            "reaches Unreachable_GenerationSwitchCompletes",
        ),
        (
            "reach_recovery_on_new_generation",
            "reaches Unreachable_RecoveryOnNewGeneration",
        ),
        (
            "reach_refusal_after_damage",
            "reaches Unreachable_RefusalAfterDamage",
        ),
        (
            "reach_recovery_proof_after_failed_frontier_write",
            "reaches Unreachable_RecoveryProofAfterFailedFrontierWrite",
        ),
        (
            "reach_recovery_proof_after_failed_frontier_sync",
            "reaches Unreachable_RecoveryProofAfterFailedFrontierSync",
        ),
        (
            "reach_live_certify_then_damage",
            "reaches Unreachable_LiveCertifiedFrameDamagedIsCorrupt",
        ),
        (
            "reach_truncate_replaces_suffix",
            "reaches Unreachable_TruncateReplacesSuffix",
        ),
    ];
    const MUTANT_FLAGS: [(&str, &str); 9] = [
        ("early_ack", "EarlyAck"),
        ("apply_before_sync", "ApplyBeforeSync"),
        ("tail_as_torn", "TailAsTorn"),
        ("tail_as_torn_slot", "TailAsTorn"),
        ("ignore_older_bad_slot", "IgnoreOlderBadSlot"),
        ("serve_before_current_synced", "ServeBeforeCurrentSynced"),
        ("root_not_synced", "RootNotSynced"),
        ("recovery_ignores_truncate", "RecoveryIgnoresTruncate"),
        (
            "truncate_not_certified_before_append",
            "TruncateNotCertifiedBeforeAppend",
        ),
    ];
    const CORRECT_INVARIANTS: [&str; 9] = [
        "TypeOK",
        "NoReleaseBeforeSync",
        "RecoveryProofOnlyAfterPowerLoss",
        "NoReleaseBeforeApplyCut",
        "ReleasedIsDurable",
        "RecoveryNeverDropsAProvenDurableFrame",
        "ReceiptStable",
        "OnlyCurrentGenerationServed",
        "ScheduleExogenousOnly",
    ];

    /// The fake JDK's `java`: prints the output and exits with the status the test stored for the configuration.
    const FAKE_JAVA: &str = r##"#!/bin/sh
cfg=
while [ $# -gt 0 ]; do
  if [ "$1" = -config ]; then cfg=$(basename "$2" .cfg); fi
  if [ "$1" = -workers ]; then workers=$2; fi
  shift
done
echo "$cfg $workers" >> "$0.d/calls"
cat "$0.d/$cfg.out"
exit "$(cat "$0.d/$cfg.code")"
"##;

    const TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Propose line 1, col 1 to line 2, col 2 of module WalApplyAck>\n/\\ sched = <<[ev |-> \"propose\", batch |-> b1]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
    const PASSED: &str = "Model checking completed. No error has been found.\n3000000 states generated, 2000000 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n";

    fn violation(what: &str, name: &str, code: i32) -> (String, i32) {
        (format!("Error: {what} {name} is violated.\n{TRACE}"), code)
    }

    /// What the fake TLC prints for configuration `name` that expects `expect`, in test `mode`.
    fn tlc_output(name: &str, expect: &str, mode: &str) -> (String, i32) {
        let words: Vec<&str> = expect.split_whitespace().collect();
        match (mode, name, words.as_slice()) {
            ("mutant-passes", "apply_before_sync", _)
            | ("witness-passes", "reach_slot_reuse", _) => (PASSED.to_owned(), 0),
            ("correct-violates", "correct", _) => violation("Invariant", "NoReleaseBeforeSync", 12),
            ("zero-exit", "early_ack", ["violates", inv]) => violation("Invariant", inv, 0),
            ("no-trace", "ignore_older_bad_slot", ["violates", inv]) => {
                (format!("Error: Invariant {inv} is violated.\n"), 12)
            }
            ("tiny-correct", "correct", _) => {
                (PASSED.replace("2000000 distinct", "10 distinct"), 0)
            }
            ("error-after-pass", "correct", _) => (format!("{PASSED}Error: Out of memory.\n"), 0),
            (_, _, ["pass"]) => (PASSED.to_owned(), 0),
            (_, _, ["violates", inv]) => violation("Invariant", inv, 12),
            (_, _, ["reaches", prop]) => violation("Action property", prop, 13),
            _ => panic!("no output for {name}"),
        }
    }

    fn cfg_text(name: &str, expect: &str) -> String {
        let mut c = format!(
            "\\* expect: {expect}\nSPECIFICATION Spec\nCHECK_DEADLOCK FALSE\nCONSTANTS\n    Batches = {{b1, b2, b3}}\n    MaxIdx = 3\n    SegSize = 1\n    MaxCrashes = 2\n    MaxFails = 1\n    MaxDamage = 1\n    MaxTruncs = 1\n    MaxSwitches = 1\n    DamageFrames = TRUE\n    DamageSlots = TRUE\n    DamageRoots = TRUE\n"
        );
        let flag = MUTANT_FLAGS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, f)| *f);
        for m in [
            "EarlyAck",
            "ApplyBeforeSync",
            "TailAsTorn",
            "IgnoreOlderBadSlot",
            "ServeBeforeCurrentSynced",
            "RootNotSynced",
            "RecoveryIgnoresTruncate",
            "TruncateNotCertifiedBeforeAppend",
        ] {
            c.push_str(&format!(
                "    {m} = {}\n",
                if flag == Some(m) { "TRUE" } else { "FALSE" }
            ));
        }
        c.push_str(&format!(
            "    Record = {}\n    Zero = Zero\n    Bad = Bad\n",
            if flag.is_some() || name == "reach_live_certify_then_damage" {
                "TRUE"
            } else {
                "FALSE"
            }
        ));
        let words: Vec<&str> = expect.split_whitespace().collect();
        match words.as_slice() {
            ["pass"] => {
                c.push_str("INVARIANTS\n");
                for inv in CORRECT_INVARIANTS {
                    c.push_str(&format!("    {inv}\n"));
                }
            }
            ["violates", inv] => c.push_str(&format!("INVARIANTS\n    {inv}\n")),
            ["reaches", prop] => c.push_str(&format!("PROPERTY\n    {prop}\n")),
            _ => panic!("expectation {expect}"),
        }
        c
    }

    impl Gate {
        /// The model fixture: the pinned matrix of configurations, a specification defining every name they use and
        /// citing three invariants, the support document with the pins and a fake JDK and jar.
        fn model_fixture(&self) {
            let t = &self.tree;
            t.ledger(&[
                row(
                    "I-x-1",
                    "model",
                    "0.2",
                    "models/wal/WalApplyAck.tla::NoReleaseBeforeSync",
                ),
                row(
                    "I-x-2",
                    "model",
                    "0.2",
                    "models/wal/WalApplyAck.tla::OnlyCurrentGenerationServed",
                ),
                row(
                    "I-x-3",
                    "model",
                    "0.2",
                    "models/wal/WalApplyAck.tla::ScheduleExogenousOnly",
                ),
                row(
                    "I-x-4",
                    "model",
                    "0.2",
                    "models/wal/WalApplyAck.tla::Unreachable_SlotReuse",
                ),
            ]);
            let mut spec = String::from(
                "\\* obligation: I-x-1\nNoReleaseBeforeSync == TRUE\n\\* obligation: I-x-2\nOnlyCurrentGenerationServed == TRUE\n\\* obligation: I-x-3\nScheduleExogenousOnly == TRUE\n",
            );
            for inv in CORRECT_INVARIANTS {
                if ![
                    "NoReleaseBeforeSync",
                    "OnlyCurrentGenerationServed",
                    "ScheduleExogenousOnly",
                ]
                .contains(&inv)
                {
                    spec.push_str(&format!("{inv} == TRUE\n"));
                }
            }
            for (_, expect) in MATRIX {
                if let Some(prop) = expect.strip_prefix("reaches ") {
                    let cite = if prop == "Unreachable_SlotReuse" {
                        "\\* obligation: I-x-4\n"
                    } else {
                        ""
                    };
                    spec.push_str(cite);
                    spec.push_str(&format!("{prop} == TRUE\n"));
                }
            }
            t.write("models/wal/WalApplyAck.tla", &spec);
            for (name, expect) in MATRIX {
                t.write(&format!("models/wal/{name}.cfg"), &cfg_text(name, expect));
            }
            t.write(
                "docs/support/rust-toolchain.md",
                "| Tool | Version | Source | sha256 |\n|---|---|---|---|\n| Java runtime (Eclipse Temurin JDK, for TLA+) | 21.0.13.1+2 | `https://example/jdk` | `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e` |\n| TLA+ tools jar | v1.7.4 | `https://example/jar` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |\n",
            );
            t.write("tools/tla2tools.jar", "abc");
            t.write("tools/jdk/release", "JAVA_VERSION=\"21.0.13.1\"\n");
            t.write("tools/jdk/bin/java", FAKE_JAVA);
            fs::set_permissions(
                t.dir.join("tools/jdk/bin/java"),
                fs::Permissions::from_mode(0o755),
            )
            .expect("chmod fake java");
        }

        /// `xtask models <args>` on the fixture with the fake tools, whose TLC behaves as `mode` says.
        fn models(&self, mode: &str, args: &[&str]) -> (bool, String) {
            self.models_with(mode, args, None)
        }

        /// `models` with `SP_BUILD_DIGEST` set to `env_digest`, when given.
        fn models_with(
            &self,
            mode: &str,
            args: &[&str],
            env_digest: Option<&str>,
        ) -> (bool, String) {
            for (name, expect) in MATRIX {
                let (out, code) = tlc_output(name, expect, mode);
                self.tree
                    .write(&format!("tools/jdk/bin/java.d/{name}.out"), &out);
                self.tree.write(
                    &format!("tools/jdk/bin/java.d/{name}.code"),
                    &code.to_string(),
                );
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
            command
                .arg("models")
                .args(args)
                .arg("--root")
                .arg(&self.tree.dir)
                .env("SP_TLA_JAVA", self.tree.dir.join("tools/jdk/bin/java"))
                .env("SP_TLA2TOOLS", self.tree.dir.join("tools/tla2tools.jar"));
            match env_digest {
                Some(digest) => command.env("SP_BUILD_DIGEST", digest),
                None => command.env_remove("SP_BUILD_DIGEST"),
            };
            let out = command.output().expect("run xtask");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), text)
        }

        /// A complete, successful `models check` bound to `digest`: the required schedules are exported from the
        /// counterexamples first (a check without them fails).
        fn model_check(&self, digest: &str) {
            let (ok, text) = self.models("ok", &["check", "--build-digest", digest]);
            assert!(!ok && text.contains("the required schedule"), "{text}");
            for name in [
                "early_ack",
                "tail_as_torn",
                "reach_live_certify_then_damage",
                "recovery_ignores_truncate",
                "truncate_not_certified_before_append",
            ] {
                let (ok, text) = self.models("ok", &["export", name]);
                assert!(ok, "{text}");
            }
            let (ok, text) = self.models("ok", &["check", "--build-digest", digest]);
            assert!(ok, "{text}");
        }
    }

    // obligation: I-model-10
    #[test]
    fn a_recorded_tlc_run_is_the_model_evidence_of_each_cited_invariant() {
        let gate = Gate::new("gate-model", "0.2, 0.7", 0);
        gate.model_fixture();
        assert_passes(gate.tree.check());
        gate.model_check(&gate.digest());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(text.contains("4 cited tests passed"), "{text}");
        let json = gate.result_file(0);
        assert!(json.contains("\"runner\": \"tlc\""), "{json}");
        assert_eq!(
            gate.cargo_log(),
            "",
            "no cargo invocation for model evidence"
        );
    }

    // obligation: I-model-10
    #[test]
    fn a_model_result_that_is_missing_partial_stale_unbound_or_unmet_is_no_evidence() {
        let gate = Gate::new("gate-model-neg", "0.2, 0.7", 0);
        gate.model_fixture();
        let refused = |gate: &Gate, why: &str| {
            let (ok, text) = gate.run(&["--phase", "0"]);
            assert!(!ok, "{why}: {text}");
            assert!(text.contains(why), "expected `{why}` in {text}");
        };
        refused(&gate, "no model result");

        gate.model_check(&gate.digest());
        let (ok, text) = gate.models(
            "ok",
            &[
                "check",
                "--only",
                "early_ack",
                "--build-digest",
                &gate.digest(),
            ],
        );
        assert!(ok, "{text}");
        refused(&gate, "partial run");

        // The record `models check` left is bound to the digest of the tree; a record edited to carry no digest or
        // another one is no evidence.
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(ok, "{text}");
        let record_path = gate.tree.dir.join("target/models/result.json");
        let record = fs::read_to_string(&record_path).expect("record");
        let bound = format!("\"build_digest\": \"{}\"", gate.digest());
        assert!(record.contains(&bound), "{record}");
        fs::write(
            &record_path,
            record.replace(&bound, "\"build_digest\": \"\""),
        )
        .expect("tamper");
        refused(&gate, "not bound to a build digest");
        let other = "f".repeat(64);
        fs::write(
            &record_path,
            record.replace(&bound, &format!("\"build_digest\": \"{other}\"")),
        )
        .expect("tamper");
        refused(&gate, "bound to build digest");

        let (ok, text) = gate.models("ok", &["check", "--build-digest", &gate.digest()]);
        assert!(ok, "{text}");
        let spec =
            fs::read_to_string(gate.tree.dir.join("models/wal/WalApplyAck.tla")).expect("spec");
        gate.tree
            .write("models/wal/WalApplyAck.tla", &format!("{spec}\\* edited\n"));
        refused(&gate, "WalApplyAck.tla changed since the model run");
        gate.tree.write("models/wal/WalApplyAck.tla", &spec);

        // A required configuration deleted after the run: the gate cannot read it any more.
        let cfg = fs::read_to_string(gate.tree.dir.join("models/wal/apply_before_sync.cfg"))
            .expect("cfg");
        fs::remove_file(gate.tree.dir.join("models/wal/apply_before_sync.cfg")).expect("remove");
        refused(&gate, "apply_before_sync.cfg");
        gate.tree.write("models/wal/apply_before_sync.cfg", &cfg);

        let (ok, text) = gate.models(
            "mutant-passes",
            &["check", "--build-digest", &gate.digest()],
        );
        assert!(
            !ok,
            "a mutant that shows no violation fails the check: {text}"
        );
        refused(
            &gate,
            "apply_before_sync: expected violates ReleasedIsDurable, TLC reported no violation",
        );

        // `correct` no longer checks `ScheduleExogenousOnly` (not a pinned invariant): the record is complete and
        // true, but it is no evidence for that invariant; the others are still credited.
        let cfg = fs::read_to_string(gate.tree.dir.join("models/wal/correct.cfg")).expect("cfg");
        gate.tree.write(
            "models/wal/correct.cfg",
            &cfg.replace("    ScheduleExogenousOnly\n", ""),
        );
        let (ok, text) = gate.models("ok", &["check", "--build-digest", &gate.digest()]);
        assert!(ok, "{text}");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains(
                "the `correct` configuration does not check invariant ScheduleExogenousOnly"
            ),
            "{text}"
        );
        assert!(
            !text.contains("I-x-1: models/wal/WalApplyAck.tla::NoReleaseBeforeSync"),
            "{text}"
        );
    }

    // obligation: I-digest-8
    #[test]
    fn models_check_takes_the_digest_of_its_tree_and_refuses_another() {
        let gate = Gate::new("models-digest", "0.2, 0.7", 0);
        gate.model_fixture();
        let digest = gate.digest();
        let foreign = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let refusal = format!("is not the source digest of the evaluated tree, {digest}");
        for bad in [foreign, &digest.to_uppercase(), "d1"] {
            let (ok, text) = gate.models("ok", &["check", "--build-digest", bad]);
            assert!(
                !ok && (text.contains(&refusal) || text.contains("64 lowercase hex")),
                "{text}"
            );
            let (ok, text) = gate.models_with("ok", &["check"], Some(bad));
            assert!(
                !ok && (text.contains(&refusal) || text.contains("64 lowercase hex")),
                "{text}"
            );
        }
        let (_, text) = gate.models("ok", &["check", "--build-digest", foreign]);
        assert!(text.contains(&refusal), "{text}");
        let (_, text) = gate.models_with("ok", &["check"], Some(foreign));
        assert!(text.contains(&refusal), "{text}");
        gate.model_check(&digest);
        let record =
            fs::read_to_string(gate.tree.dir.join("target/models/result.json")).expect("record");
        assert!(
            record.contains(&format!("\"build_digest\": \"{digest}\"")),
            "{record}"
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        // a record is written for a digest nobody typed
        let _ = fs::remove_file(gate.tree.dir.join("target/models/result.json"));
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(ok, "{text}");
        assert!(
            fs::read_to_string(gate.tree.dir.join("target/models/result.json"))
                .expect("record")
                .contains(&format!("\"build_digest\": \"{digest}\""))
        );
    }

    // obligation: I-model-7
    #[test]
    fn models_check_fails_when_a_mutant_a_witness_or_correct_is_not_what_it_must_be() {
        let gate = Gate::new("models-check", "0.2, 0.7", 0);
        gate.model_fixture();
        gate.model_check(&gate.digest());
        let record =
            fs::read_to_string(gate.tree.dir.join("target/models/result.json")).expect("record");
        for field in [
            "\"complete\": true",
            "\"distinct_states\": 2000000",
            "\"exit_code\": 13",
            "\"millis\"",
            "\"spec_sha256\"",
            "\"tla2tools_sha256\": \"ba7816bf",
            "\"schedule\": \"current\"",
        ] {
            assert!(record.contains(field), "{field} missing from {record}");
        }
        assert!(
            gate.tree
                .dir
                .join("target/models/early_ack.out.txt")
                .is_file()
        );
        assert!(
            gate.tree
                .dir
                .join("target/models/correct.out.txt")
                .is_file(),
            "every run leaves its output, the gate derives the verdict from it"
        );

        for (mode, expected) in [
            (
                "mutant-passes",
                "apply_before_sync: expected violates ReleasedIsDurable, TLC reported no violation",
            ),
            (
                "correct-violates",
                "correct: expected pass, TLC reported a violation of NoReleaseBeforeSync",
            ),
            (
                "witness-passes",
                "reach_slot_reuse: expected reaches Unreachable_SlotReuse, TLC reported no violation",
            ),
            (
                "zero-exit",
                "early_ack: TLC exited with Some(0) after reporting a violation",
            ),
            (
                "no-trace",
                "ignore_older_bad_slot: the counterexample has no step",
            ),
            (
                "tiny-correct",
                "correct: `correct` searched 10 distinct states",
            ),
            (
                "error-after-pass",
                "correct: expected pass, TLC reported Error: Out of memory.",
            ),
        ] {
            let (ok, text) = gate.models(mode, &["check"]);
            assert!(!ok, "{mode}: {text}");
            assert!(
                text.contains(expected),
                "{mode}: expected `{expected}` in {text}"
            );
        }

        let (ok, text) = gate.models("ok", &["check", "--only", "nothing"]);
        assert!(!ok && text.contains("no configuration nothing"), "{text}");
    }

    // obligation: I-model-7
    #[test]
    fn models_check_refuses_a_missing_extra_or_reshaped_configuration_and_a_missing_schedule() {
        let gate = Gate::new("models-matrix", "0.2, 0.7", 0);
        gate.model_fixture();
        gate.model_check(&gate.digest());
        let (ok, _) = gate.models("ok", &["check", "--mutants"]);
        assert!(ok);

        // A required schedule removed: the check names it.
        let schedule = fs::read_to_string(gate.tree.dir.join("models/schedules/early_ack.json"))
            .expect("schedule");
        fs::remove_file(gate.tree.dir.join("models/schedules/early_ack.json")).expect("remove");
        let (ok, text) = gate.models("ok", &["check", "--only", "early_ack"]);
        assert!(!ok && text.contains("the required schedule"), "{text}");
        gate.tree
            .write("models/schedules/early_ack.json", &schedule);

        // A required configuration removed (the apply-before-sync mutant, which has no schedule to miss).
        let path = gate.tree.dir.join("models/wal/apply_before_sync.cfg");
        let cfg = fs::read_to_string(&path).expect("cfg");
        fs::remove_file(&path).expect("remove");
        for args in [&["check"][..], &["check", "--mutants"]] {
            let (ok, text) = gate.models("ok", args);
            assert!(
                !ok && text
                    .contains("required configuration models/wal/apply_before_sync.cfg is missing"),
                "{text}"
            );
        }
        gate.tree.write("models/wal/apply_before_sync.cfg", &cfg);

        // An extra configuration, one that expects something else, and a graph directive of its own.
        gate.tree.write(
            "models/wal/extra.cfg",
            &cfg_text("early_ack", "violates NoReleaseBeforeSync"),
        );
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(
            !ok && text.contains("extra.cfg is not in the matrix"),
            "{text}"
        );
        fs::remove_file(gate.tree.dir.join("models/wal/extra.cfg")).expect("remove");

        gate.tree.write(
            "models/wal/early_ack.cfg",
            &cfg_text("early_ack", "violates ReceiptStable"),
        );
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(!ok, "{text}");
        gate.tree.write(
            "models/wal/early_ack.cfg",
            &cfg_text("early_ack", "violates NoReleaseBeforeSync"),
        );

        let correct =
            fs::read_to_string(gate.tree.dir.join("models/wal/correct.cfg")).expect("cfg");
        gate.tree.write(
            "models/wal/correct.cfg",
            &format!("{correct}CONSTRAINT Quiescent\n"),
        );
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(
            !ok && text.contains("directive `CONSTRAINT Quiescent` is not allowed"),
            "{text}"
        );
        gate.tree.write(
            "models/wal/correct.cfg",
            &correct.replace("MaxIdx = 3", "MaxIdx = 2"),
        );
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(!ok && text.contains("MaxIdx must be at least 3"), "{text}");
    }

    // obligation: I-model-9
    #[test]
    fn models_check_refuses_a_jar_whose_sha256_is_not_the_pinned_one() {
        let gate = Gate::new("models-jar", "0.2, 0.7", 0);
        gate.model_fixture();
        gate.tree.write("tools/tla2tools.jar", "not the pinned jar");
        let (ok, text) = gate.models("ok", &["check"]);
        assert!(!ok, "{text}");
        assert!(text.contains("pins ba7816bf"), "{text}");
        assert!(
            !gate.tree.dir.join("target/models/result.json").exists(),
            "nothing ran"
        );
    }

    // obligation: I-model-8
    #[test]
    fn models_export_turns_the_trace_of_a_violating_run_into_a_schedule() {
        let gate = Gate::new("models-export", "0.2, 0.7", 0);
        gate.model_fixture();
        let (ok, text) = gate.models("ok", &["export", "early_ack"]);
        assert!(
            !ok && text.contains("run `cargo xtask models check --only early_ack` first"),
            "{text}"
        );
        // The check fails (the required schedule is not there yet) but leaves the counterexample to export.
        let (ok, text) = gate.models("ok", &["check", "--only", "early_ack"]);
        assert!(!ok && text.contains("the required schedule"), "{text}");
        let out = gate.tree.dir.join("out/early_ack.json");
        let (ok, text) = gate.models(
            "ok",
            &[
                "export",
                "early_ack",
                "--out",
                out.to_str().expect("utf-8 path"),
            ],
        );
        assert!(ok, "{text}");
        let json = fs::read_to_string(&out).expect("schedule");
        for part in [
            "\"version\": 1",
            "\"violates\": \"NoReleaseBeforeSync\"",
            "{\"ev\": \"propose\", \"batch\": \"b1\"}",
            "\"constants\": {\"Batches\": [\"b1\", \"b2\", \"b3\"], \"MaxIdx\": 3, \"SegSize\": 1}",
        ] {
            assert!(json.contains(part), "{part} missing from {json}");
        }
        let (ok, text) = gate.models("ok", &["export", "correct"]);
        assert!(!ok && text.contains("nothing to export"), "correct: {text}");
    }

    // obligation: I-model-10
    #[test]
    fn the_gate_rederives_each_verdict_from_the_recorded_output_not_from_a_flag() {
        let gate = Gate::new("gate-rederive", "0.2, 0.7", 0);
        gate.model_fixture();
        gate.model_check(&gate.digest());
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");

        // A mutant whose TLC run showed no violation; the record then says `ok: false`. Flip every flag to true.
        let (ok, text) = gate.models(
            "mutant-passes",
            &["check", "--build-digest", &gate.digest()],
        );
        assert!(!ok, "{text}");
        let path = gate.tree.dir.join("target/models/result.json");
        let record = fs::read_to_string(&path).expect("record");
        assert!(record.contains("\"ok\": false"), "{record}");
        fs::write(&path, record.replace("\"ok\": false", "\"ok\": true")).expect("tamper");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "a flipped flag is no evidence: {text}");
        assert!(
            text.contains(
                "apply_before_sync: expected violates ReleasedIsDurable, TLC reported no violation"
            ),
            "the gate re-derives the verdict: {text}"
        );

        // An output file that is not the one the record names.
        let (ok, text) = gate.models("ok", &["check", "--build-digest", &gate.digest()]);
        assert!(ok, "{text}");
        let out = gate
            .tree
            .dir
            .join("target/models/apply_before_sync.out.txt");
        let kept = fs::read_to_string(&out).expect("output");
        fs::write(&out, format!("{kept}\n")).expect("tamper");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(
            !ok && text.contains("apply_before_sync.out.txt changed since the model run"),
            "{text}"
        );
        fs::write(&out, kept).expect("restore");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
    }

    // obligation: I-model-7
    #[test]
    fn counterexample_runs_use_one_worker_whatever_workers_says() {
        let gate = Gate::new("models-workers", "0.2, 0.7", 0);
        gate.model_fixture();
        gate.model_check(&gate.digest());
        let calls = gate.tree.dir.join("tools/jdk/bin/java.d/calls");
        for workers in ["1", "14"] {
            let _ = fs::remove_file(&calls);
            let (ok, text) = gate.models(
                "ok",
                &[
                    "check",
                    "--workers",
                    workers,
                    "--build-digest",
                    &gate.digest(),
                ],
            );
            assert!(
                ok,
                "--workers {workers}: the committed schedules stay current: {text}"
            );
            let log = fs::read_to_string(&calls).expect("calls");
            assert_eq!(log.lines().count(), MATRIX.len(), "{log}");
            for line in log.lines() {
                let (config, used) = line.split_once(' ').expect("config and workers");
                let want = if config == "correct" { workers } else { "1" };
                assert_eq!(used, want, "{config} with --workers {workers}: {log}");
            }
        }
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
            ("I-x-1 kind=sim suite=s1", "a_sim"),
            ("I-x-1 kind=process-kill suite=s2", "a_kill"),
            ("I-x-1", "a_plain"),
        ]);
        gate.exists(&["a_sim", "a_kill", "a_plain"]);
        gate.evidence(
            "a_sim",
            &format!("suite=s1 runs=3 seeds=0..3 digest={}\n", gate.digest()),
        );
        gate.evidence(
            "a_kill",
            &format!("kill=1 point=renamed digest={}\n", gate.digest()),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert!(text.contains("3 cited tests passed"), "{text}");
    }

    // obligation: I-sim-11
    #[test]
    fn the_gate_exports_the_digest_and_keeps_replay_variables_out_of_the_evidence_runs() {
        let gate = Gate::new("gate-env", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::a_plain"),
        )]);
        gate.tree.tests(&[("I-x-1", "a_plain")]);
        gate.exists(&["a_plain"]);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
        assert_eq!(
            gate.env_log(),
            format!(
                "digest={} seed=unset suite=unset campaign=unset\n",
                gate.digest()
            ),
            "the child sees the resolved digest and no SP_SIM_SEED, SP_SIM_SUITE or SP_SIM_CAMPAIGN"
        );
    }

    // obligation: I-sim-11
    #[test]
    fn a_sim_test_is_credited_only_when_it_ran_its_registered_suite_over_the_budget_under_the_digest()
     {
        let gate = Gate::new("gate-evidence", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::a_sim"))]);
        gate.tree.tests(&[("I-x-1 kind=sim suite=s1", "a_sim")]);
        gate.exists(&["a_sim"]);
        let record = |suite: &str, runs: u64, digest: &str| {
            format!("suite={suite} runs={runs} seeds=0..{runs} digest={digest}\n")
        };

        // The test passed but nothing recorded that its suite ran.
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(text.contains("recorded no campaign of suite s1"), "{text}");
        // A campaign of another suite does not stand in for it.
        gate.evidence("a_sim", &record("s2", 3, &gate.digest()));
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(text.contains("recorded no campaign of suite s1"), "{text}");
        // A campaign below the suite's budget (3 seeds) proves nothing, an empty one least of all.
        for runs in [0, 2] {
            gate.evidence("a_sim", &record("s1", runs, &gate.digest()));
            let (ok, text) = gate.run(&["--phase", "0"]);
            assert!(!ok, "{text}");
            assert!(
                text.contains(&format!(
                    "ran {runs} seeds of suite s1, below the suite's budget of 3 seeds"
                )),
                "{text}"
            );
        }
        // A campaign bound to another build, or to none, is not evidence of this one.
        for digest in ["unbound", "feedface"] {
            gate.evidence("a_sim", &record("s1", 3, digest));
            let (ok, text) = gate.run(&["--phase", "0"]);
            assert!(!ok, "{text}");
            assert!(
                text.contains(&format!(
                    "is bound to build digest {digest}, not {}",
                    gate.digest()
                )),
                "{text}"
            );
        }
        // The registered suite ran its whole budget under this build; more is fine.
        gate.evidence("a_sim", &record("s1", 5, &gate.digest()));
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
    }

    // obligation: I-sim-11
    #[test]
    fn a_sim_test_is_credited_for_its_own_run_never_for_a_sibling_in_the_same_target() {
        let gate = Gate::new("gate-own-run", "0.2, 0.7", 0);
        gate.tree.ledger(&[row(
            "I-x-1",
            "sim",
            "0.2",
            &format!("{T}::a_sim, {T}::b_sim"),
        )]);
        gate.tree.tests(&[
            ("I-x-1 kind=sim suite=s1", "a_sim"),
            ("I-x-1 kind=sim suite=s1", "b_sim"),
        ]);
        gate.exists(&["a_sim", "b_sim"]);
        // Only a_sim ran the suite; b_sim passed without running anything.
        gate.evidence(
            "a_sim",
            &format!("suite=s1 runs=3 seeds=0..3 digest={}\n", gate.digest()),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "{text}");
        assert!(
            text.contains("`b_sim` passed but recorded no campaign of suite s1"),
            "{text}"
        );
        assert!(!text.contains("`a_sim` passed but"), "{text}");
        // Each sim test has its own cargo invocation (its own evidence file).
        let log = gate.cargo_log();
        assert!(
            log.lines()
                .all(|l| !(l.contains("a_sim") && l.contains("b_sim"))),
            "{log}"
        );

        gate.evidence(
            "b_sim",
            &format!("suite=s1 runs=3 seeds=0..3 digest={}\n", gate.digest()),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "{text}");
    }

    // obligation: I-sim-11
    #[test]
    fn a_sim_suite_needs_a_positive_seed_budget_and_a_process_kill_suite_needs_none() {
        let gate = Gate::new("gate-budget-column", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::a_sim"))]);
        gate.tree.tests(&[("I-x-1 kind=sim suite=s1", "a_sim")]);
        for bad in [
            "| s1 | sim | x |\n",
            "| s1 | sim | x | 0 |\n",
            "| s1 | sim | x | many |\n",
            "| s1 | sim | x | — |\n",
        ] {
            gate.tree.suites(bad);
            assert_fails(
                gate.tree.check(),
                "a sim suite names a positive seed budget",
            );
        }
        gate.tree
            .suites("| s1 | sim | x | 3 |\n| s2 | process-kill | x | — |\n");
        assert_passes(gate.tree.check());
    }

    // obligation: I-oblig-15
    #[test]
    fn a_campaign_budget_is_a_positive_number_not_below_the_seeds_and_only_for_a_sim_suite() {
        let gate = Gate::new("gate-campaign-column", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-1", "sim", "0.2", &format!("{T}::a_sim"))]);
        gate.tree.tests(&[("I-x-1 kind=sim suite=s1", "a_sim")]);
        for (bad, needle) in [
            ("| s1 | sim | x | 3 | 2 |\n", "is below its seeds"),
            (
                "| s1 | sim | x | 3 | 0 |\n",
                "the `campaign` column of a sim suite",
            ),
            (
                "| s1 | sim | x | 3 | many |\n",
                "the `campaign` column of a sim suite",
            ),
            (
                "| s1 | sim | x | 3 | 5 |\n| s2 | process-kill | x | — | 5 |\n",
                "the `campaign` column of a sim suite",
            ),
        ] {
            gate.tree.suites(bad);
            assert_fails(gate.tree.check(), needle);
        }
        for good in [
            "| s1 | sim | x | 3 | 3 |\n| s2 | process-kill | x | — | — |\n",
            "| s1 | sim | x | 3 | 400000000 |\n| s2 | process-kill | x | — |\n",
            "| s1 | sim | x | 3 |\n",
        ] {
            gate.tree.suites(good);
            assert_passes(gate.tree.check());
        }
    }

    #[test]
    fn pkg2_attributes_with_trailing_comments_still_bind_citations() {
        let tree = Tree::new("attr-trailing-comment", "0.2, 0.7", 0);
        tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::single_line, {T}::multi_line"),
        )]);
        tree.write(
            T,
            concat!(
                "// obligation: I-x-1\n",
                "#[test] // trailing comment on #[test]\n",
                "fn single_line() {}\n\n",
                "// obligation: I-x-1\n",
                "#[cfg_attr(\n",
                "    unix,\n",
                "    allow(dead_code)\n",
                ")] // trailing comment after multiline attr\n",
                "#[test]\n",
                "fn multi_line() {}\n",
            ),
        );
        assert_passes(tree.check());
    }

    #[test]
    fn pkg2_unreadable_citation_file_is_an_error() {
        let tree = Tree::new("unreadable-file", "0.2, 0.7", 0);
        tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::cited"),
        )]);
        tree.tests(&[("I-x-1", "cited")]);
        // Non-UTF-8 source file inside crates/ cannot be silently skipped.
        let bad = tree.dir.join("crates/x/src/bad_utf8.rs");
        fs::write(&bad, [0xffu8, 0xfe, 0x00]).expect("write invalid utf8");
        assert_fails(tree.check(), "cannot read crates/x/src/bad_utf8.rs");
    }

    #[test]
    fn pkg2_process_kill_requires_kill_evidence_under_build_digest() {
        let gate = Gate::new("gate-kill-evidence", "0.2, 0.7", 0);
        gate.tree
            .ledger(&[row("I-x-1", "process-kill", "0.2", &format!("{T}::a_kill"))]);
        gate.tree
            .tests(&[("I-x-1 kind=process-kill suite=s2", "a_kill")]);
        gate.exists(&["a_kill"]);

        // Passing without any SIGKILL recorded by KillHarness must fail.
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "process-kill without kill evidence must fail: {text}");
        assert!(
            text.contains("KillHarness") || text.contains("kill"),
            "{text}"
        );

        // Wrong digest must fail.
        gate.evidence(
            "a_kill",
            &format!("kill=1 point=renamed digest={FOREIGN_DIGEST}\n"),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "process-kill with wrong digest must fail: {text}");

        // Zero kills with matching digest must fail.
        gate.evidence(
            "a_kill",
            &format!("kill=0 point=renamed digest={}\n", gate.digest()),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "process-kill with 0 kills must fail: {text}");

        // Matching digest passes.
        gate.evidence(
            "a_kill",
            &format!("kill=1 point=renamed digest={}\n", gate.digest()),
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(
            ok,
            "process-kill with matching kill evidence must pass: {text}"
        );
    }

    #[test]
    fn pkg2_models_judge_verifies_tool_pins_and_optional_schedules() {
        let gate = Gate::new("gate-models-pins", "0.2, 0.7", 0);
        gate.model_fixture();
        let digest = gate.digest();
        gate.model_check(&digest);
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(ok, "baseline must pass: {text}");

        // Tampered tla2tools_sha256 in result.json must be rejected by models::judge.
        let result_path = gate.tree.dir.join("target/models/result.json");
        let original = fs::read_to_string(&result_path).expect("result.json");
        let bad_jar = original.replace(
            "\"tla2tools_sha256\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"",
            "\"tla2tools_sha256\": \"0000000000000000000000000000000000000000000000000000000000000000\"",
        );
        assert_ne!(bad_jar, original);
        fs::write(&result_path, &bad_jar).expect("write bad jar");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "wrong tla2tools_sha256 must fail judge: {text}");
        assert!(text.contains("tla2tools"), "{text}");

        // Tampered java_version in result.json must be rejected by models::judge.
        let bad_java = original.replace(
            "\"java_version\": \"21.0.13.1\"",
            "\"java_version\": \"17.0.0\"",
        );
        assert_ne!(bad_java, original);
        fs::write(&result_path, &bad_java).expect("write bad java");
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "wrong java_version must fail judge: {text}");
        assert!(text.contains("Java"), "{text}");

        // Restore result.json, then add a stale OPTIONAL schedule (apply_before_sync.json is not in REQUIRED_SCHEDULES).
        fs::write(&result_path, &original).expect("restore");
        gate.tree.write(
            "models/schedules/apply_before_sync.json",
            "{\"stale\": true}\n",
        );
        let (ok, text) = gate.run(&["--phase", "0"]);
        assert!(!ok, "stale optional schedule must fail judge: {text}");
        assert!(
            text.contains("apply_before_sync.json"),
            "expected error naming apply_before_sync.json: {text}"
        );
    }

    #[test]
    fn pkg2_review_attribute_parser_handles_escaped_char_raw_bytes_and_block_comments() {
        let tree = Tree::new("attr-edge-cases", "0.2, 0.7", 0);
        tree.ledger(&[row(
            "I-x-1",
            "production test",
            "0.2",
            &format!("{T}::escaped_char, {T}::raw_byte_str, {T}::block_comment_between, {T}::nested_block_comment"),
        )]);
        tree.write(
            T,
            concat!(
                "// obligation: I-x-1\n",
                "#[my_attr('\\'',']')]\n",
                "#[test]\n",
                "fn escaped_char() {}\n\n",
                "// obligation: I-x-1\n",
                "#[my_attr(br#\"\\\"#, \"]\", cr#\"\\\"#, \"]\")]\n",
                "#[test]\n",
                "fn raw_byte_str() {}\n\n",
                "// obligation: I-x-1\n",
                "/* multiline block comment\n",
                "   sitting between citation and test */\n",
                "#[test]\n",
                "fn block_comment_between() {}\n\n",
                "// obligation: I-x-1\n",
                "#[allow(dead_code)] /* outer /* inner */\n",
                "   still comment */ #[test]\n",
                "fn nested_block_comment() {}\n",
            ),
        );
        assert_passes(tree.check());
    }
}
