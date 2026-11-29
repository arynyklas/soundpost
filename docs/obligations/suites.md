<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Evidence suites

A test cited as `sim` or `process-kill` evidence must belong to a suite registered here, and cite it: `// obligation: <ID> kind=sim suite=<name>`. A `sim` suite is a group of tests run by the deterministic simulator (`sp-sim`, task 0.8) so that its seed budget and crash points are covered by the simulator's campaign; a `process-kill` suite is a group of tests driven through the `CrashPoints` harness (task 1.3). The task that creates a suite registers it here, in the commit that lands it.

There are two tables, and membership is by registration (row `I-sim-11`):

1. **The suite table** (`suite | evidence kind | owning crate`): the suite name (lowercase letters, digits and `-`, the rule `sp_sim::valid_suite_name` enforces when a suite is built), its evidence kind (`sim` or `process-kill`) and the owning crate (a workspace package).
2. **The registry** (`suite | test`): every test of every suite, as `path/to/file.rs::module::name` (the form of the `tests` column of the ledger). `cargo xtask obligations check` refuses a citation of `suite=<name>` whose test the registry does not list under that suite, and a registry row that no test cites into its suite or that names a suite absent from the first table. So the phase gate, which runs the cited tests, runs exactly the registered tests of a suite.

Add a suite by adding a row to the first table and one row per test to the second, in the same commit as the tests.

Registration is bound to execution: a `sim` test runs its suite through `sp_sim::sim::evidence(&suite, seeds)`, which ignores `SP_SIM_SEED` and `SP_SIM_SUITE`, refuses an empty budget and records `suite=<name> runs=<n>` in the file `SP_SIM_EVIDENCE` names. The phase gate sets that file, exports the resolved `SP_BUILD_DIGEST`, removes `SP_SIM_SEED` and `SP_SIM_SUITE` from the evidence runs, and credits a `sim` test only if a non-empty campaign of the suite its citation names was recorded (per suite of the run: two registered tests of one suite share the record). `process-kill` suites are bound by the `CrashPoints` harness of task 1.3. To replay a failure use `SP_SIM_SEED` and `SP_SIM_SUITE` with `sp_sim::sim::campaign` or `sp_sim::sim::seeds`, never in an evidence run.

| suite | evidence kind | owning crate |
|---|---|---|

| suite | test |
|---|---|
