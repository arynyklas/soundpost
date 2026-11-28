<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Evidence suites

A test cited as `sim` or `process-kill` evidence must belong to a suite registered here, and cite it: `// obligation: <ID> kind=sim suite=<name>`. A `sim` suite is a test registered with the deterministic simulator (`sp-sim`, task 0.8) so that its seed budget and crash points are run by the simulator's campaign; a `process-kill` suite is a test driven through the `CrashPoints` harness registry (task 1.3). The task that creates the simulator or the harness registers its suites here, in the commit that lands them. Until then no `sim` or `process-kill` citation can pass `cargo xtask obligations check`, so rows that need those kinds stay uncited by construction.

Columns: the suite name (lowercase letters, digits and `-`), its evidence kind (`sim` or `process-kill`) and the task that owns it.

| suite | evidence kind | owning task |
|---|---|---|
