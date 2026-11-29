//! Host-side glue of the test harness, not part of the simulated paths: it records, in the file named by
//! `SP_SIM_EVIDENCE`, that a campaign of a suite ran. The phase gate (`cargo xtask obligations run`) sets the
//! variable and reads the records back, so a `sim` test is only credited when the suite the registry lists for it
//! really ran a non-empty campaign.
//!
//! This is the one file of `sp-sim` that `cargo xtask lint-seams` exempts (see `CORES` there): it touches the file
//! system by design, and no core links it into a simulated run.

use std::io::Write;

/// Appends `suite=<name> runs=<n> seeds=<first>..<end> digest=<build digest>` to the evidence file, if
/// `SP_SIM_EVIDENCE` names one. Returns `runs`.
pub(crate) fn record_evidence(
    suite: &str,
    runs: u64,
    first: u64,
    end: u64,
    digest: &str,
) -> std::io::Result<u64> {
    if let Some(path) = std::env::var_os("SP_SIM_EVIDENCE") {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        writeln!(
            file,
            "suite={suite} runs={runs} seeds={first}..{end} digest={digest}"
        )?;
    }
    Ok(runs)
}
