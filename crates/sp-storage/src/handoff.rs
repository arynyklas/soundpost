//! The one delivery path of the read side (row `I-meta-17`; review of Task 1.7, fix round 1).
//!
//! Everything that hands data or progress to a caller (a scan page, a live page or gap, a receipt lookup, a
//! [`crate::view::ViewHandle`] read) goes through [`deliver`]. It is one step: the scope, the policy epoch, the published
//! deny epoch of every group involved and the domain latch are checked against **one snapshot** of the published epochs,
//! the caller's `build` filters what it holds against that same snapshot, and only then is the snapshot verified to be
//! still the published one. A publication that came in meanwhile makes the step run again on the new snapshot, so what is
//! returned is what the published epoch allowed at the moment it was verified; nothing reaches a caller that does not
//! pass through here (no public read path bypasses it: the legacy `ViewHandle` reads through it as well).

use std::sync::Arc;

use sp_model::{Cause, Fault, Id, Refusal};

use crate::deny::{DenyEpoch, DenySet};
use crate::scan::Binding;

/// What a delivery builds its answer with: given the deny sets of one snapshot, the answer (it may run again).
pub(crate) type Build<'a, T> = dyn FnMut(&[Arc<DenySet>]) -> Result<T, Fault> + 'a;
/// How many times a step is run again because an epoch was published while it ran, before it is refused (retryable).
const TRIES: usize = 8;

/// The scope and the epoch of a delivery: refused (`forbidden`) when an organization's newest fence is of a newer policy
/// epoch than the scope's (row `D4-6`) or when a project the scope reads is retired.
pub(crate) fn check_visible(
    sets: &[Arc<DenySet>],
    binding: &Binding,
    projects: &[Id],
) -> Result<(), Fault> {
    for set in sets {
        if set
            .org_epoch(binding.org)
            .is_some_and(|epoch| epoch > binding.policy_epoch.get())
            || projects
                .iter()
                .any(|project| set.denies_project(binding.org, *project))
        {
            return Err(Fault::from(Cause::Forbidden));
        }
    }
    Ok(())
}

/// Runs one delivery. `gate` is the domain check (a latch is a fault) and `era` says whether the views the answer is
/// built from are still of the file generation the readers serve (an erasure replaced it: the answer is the retryable
/// `stale`, so a page built from a superseded generation is never handed over); both are checked before the build and
/// again before the verification. `after_check` is the test hook between the check and the verification, `build`
/// filters and builds the answer from the snapshot it is given (it may run more than once, so it must not consume what
/// it holds).
pub(crate) fn deliver<T>(
    epochs: &[Arc<DenyEpoch>],
    binding: &Binding,
    projects: &[Id],
    gate: &dyn Fn() -> Result<(), Fault>,
    era: &dyn Fn() -> Result<(), Fault>,
    after_check: &dyn Fn(),
    build: &mut Build<'_, T>,
) -> Result<T, Fault> {
    for _ in 0..TRIES {
        let (sets, versions): (Vec<_>, Vec<_>) = epochs.iter().map(|e| e.versioned()).unzip();
        check_visible(&sets, binding, projects)?;
        gate()?;
        era()?;
        let out = build(&sets)?;
        after_check();
        gate()?;
        // the files the answer was built from are still the generation the readers serve: a page built from a
        // superseded generation is never handed over (`stale`, retryable)
        era()?;
        if epochs
            .iter()
            .zip(&versions)
            .all(|(epoch, version)| epoch.version() == *version)
        {
            return Ok(out);
        }
    }
    Err(Fault::from(Cause::RetryableRefusal(Refusal::Overloaded)))
}
