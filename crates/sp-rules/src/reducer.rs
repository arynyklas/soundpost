// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO alert rule state-machine reducer (`C07-6`, `D7.2-12`, `D8-8`).

use std::collections::{BTreeMap, BTreeSet};

use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, Label};

use crate::types::{
    AlertPhase, ConditionIntent, EvalMode, EvalOutcome, Evaluation, Rule, RuleHealth, RuleKind,
    RuleState, SeriesState, Transition, derive_id, series_key,
};

/// Folds one immutable evaluation into the committed rule state.
///
/// Properties:
/// - Pure: zero clock, zero I/O, zero randomness.
/// - Membership (not numeric truthiness) drives alert conditions.
/// - Explicit `Unknown` / `Error` evaluation NEVER recovers any series and leaves phase/frontiers intact.
/// - `recovery_blocked` (incomplete evidence) advances present series normally, treating absent series as unknown.
/// - Gaps wider than `rule.interval_ns` restart `pending` and `recovering` hold frontiers.
pub fn reduce(current: &RuleState, eval: &Evaluation, rule: &Rule) -> Result<Transition, Fault> {
    let invalid = || Fault::from(Cause::Invalid(InvalidReason::Batch));
    if rule.interval_ns <= 0
        || eval.kind != rule.kind
        || eval.version != rule.version
        || eval.rule_id != rule.id
        || eval.at_ns < 0
    {
        return Err(invalid());
    }
    if current.version != 0 && current.version != eval.version {
        return Err(invalid());
    }
    if let Some(applied) = current.applied
        && eval.at_ns <= applied.at_ns
    {
        return Err(Fault::from(Cause::ReadBehind));
    }

    let mut next = RuleState {
        org: eval.org,
        project: eval.project,
        rule_id: eval.rule_id,
        version: eval.version,
        definition: eval.definition,
        revision: current.revision.saturating_add(1),
        applied: Some(eval.eval_ref()),
        series: current.series.clone(),
        cursors: current.cursors.clone(),
        health: current.health,
        reason: current.reason.clone(),
        sequence: current.sequence,
        replays: current.replays.clone(),
        missed: current.missed.clone(),
    };

    // Unknown or error evaluation: explicit health transition, ZERO implicit recovery (`D7.2-12`).
    if eval.outcome != EvalOutcome::Complete {
        next.health = match eval.outcome {
            EvalOutcome::Error => RuleHealth::Error,
            EvalOutcome::Unknown => RuleHealth::Unknown,
            EvalOutcome::Complete => unreachable!(),
        };
        next.reason = eval.reason.clone();
        return Ok(Transition {
            state: next,
            changed: Vec::new(),
            conditions: Vec::new(),
        });
    }

    next.health = if eval.recovery_blocked {
        RuleHealth::Unknown
    } else {
        RuleHealth::Ok
    };
    next.reason = if eval.recovery_blocked {
        eval.reason.clone()
    } else {
        String::new()
    };
    next.cursors = merge_cursors(&next.cursors, &eval.cursors);

    if rule.kind != RuleKind::Alert {
        return Ok(Transition {
            state: next,
            changed: Vec::new(),
            conditions: Vec::new(),
        });
    }

    let gap = current
        .applied
        .is_some_and(|applied| eval.at_ns.saturating_sub(applied.at_ns) > rule.interval_ns);

    let mut present: BTreeMap<String, Vec<Label>> = BTreeMap::new();
    for labels in &eval.members {
        let mut sorted = labels.clone();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        present.insert(series_key(&sorted), sorted);
    }

    let mut all_keys: BTreeSet<String> = present.keys().cloned().collect();
    for k in next.series.keys() {
        all_keys.insert(k.clone());
    }

    let mut changed = Vec::new();
    let mut conditions = Vec::new();

    for key in all_keys {
        let existing = next.series.get(&key).cloned();
        let before = existing.as_ref().map_or(AlertPhase::Inactive, |s| s.phase);
        let mut after = before;

        if let Some(labels) = present.get(&key) {
            let mut st = existing.unwrap_or_else(|| SeriesState {
                labels: labels.clone(),
                phase: AlertPhase::Inactive,
                since_ns: 0,
                recovery_since_ns: 0,
            });
            match st.phase {
                AlertPhase::Inactive | AlertPhase::Unknown | AlertPhase::Error => {
                    st.since_ns = eval.at_ns;
                    st.recovery_since_ns = 0;
                    after = AlertPhase::Pending;
                }
                AlertPhase::Pending => {
                    if gap {
                        st.since_ns = eval.at_ns;
                    }
                }
                AlertPhase::Recovering | AlertPhase::Firing => {
                    st.recovery_since_ns = 0;
                    after = AlertPhase::Firing;
                }
            }
            if after == AlertPhase::Pending && eval.at_ns.saturating_sub(st.since_ns) >= rule.for_ns
            {
                after = AlertPhase::Firing;
            }
            st.phase = after;
            next.series.insert(key.clone(), st);
        } else if eval.recovery_blocked {
            // Incomplete evidence blocks every transition toward recovery (`D7.2-12`).
            continue;
        } else if let Some(mut st) = existing {
            match st.phase {
                AlertPhase::Pending => {
                    after = AlertPhase::Inactive;
                }
                AlertPhase::Firing => {
                    st.recovery_since_ns = eval.at_ns;
                    after = if rule.keep_firing_for_ns == 0 {
                        AlertPhase::Inactive
                    } else {
                        AlertPhase::Recovering
                    };
                }
                AlertPhase::Recovering => {
                    if gap {
                        st.recovery_since_ns = eval.at_ns;
                    }
                    if eval.at_ns.saturating_sub(st.recovery_since_ns) >= rule.keep_firing_for_ns {
                        after = AlertPhase::Inactive;
                    }
                }
                AlertPhase::Inactive | AlertPhase::Unknown | AlertPhase::Error => {}
            }
            if after == AlertPhase::Inactive {
                next.series.remove(&key);
            } else {
                st.phase = after;
                next.series.insert(key.clone(), st);
            }
        }

        if after == before {
            continue;
        }

        changed.push(key.clone());
        let status = if after == AlertPhase::Inactive && before != AlertPhase::Pending {
            "resolved"
        } else {
            after.as_str()
        };
        next.sequence = next.sequence.saturating_add(1);

        let ev_labels = next
            .series
            .get(&key)
            .map(|s| s.labels.clone())
            .or_else(|| present.get(&key).cloned())
            .or_else(|| current.series.get(&key).map(|s| s.labels.clone()))
            .unwrap_or_default();

        let ver_bytes = eval.version.to_be_bytes();
        let at_bytes = eval.at_ns.to_be_bytes();
        let condition_id = derive_id(
            "condition",
            &[
                eval.org.as_bytes(),
                eval.project.as_bytes(),
                eval.rule_id.as_bytes(),
                key.as_bytes(),
            ],
        );
        let epoch = derive_id("epoch", &[eval.rule_id.as_bytes(), &ver_bytes]);
        let intent_id = derive_id(
            "condition-intent",
            &[
                eval.org.as_bytes(),
                eval.project.as_bytes(),
                eval.rule_id.as_bytes(),
                &ver_bytes,
                &at_bytes,
                key.as_bytes(),
                status.as_bytes(),
            ],
        );

        conditions.push(ConditionIntent {
            intent_id,
            condition_id,
            epoch,
            sequence: next.sequence,
            at_ns: eval.at_ns,
            status: status.to_owned(),
            severity: rule.severity.clone(),
            labels: ev_labels,
            notify: eval.mode != EvalMode::Backfill,
            mode: eval.mode,
        });
    }

    Ok(Transition {
        state: next,
        changed,
        conditions,
    })
}

/// Merges per-group cursors keeping the highest index for each group, sorted by group ID.
pub fn merge_cursors(a: &[Cursor], b: &[Cursor]) -> Vec<Cursor> {
    let mut best: BTreeMap<Id, u64> = BTreeMap::new();
    for list in [a, b] {
        for c in list {
            best.entry(c.group)
                .and_modify(|cur| *cur = (*cur).max(c.index))
                .or_insert(c.index);
        }
    }
    best.into_iter()
        .map(|(group, index)| Cursor { group, index })
        .collect()
}
