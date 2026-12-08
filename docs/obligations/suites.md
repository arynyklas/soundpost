<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Evidence suites

A test cited as `sim` or `process-kill` evidence must belong to a suite registered here, and cite it: `// obligation: <ID> kind=sim suite=<name>`. A `sim` suite is a group of tests run by the deterministic simulator (`sp-sim`, task 0.8) so that its seed budget and crash points are covered by the simulator's campaign; a `process-kill` suite is a group of tests driven through the `CrashPoints` harness (task 1.3). The task that creates a suite registers it here, in the commit that lands it.

There are two tables, and membership is by registration (row `I-sim-11`):

1. **The suite table** (`suite | evidence kind | owning crate | seeds | campaign`): the suite name (lowercase letters, digits and `-`, the rule `sp_sim::valid_suite_name` enforces when a suite is built), its evidence kind (`sim` or `process-kill`), the owning crate (a workspace package), and, for a `sim` suite, the seed budget (`seeds`): the least number of seeds a run of the suite records for the gate (a positive number; `—` for `process-kill`) and the campaign budget (`campaign`): the number of seeds of its seed campaign, not below `seeds` (`—` for `process-kill`; see "Campaign budgets" below).
2. **The registry** (`suite | test`): every test of every suite, as `path/to/file.rs::module::name` (the form of the `tests` column of the ledger). `cargo xtask obligations check` refuses a citation of `suite=<name>` whose test the registry does not list under that suite, and a registry row that no test cites into its suite or that names a suite absent from the first table. So the phase gate, which runs the cited tests, runs exactly the registered tests of a suite.

Add a suite by adding a row to the first table and one row per test to the second, in the same commit as the tests.

Registration is bound to execution: a `sim` test runs its suite through `sp_sim::sim::evidence(&suite, seeds)`, which ignores `SP_SIM_SEED` and `SP_SIM_SUITE`, refuses an empty budget and records `suite=<name> runs=<n> seeds=<a>..<b> digest=<build digest>` in the file `SP_SIM_EVIDENCE` names. The phase gate runs each `sim` test in its own Cargo invocation with its own evidence file, exports the resolved `SP_BUILD_DIGEST`, removes `SP_SIM_SEED`, `SP_SIM_SUITE` and `SP_SIM_CAMPAIGN`, and credits the test only if that test recorded a campaign of the suite its citation names, with at least the suite's `seeds` runs, under the digest the gate evaluates (a record without a digest is `unbound` and credits nothing). `process-kill` suites are bound by the `CrashPoints` harness of task 1.3. To replay a failure use `SP_SIM_SEED` and `SP_SIM_SUITE` with `sp_sim::sim::campaign` or `sp_sim::sim::seeds`, never in an evidence run; a failure outside the gate prints `SP_BUILD_DIGEST=unbound` and says so.

**Campaign budgets (Task 1.9, ruling R-33).** The `seeds` column is what one run of a suite records for the gate and a per-commit smoke run. A seed *campaign* is far larger, and its size is the `campaign` column: the number of seeds, `0..campaign`, that every registered test of the suite runs. It is set from the measured throughput, never guessed. With `r_t` the throughput of test `t` in seeds per second on one core of a lab VM (release build, one process, a shard of at least 10 s of run time), the cost of a seed of the suite is `c = Σ_t 1/r_t` seconds, and `campaign = ceil2(max(10000, ceil(1800 × cores / c)))`, where `cores` is the core count of the VM that runs the suite's campaign (16 or 8, listed below) and `ceil2` rounds up to two significant digits: at least 10^4 seeds and at least 30 minutes of wall time on that VM (`campaign × c / cores ≥ 1800 s`), whichever is larger. R-33 replaced the first brief (at least 10^5 seeds, 30 minutes on 16 cores for every suite, about 14 hours of 16-core time in all) with this one. Every suite reached 30 minutes before 10^4 seeds, so each campaign is the 30-minute one; the slowest suites (about 1 seed per second per core) run 34 000 to 88 000 seeds. The measured rates of every test and the wall time of each campaign are in the Task 1.9 report. A suite that gets slower is re-measured and its budget recomputed by the same formula; a budget is never lowered to make a campaign finish.

`cargo xtask obligations campaign [--suite NAME]... [--jobs N]` runs the campaigns: each registered test of each `sim` suite (or of the named suites) over `0..campaign`, split into shards, each shard one process of the release test binary with `SP_SIM_CAMPAIGN=<first>..<end>`, `N` at a time (default: every core; pass the core count the budget was computed with). `sp_sim::sim::evidence` takes its seeds from that variable when it is set, and records the shard it ran; a malformed or empty shard is a failure. A shard counts only if its record names its suite, its seeds, as many runs as seeds and the source digest of the tree under test. A failing seed prints the repro line (`SP_SIM_SEED=<seed> SP_SIM_SUITE=<suite>`) and the command exits non-zero. It refuses a `sim` suite without a `campaign` budget. The suites of the first campaign ran as two invocations, one per VM: on the 8-core VM `durablefs-replace-sim`, `durablefs-ack-sim`, `durablefs-manifest-model-sim`, `wal-order-sim`, `group-order-sim`, `group-early-ack-sim`, `group-replay-sim`, `group-selector-sim`, `group-latch-sim`, `group-fence-sim` and `group-fence-latch-sim` (their budgets use 8 cores), on the 16-core VM all the others.

| suite | evidence kind | owning crate | seeds | campaign |
|---|---|---|---|---|
| durablefs-replace-sim | sim | sp-durablefs | 64 | 17000000 |
| durablefs-replace-kill | process-kill | sp-durablefs | — | — |
| durablefs-generation-sim | sim | sp-durablefs | 32 | 1100000 |
| durablefs-ack-sim | sim | sp-durablefs | 16 | 2100000 |
| durablefs-generation-kill | process-kill | sp-durablefs | — | — |
| durablefs-manifest-sim | sim | sp-durablefs | 16 | 380000 |
| durablefs-manifest-kill | process-kill | sp-durablefs | — | — |
| durablefs-manifest-model-sim | sim | sp-durablefs | 16 | 3800000 |
| wal-crash-sim | sim | sp-storage | 16 | 640000 |
| wal-order-sim | sim | sp-storage | 8 | 200000000 |
| wal-truncate-sim | sim | sp-storage | 16 | 5400000 |
| wal-kill | process-kill | sp-storage | — | — |
| wal-barrier-kill | process-kill | sp-storage | — | — |
| meta-crash-sim | sim | sp-storage | 16 | 36000 |
| meta-sync-sim | sim | sp-storage | 16 | 56000 |
| meta-sync-persist-sim | sim | sp-storage | 16 | 190000 |
| meta-create-sim | sim | sp-storage | 16 | 210000 |
| meta-kill | process-kill | sp-storage | — | — |
| group-crash-sim | sim | sp-storage | 16 | 34000 |
| group-order-sim | sim | sp-storage | 8 | 4900000 |
| group-early-ack-sim | sim | sp-storage | 4 | 780000000 |
| group-replay-sim | sim | sp-storage | 8 | 1600000 |
| group-selector-sim | sim | sp-storage | 4 | 8600000 |
| group-latch-sim | sim | sp-storage | 8 | 4900000 |
| group-fence-sim | sim | sp-storage | 8 | 13000000 |
| group-fence-latch-sim | sim | sp-storage | 8 | 26000000 |
| group-kill | process-kill | sp-storage | — | — |
| erase-crash-sim | sim | sp-storage | 4 | 53000 |
| erase-partial-cut-sim | sim | sp-storage | 4 | 88000 |
| stall-sim | sim | sp-storage | 4 | 360000 |
| erase-kill | process-kill | sp-storage | — | — |
| cluster-sim | sim | sp-sim | 16 | 10000 |
| repl-commit-sim | sim | sp-replica | 16 | 10000 |
| repl-crash-sim | sim | sp-replica | 16 | 10000 |
| repl-partition-sim | sim | sp-replica | 16 | 10000 |
| repl-elect-sim | sim | sp-replica | 16 | 10000 |
| repl-tick-sim | sim | sp-replica | 16 | 10000 |
| repl-model-sim | sim | sp-replica | 8 | 10000 |
| peer-net-sim | sim | sp-replica | 16 | 10000 |
| snap-install-sim | sim | sp-replica | 16 | 10000 |
| snap-install-kill | process-kill | sp-replica | — | — |
| membership-sim | sim | sp-replica | 16 | 10000 |
| call-sim | sim | sp-replica | 16 | 10000 |
| repl-engine-sim | sim | sp-replica | 16 | 10000 |
| repl-fault-sim | sim | sp-replica | 16 | 10000 |
| repl-engine-kill | process-kill | sp-replica | — | — |
| ctl-starvation-sim | sim | sp-control | 16 | 10000 |
| control-sim | sim | sp-control | 16 | 10000 |
| ctl-effects-sim | sim | sp-control | 16 | 10000 |
| ctl-cancel-sim | sim | sp-control | 16 | 10000 |
| ctl-saga-sim | sim | sp-control | 16 | 10000 |
| pressure-sim | sim | sp-control | 16 | 10000 |
| compact-sim | sim | sp-storage | 16 | 10000 |
| erase-voters-sim | sim | sp-replica | 16 | 10000 |
| erase-voters-kill | process-kill | sp-storage | — | — |
| readiness-sim | sim | sp-replica | 16 | 10000 |
| cluster-65g-sim | sim | sp-replica | 16 | 1000 |
| artifacts-crash-sim | sim | sp-artifacts | 16 | 10000 |
| workflow-outbox-sim | sim | sp-workflow | 16 | 10000 |
| workflow-backup-sim | sim | sp-workflow | 16 | 10000 |
| query-scheduler-sim | sim | sp-query | 16 | 10000 |
| rules-fencing-sim | sim | sp-rules | 16 | 10000 |

| suite | test |
|---|---|
| durablefs-replace-sim | crates/sp-durablefs/tests/replace.rs::replace_atomically_leaves_old_or_new_never_torn |
| durablefs-replace-sim | crates/sp-durablefs/tests/replace.rs::replace_atomically_reports_whether_the_old_content_is_certain |
| durablefs-replace-kill | crates/sp-durablefs/tests/replace.rs::replace_atomically_after_a_process_kill_leaves_old_or_new_never_torn |
| durablefs-generation-sim | crates/sp-durablefs/tests/generation.rs::a_generation_commit_is_all_or_nothing |
| durablefs-generation-kill | crates/sp-durablefs/tests/generation.rs::a_generation_commit_after_a_process_kill_is_old_or_new_with_all_its_files |
| durablefs-ack-sim | crates/sp-durablefs/tests/generation.rs::the_acknowledgement_deletes_the_failed_stage_durably_before_it_removes_the_marker |
| durablefs-manifest-sim | crates/sp-durablefs/tests/generation.rs::a_manifest_merge_a_removal_and_a_window_without_files_are_all_or_nothing_at_every_operation |
| durablefs-manifest-kill | crates/sp-durablefs/tests/generation.rs::a_manifest_merge_after_a_process_kill_is_the_old_or_the_new_generation_with_all_its_files |
| durablefs-manifest-model-sim | crates/sp-durablefs/tests/generation.rs::a_random_history_of_commits_removals_and_merges_seals_the_files_of_its_model |
| wal-crash-sim | crates/sp-storage/tests/wal.rs::every_certified_frame_survives_a_crash_at_any_operation |
| wal-order-sim | crates/sp-storage/tests/wal.rs::a_batch_is_certified_only_after_its_frames_frontier_and_new_segments_are_durable |
| wal-truncate-sim | crates/sp-storage/tests/wal_truncate.rs::a_conflicting_suffix_is_replaced_by_a_durable_truncate_and_recovery_serves_the_replacement |
| wal-kill | crates/sp-storage/tests/wal.rs::every_frame_certified_before_the_kill_reads_back |
| wal-barrier-kill | crates/sp-storage/tests/wal.rs::a_restart_after_a_kill_at_frontier_written_syncs_the_proven_prefix_before_certifying |
| meta-crash-sim | crates/sp-storage/tests/meta_bounds.rs::a_crash_between_any_two_backend_calls_reopens_all_old_or_all_new |
| meta-sync-sim | crates/sp-storage/tests/meta_bounds.rs::a_backend_sync_error_latches_the_store_and_a_fresh_reopen_sees_all_old_or_all_new |
| meta-create-sim | crates/sp-storage/tests/meta.rs::a_crash_while_the_database_is_created_leaves_no_store_or_a_complete_one |
| meta-kill | crates/sp-storage/tests/meta_bounds.rs::a_process_killed_at_the_metadata_commit_point_reopens_all_new_or_all_old |
| meta-sync-persist-sim | crates/sp-storage/tests/meta_bounds.rs::a_sync_that_persists_and_then_reports_failure_latches_and_is_never_reported_as_success |
| group-crash-sim | crates/sp-storage/tests/group_sim.rs::a_group_survives_a_crash_at_every_operation_boundary_with_checked_histories |
| group-order-sim | crates/sp-storage/tests/group_sim.rs::every_trace_orders_persist_commit_apply_publish_release |
| group-order-sim | crates/sp-storage/tests/group_sim.rs::racing_proposers_of_one_identity_apply_in_log_order_and_survive_a_crash_between_the_applies |
| group-early-ack-sim | crates/sp-storage/tests/group_sim.rs::the_early_ack_schedule_never_releases_before_the_frontier_is_synced |
| group-replay-sim | crates/sp-storage/tests/group_sim.rs::committed_but_unapplied_entries_are_replayed_before_the_group_serves |
| group-selector-sim | crates/sp-storage/tests/group_sim.rs::a_flipped_selector_is_repaired_by_replaying_the_certified_tail_on_the_simulator |
| group-latch-sim | crates/sp-storage/tests/group_sim.rs::a_sync_failure_latches_the_group_and_every_operation_refuses |
| group-kill | crates/sp-storage/tests/group_sim.rs::an_observed_ack_reads_back_with_its_original_receipt_after_restart |
| group-kill | crates/sp-storage/tests/group_sim.rs::no_reply_is_observed_before_wal_sync_and_meta_commit |
| group-kill | crates/sp-storage/tests/group_sim.rs::a_flipped_selector_on_a_real_file_system_is_repaired_by_replaying_the_certified_tail |
| group-replay-sim | crates/sp-storage/tests/group_sim.rs::a_reused_batch_identity_after_its_dedup_window_is_replayed_by_the_open_against_each_entrys_own_window |
| group-latch-sim | crates/sp-storage/tests/group_sim.rs::a_reply_is_never_released_as_applied_after_the_domain_latched |
| group-kill | crates/sp-storage/tests/group_sim.rs::a_batch_identity_reused_after_its_dedup_window_survives_a_process_kill_and_the_group_reopens |
| group-replay-sim | crates/sp-storage/tests/group_sim.rs::an_entry_decided_before_a_crash_is_served_with_its_own_outcome_after_a_cut_and_a_reuse_of_its_identity |
| group-kill | crates/sp-storage/tests/group_sim.rs::rejected_and_acknowledged_entries_are_served_as_decided_after_a_process_kill_past_a_cut_and_a_reuse |
| group-replay-sim | crates/sp-storage/tests/group_sim.rs::the_outcomes_held_are_the_windows_and_the_cut_that_seals_the_entries_removes_them |
| group-replay-sim | crates/sp-storage/tests/group_sim.rs::a_rowless_workload_still_cuts_and_keeps_outcome_table_bounded |
| group-crash-sim | crates/sp-storage/tests/group_sim.rs::a_group_that_cuts_ten_times_and_merges_its_manifest_survives_a_crash_at_any_operation |
| group-fence-sim | crates/sp-storage/tests/scan_toctou.rs::a_fence_in_the_log_resumes_before_intake_after_a_restart_and_rejects_later_matching_writes |
| group-fence-latch-sim | crates/sp-storage/tests/scan_toctou.rs::a_fence_that_cannot_commit_latches_the_group_is_never_acknowledged_and_publishes_nothing |
| erase-crash-sim | crates/sp-storage/tests/erase_sim.rs::a_crash_at_every_erase_step_converges_on_rerun_and_never_serves_an_old_generation |
| erase-kill | crates/sp-storage/tests/erase.rs::a_process_kill_at_each_erase_step_converges_on_rerun_and_never_serves_an_old_generation |
| erase-partial-cut-sim | crates/sp-storage/tests/erase_sim.rs::a_crash_during_a_cut_that_seals_part_of_the_applied_entries_reopens_with_receipts_on_both_sides |
| stall-sim | crates/sp-storage/tests/gap_stall.rs::appends_and_scans_of_other_groups_continue_while_a_cut_merge_erasure_or_pass_of_one_group_is_stalled |
| cluster-sim | crates/sp-sim/tests/cluster.rs::a_crashed_nodes_completions_are_delivered_after_its_restart_and_identified_stale |
| cluster-sim | crates/sp-sim/tests/cluster.rs::a_wiped_disk_comes_back_with_a_new_incarnation |
| cluster-sim | crates/sp-sim/tests/cluster.rs::an_asymmetric_partition_cuts_one_direction_only |
| cluster-sim | crates/sp-sim/tests/cluster.rs::a_stalled_disk_never_completes_for_the_stated_time_and_other_nodes_continue |
| cluster-sim | crates/sp-sim/tests/cluster.rs::cluster_run_with_history_checks_durability_and_linearizability_with_per_node_outcomes |
| cluster-sim | crates/sp-sim/tests/cluster.rs::cluster_run_with_history_detects_per_node_outcome_divergence_and_violations |
| cluster-sim | crates/sp-sim/tests/schedule.rs::a_schedule_replay_counts_skipped_events |
| repl-commit-sim | crates/sp-replica/tests/ready_order.rs::a_follower_sends_no_response_before_its_entries_and_hard_state_are_certified |
| repl-commit-sim | crates/sp-replica/tests/ready_order.rs::no_message_of_a_ready_leaves_before_the_ready_is_certified_for_leader_and_follower |
| repl-commit-sim | crates/sp-replica/tests/ready_order.rs::advance_apply_is_not_called_before_the_apply_is_durable |
| repl-commit-sim | crates/sp-replica/tests/ready_order.rs::committed_entries_are_applied_only_after_local_persistence |
| repl-commit-sim | crates/sp-replica/tests/cluster_sim.rs::commit_needs_two_durable_copies_of_three_and_never_counts_an_unpersisted_leader_entry |
| repl-crash-sim | crates/sp-replica/tests/cluster_sim.rs::a_vote_is_never_granted_twice_in_a_term_across_a_crash |
| repl-crash-sim | crates/sp-replica/tests/cluster_sim.rs::restart_recovers_hard_state_conf_state_and_applied_cut_and_replays_committed_unapplied_entries_before_serving |
| repl-partition-sim | crates/sp-replica/tests/cluster_sim.rs::a_conflicting_suffix_on_a_follower_is_replaced_and_the_old_entries_are_never_applied_or_acknowledged |
| repl-partition-sim | crates/sp-replica/tests/cluster_sim.rs::a_deposed_leader_never_acknowledges_an_entry_that_did_not_commit |
| repl-elect-sim | crates/sp-replica/tests/cluster_sim.rs::the_same_seed_gives_the_same_trace_for_three_voters_across_1000_seeds |
| repl-tick-sim | crates/sp-replica/tests/tick.rs::ticks_and_heartbeats_are_processed_on_schedule_while_the_disk_is_stalled_and_apply_is_slow |
| repl-tick-sim | crates/sp-replica/tests/tick.rs::a_stalled_leader_disk_migrates_leadership_without_acking_while_an_unaffected_group_keeps_its_leader |
| repl-model-sim | crates/sp-replica/tests/schedules.rs::replays_follower_acks_before_persist_and_leader_counts_own_before_persist_schedules |
| repl-model-sim | crates/sp-replica/tests/schedules.rs::replays_all_three_voter_model_schedules_counting_skipped_events_and_asserting_boundaries |
| peer-net-sim | crates/sp-replica/tests/net_sim.rs::a_full_peer_queue_reports_unreachable_and_never_grows_past_its_bound |
| peer-net-sim | crates/sp-replica/tests/net_sim.rs::snapshot_chunks_do_not_delay_heartbeats |
| peer-net-sim | crates/sp-replica/tests/net_sim.rs::a_stalled_group_handler_and_idle_heartbeats_do_not_block_other_groups_or_read_fence_heartbeats |
| peer-net-sim | crates/sp-replica/tests/net_sim.rs::per_peer_flow_control_bounds_inflight_and_queued_and_merges_only_safe_contiguous_appends |
| peer-net-sim | crates/sp-replica/tests/net_sim.rs::seeded_reconnect_backoff_is_deterministic_and_bounded |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::an_install_is_all_or_nothing_at_every_operation |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_snapshot_missing_any_metadata_table_is_refused |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_stale_or_foreign_transfer_is_dropped |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_snapshot_behind_the_receivers_commit_is_ignored |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_restore_fast_forward_installs_nothing |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_snapshot_not_listing_the_local_id_is_refused |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_crash_between_step_and_select_recovers_the_whole_old_tuple |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_follower_inside_the_retained_tail_is_caught_up_by_log_and_one_beyond_it_by_snapshot |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::at_most_the_bounded_number_of_snapshots_are_in_flight_per_node |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::a_snapshot_transfer_does_not_delay_heartbeats_or_ticks |
| snap-install-sim | crates/sp-replica/tests/snapshot_sim.rs::sender_target_authorization_in_sim_refuses_unauthorized_or_incompatible_and_admits_bootstrapping_learner |
| snap-install-kill | crates/sp-replica/tests/snapshot_kill.rs::an_install_after_a_process_kill_at_chunk_received_staged_files_synced_dirs_synced_selected_and_acked_serves_the_old_or_the_whole_new_generation |
| membership-sim | crates/sp-replica/tests/layout_guard.rs::a_follower_that_leads_no_group_cuts_flushes_and_compacts_without_a_leader_term_or_quorum_read |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::a_joint_change_preserves_quorum_overlap_under_leader_changes_and_partitions |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::an_orphan_joint_state_after_a_leader_change_is_left_by_the_new_leader |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::membership_changes_preserve_receipts_and_dedup |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::removing_a_voter_before_its_replacement_caught_up_is_refused |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::replace_node_rebuilds_every_group_of_a_lost_node_and_no_acked_record_is_missing |
| membership-sim | crates/sp-replica/tests/membership_sim.rs::three_voters_of_a_slot_are_always_on_distinct_nodes_and_a_move_never_changes_the_slot_of_any_key |
| call-sim | crates/sp-replica/tests/calls.rs::a_connection_dropped_after_the_leader_applied_then_retried_counts_once |
| call-sim | crates/sp-replica/tests/calls.rs::a_deposed_or_partitioned_leader_acknowledges_no_cached_receipt_or_lookup |
| call-sim | crates/sp-replica/tests/calls.rs::a_follower_forwards_an_append_and_the_leader_acknowledges_only_after_quorum_fsync_and_apply |
| call-sim | crates/sp-replica/tests/calls.rs::leader_refusal_is_preserved_and_follower_never_runs_local_fallback_after_ambiguous_failure_sim |
| call-sim | crates/sp-replica/tests/fence.rs::a_fence_token_dies_with_its_term_or_with_a_membership_change |
| call-sim | crates/sp-replica/tests/reads.rs::a_non_voter_node_answers_unsupported_naming_the_slot |
| call-sim | crates/sp-replica/tests/reads.rs::a_partitioned_leader_serves_no_read_index_and_acknowledges_no_lookup |
| call-sim | crates/sp-replica/tests/reads.rs::a_read_waits_for_the_applied_cursor_then_answers_stale_never_absent |
| call-sim | crates/sp-replica/tests/reads.rs::coalesced_read_index_never_lowers_caller_min_cursor_and_isolates_later_proposals_sim |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::a_follower_serves_a_read_after_a_read_index_fence_and_never_below_it |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::a_minority_partition_stops_admission_and_a_deposed_leader_never_acknowledges |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::a_retry_after_a_lost_ack_returns_the_original_receipt_from_any_voter |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::a_scan_with_a_missing_group_is_a_typed_error_or_a_marked_partial_result_and_never_a_silent_miss |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::single_voter_replica_path_survives_crash_at_every_operation_boundary_with_checked_histories |
| repl-engine-sim | crates/sp-replica/tests/engine_sim.rs::three_voters_survive_a_crash_of_any_one_node_at_every_operation_boundary_with_checked_histories |
| repl-fault-sim | crates/sp-replica/tests/engine_sim.rs::fault_injection_at_every_write_sync_apply_receipt_and_snapshot_step_never_acknowledges_before_durable_state |
| repl-engine-kill | crates/sp-replica/tests/engine_kill.rs::a_crash_between_persist_and_send_or_ack_never_loses_an_acked_entry |
| repl-engine-kill | crates/sp-replica/tests/engine_kill.rs::no_message_leaves_before_its_entries_are_durable |
| ctl-starvation-sim | crates/sp-control/tests/starvation_sim.rs::a_control_write_completes_while_every_voters_intake_is_saturated_and_proposals_are_dropped |
| ctl-starvation-sim | crates/sp-control/tests/starvation_sim.rs::control_commits_are_not_delayed_by_a_stalled_data_group_disk |
| ctl-starvation-sim | crates/sp-control/tests/starvation_sim.rs::the_control_proposal_under_test_was_dropped_then_retried_within_the_bound_while_other_work_continued |
| control-sim | crates/sp-control/tests/authority.rs::authority_view_publication_and_release_checks_under_restart_install_and_closing_epoch_sim |
| control-sim | crates/sp-control/tests/determinism.rs::replicated_control_log_produces_identical_digests_under_sim_restarts_and_cuts |
| ctl-effects-sim | crates/sp-control/tests/effects.rs::a_data_to_control_effect_applies_once_under_duplicate_delivery_and_a_crash_at_every_pump_step |
| ctl-effects-sim | crates/sp-control/tests/effects.rs::finalization_is_idempotent_by_reservation_and_batch_id |
| ctl-cancel-sim | crates/sp-control/tests/saga_sim.rs::a_batch_committing_between_the_negative_read_and_the_fence_is_consumed_not_refunded |
| ctl-cancel-sim | crates/sp-control/tests/saga_sim.rs::a_cancel_racing_a_committed_but_unapplied_append_resolves_as_consumed_or_rejected_by_the_fence_never_both_or_neither |
| ctl-cancel-sim | crates/sp-control/tests/saga_sim.rs::an_ambiguous_proposal_keeps_its_charge_and_ttl_router_death_and_crash_never_refund |
| ctl-cancel-sim | crates/sp-control/tests/saga_sim.rs::replays_composed_cancel_schedules_evidence_from_applied_state_and_release_without_fence |
| ctl-cancel-sim | crates/sp-replica/tests/cluster_control_sim.rs::a_503_after_a_committed_receipt_is_retried_and_returns_the_original_receipt_without_a_second_charge |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::a_replica_joined_after_a_barrier_inherits_it_before_readiness |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::a_restart_or_leader_change_at_each_saga_step_resumes_before_intake_opens |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::a_stale_epoch_recording_intent_is_rejected_at_the_slot |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::an_old_epoch_write_ordered_after_its_barrier_is_rejected_and_none_commits_after_completion |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::an_unavailable_group_blocks_completion_and_a_heal_lets_it_finish |
| ctl-saga-sim | crates/sp-control/tests/saga_sim.rs::the_saga_commits_closing_epoch_barriers_and_cursors_in_order_and_reports_fencing_until_complete |
| ctl-saga-sim | crates/sp-replica/tests/cluster_control_sim.rs::composed_three_voter_control_and_two_data_slots_end_to_end_reservation_cancel_and_saga_sim |
| pressure-sim | crates/sp-control/tests/reserve_pressure.rs::at_95_telemetry_is_denied_and_control_audit_and_receipt_lookups_continue_until_the_reserve_is_exhausted |
| pressure-sim | crates/sp-replica/tests/pressure_sim.rs::replicated_three_voter_pressure_reserve_and_full_disk_fsync_latch_sim |
| compact-sim | crates/sp-storage/tests/compact_sim.rs::a_crash_at_every_compaction_step_leaves_the_old_or_the_new_generation |
| compact-sim | crates/sp-storage/tests/compact_sim.rs::compaction_runs_beside_appends_and_scans_without_blocking_them |
| compact-sim | crates/sp-storage/tests/compact_sim.rs::two_voters_with_different_compaction_states_answer_every_scan_identically |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::a_crash_at_every_erase_step_on_every_voter_converges |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::a_deferred_switch_reports_erase_held_after_its_bound_and_never_blocks_admission |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::a_voter_erases_its_own_files_while_admission_continues_and_holds_no_matching_byte_after_its_ack |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::an_in_flight_snapshot_built_before_the_erasure_cannot_reintroduce_erased_bytes |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::an_install_withdraws_the_ack_and_the_voter_erases_again |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::an_offline_voter_blocks_the_receipt_and_not_the_logical_deny |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::fail_closed_legal_hold_gate_blocks_destructive_erasure_on_overlapping_hold_or_unconfirmed_control_quorum |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::local_erasure_debt_survives_restart_and_concurrent_install_or_erasure_and_only_clears_on_own_files |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::multi_operation_erasure_receipts_isolate_operations_and_enforce_same_checks_on_any_answering_voter |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::the_generation_switch_waits_while_a_suffix_entry_may_match_and_completes_when_the_log_moves_on |
| erase-voters-sim | crates/sp-replica/tests/erase_cluster_sim.rs::voter_erasure_acks_record_evidence_only_prevent_forgery_and_never_churn_while_idle |
| erase-voters-kill | crates/sp-storage/tests/erase_voters.rs::a_crash_at_every_erase_step_on_every_voter_converges_process_kill |
| readiness-sim | crates/sp-replica/tests/readiness_sim.rs::a_latched_voter_domain_ceases_campaigning_and_persistence_responses_while_healthy_domains_keep_serving |
| readiness-sim | crates/sp-replica/tests/readiness_sim.rs::a_stalled_leader_disk_moves_leadership_to_a_healthy_voter_and_no_ack_is_released_by_the_stalled_node |
| cluster-65g-sim | crates/sp-replica/tests/cluster_65g_sim.rs::three_voters_65_groups_skewed_intake_faults_and_checked_histories_sim |
| artifacts-crash-sim | crates/sp-artifacts/tests/artifacts_and_sourcemap.rs::sim_crash_after_fragments_before_publish_leaves_unreadable_orphan_then_resumes_or_cancels_and_gcs |
| workflow-outbox-sim | crates/sp-workflow/tests/incidents_notify_providers.rs::outbox_fencing_and_lifecycle_journal_sim_campaign |
| workflow-backup-sim | crates/sp-workflow/tests/retention_backup_restore.rs::retention_deletion_and_backup_restore_sim_campaign |
| query-scheduler-sim | crates/sp-query/tests/query_contract.rs::query_admission_budget_cancellation_and_project_isolation_sim_campaign |
| rules-fencing-sim | crates/sp-rules/tests/rules_contract.rs::rule_evaluation_fencing_first_commit_wins_and_alert_holds_sim_campaign |
