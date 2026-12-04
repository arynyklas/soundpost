// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Differential HTTPS runner and discrepancy reporter comparing the frozen Go reference and the
//! Rust Soundpost build (Phase 3, Task 3.9).

pub mod client;
pub mod corpus;
pub mod normalize;
pub mod runner;

pub use client::{
    ClientError, DEFAULT_TIMEOUT, DiffClient, DiffRequest, DiffResponse, DiffTarget,
    ORIGIN_PLACEHOLDER, load_root_store,
};
pub use corpus::{CorpusCredentials, phase3_corpus, phase3_corpus_with_credentials};
pub use normalize::{
    ContractViolation, NormalizeConfig, NormalizedBody, NormalizedResponse, PLACEHOLDER_HTTP_DATE,
    PLACEHOLDER_ID, PLACEHOLDER_OPAQUE, PLACEHOLDER_RETRY_AFTER, PLACEHOLDER_TIMESTAMP,
    PLACEHOLDER_UNIX_NS, is_valid_http_date, is_valid_id, is_valid_iso8601,
    is_valid_retry_after_1_3, is_valid_unix_ns, normalize_response,
};
pub use runner::{
    ABSENT, CaseReport, DiffReport, DiffRunner, Difference, DiscrepancyRule, Side, SideViolation,
    compare_responses, format_discrepancy_markdown, phase3_default_rulings, summarize_report,
};
