// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost application assembly (`plan3` Task 3.7).
//!
//! Wires `sp-model`, `sp-auth`, `sp-durablefs`, `sp-storage`, `sp-replica`, `sp-control`,
//! `sp-ingest`, and `sp-httpapi` into a live, fail-closed single-host (`D3-2`, 1-voter PR-6)
//! or distributed (`PeerTransport` 3-voter mTLS) node with:
//!
//! - [`node::AppCore`]: real `ControlDomain`, `ReplicatedNode`, `AuthService` over
//!   `ControlRegistryStore`, `DiskWatchdog`, `PressureTracker`, `CapturePolicySigner`,
//!   `LiveSse` feeds, and embedded/`--web-dir` `UiBundle`.
//! - [`backends`]: production implementations of all Phase 3 `sp-httpapi` backend traits
//!   (`HealthBackend`, `AuthBackend`, `AdminBackend`, `IngestBackend`, `LiveBackend`), keeping
//!   Phase 4/5 seams cleanly pluggable and defaulting to typed `Unsupported` (`R-48`).
//! - [`links`]: independent per-target link authorization (`C04-2`) where missing and
//!   unauthorized targets are indistinguishable and replay/profile correlation explicitly
//!   separates direct links from time-overlap inference.
//! - [`freshness`]: distinct committed, applied, and indexed cursors, producer capture & drop
//!   counters, and unsupported-capability tracking where absent records without healthy
//!   producers and fresh cursors yield `unknown`, never zero errors (`D6-13`).
//! - [`membership`]: mode-`0600` Unix domain socket `<data-dir>/membership.sock` serving
//!   `status`, `add-learner`, and `replace` (`D7.2-9`).
//! - [`tls`]: early HTTPS 1.3 listener (`startup_hold` / `starting` -> atomic router swap),
//!   private directory/key permission checks (`0700`/`0600`), legacy layout refusal, and
//!   pure-Rust self-signed local TLS certificate generation.

#![forbid(unsafe_code)]

pub mod backends;
pub mod crypto;
pub mod error;
pub mod freshness;
pub mod links;
pub mod membership;
pub mod node;
pub mod oidc_http;
pub mod phase4;
pub mod phase5;
pub mod registry_store;
pub mod tls;

pub use backends::{
    AppAdminBackend, AppAuthBackend, AppDiagnostics, AppHealthBackend, AppIngestBackend,
    AppLiveBackend, ExtensionBackends,
};
pub use crypto::{
    InstallKeys, OsRng, PeerPkiBundle, generate_ca_and_peer_certs_pem,
    generate_self_signed_cert_pem, write_private_file,
};
pub use error::{AppError, SCHEMA_VERSION_CURRENT, SCHEMA_VERSION_MIN};
pub use freshness::{
    FreshnessPolicy, FreshnessReport, FreshnessTracker, FreshnessUnknownReason, ProducerStats,
    SignalHealthStatus, SlotCursors, UnsupportedCapabilityRecord,
};
pub use links::{
    CorrelationAnchor, CorrelationCandidate, LinkCorrelationKind, LinkResolutionStatus,
    LinkResolver, LinkTargetKind, LinkTargetSpec, LinkTargetStore, ResolvedLink,
    SetLinkTargetStore, correlate_replay_and_profile,
};
pub use membership::{
    MEMBERSHIP_SOCKET_NAME, MembershipSocketServer, MembershipStepRequest, membership_socket_path,
    query_membership_status, send_membership_step,
};
pub use node::{
    AppConfig, AppCore, AppMode, BOOTSTRAP_TOKEN_FILE, ClusterSeedFile, DEFAULT_LIVE_SLOTS,
    DEFAULT_PROPOSAL_TIMEOUT, HostDisk, MembershipStatusReport, MembershipStepOutcome,
    OidcFileConfig, OidcFileProvider, OidcRuntime, SCHEMA_VERSION_FILE, SlotMembershipStatus,
    SystemClock, all_route_slots, check_or_init_schema_version, write_cluster_seed,
};
pub use phase4::{AppQueryBackend, AppRulesBackend, Phase4Runtime, run_rules_pass_once};
pub use phase5::{
    AppArtifactsBackend, AppConsoleBackend, AppWorkflowBackend, Phase5Runtime, backup_ops,
    discover_symbolicate_bin, run_outbox_pass_once,
};
pub use registry_store::ControlRegistryStore;
pub use tls::{
    EarlyHttpsListener, HttpsResponse, ensure_local_tls, https_request, is_key_mode_private,
    prepare_private_dir, probe_https_readyz, refuse_legacy_volume_layout,
};
