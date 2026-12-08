// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Application node lifecycle (`AppCore`), 1-voter single mode (`PR-6`, `D3-2`), 3-voter mTLS
//! distributed mode (`PeerTransport`), `ControlDomain`, `AuthService`, `DiskWatchdog`,
//! `PressureTracker`, schema version gating, and one-time `bootstrap.token` management.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sp_auth::config::NodeConfig;
use sp_auth::oidc::{OidcDiscovery, OidcProviderMapping, PendingOidcStore, TrustedProxySelector};
use sp_auth::password::PasswordParams;
use sp_auth::seal::EnvelopeKey;
use sp_auth::service::{AuthService, AuthStore};
use sp_auth::session::{SessionConfig, ThrottleConfig};
use sp_auth::token::BootstrapTokenRecord;
use sp_auth::{Permission, Scope};
use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::retry::RetryConfig;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_durablefs::DurableDisk;
use sp_httpapi::live_sse::LiveSseConfig;
use sp_httpapi::uibundle::UiBundle;
use sp_ingest::CapturePolicySigner;
use sp_model::{
    Cause, Ctx, Cursor, Fault, Id, InvalidReason, NormalizedBatch, Outcome, Receipt, Refusal,
    RouteSlot, Signal,
};
use sp_replica::engine::{
    DiskOpKind, DomainName, GroupIoWork, GroupOutEvent, NodeReadiness, ReplicatedGroup,
    ReplicatedGroupConfig, ReplicatedNode, ScannedRow, StepOutput, WatchdogConfig,
};
use sp_replica::membership::MembershipController;
use sp_replica::net::{
    FrameKind, OutboundFrame, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, PeerRole,
    PeerTlsPolicy, PeerTransport, PeerTransportConfig, TlsMaterial, decode_raft_message,
    extract_peer_identity,
};
use sp_replica::node::TICK_INTERVAL;
use sp_replica::seam::RngTimeouts;
use sp_replica::snapshot::{ControlMembership, MemberRecord, MemberRole};
use sp_sim::{Clock, Mono, Rng, Seed, SimRng, Wall};
use sp_storage::live::{Feed, SubscribeRequest, ViewSubscribeSource, subscribe_views};
use sp_storage::meta::ReceiptKey;
use sp_storage::pressure::PressureTracker;
use sp_storage::scan::ReadLimits;
use sp_storage::slots::SlotPool;
use sp_storage::store::SharedCrash;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::crypto::{InstallKeys, OsRng, hex_encode, write_private_file};
use crate::error::{AppError, SCHEMA_VERSION_CURRENT, SCHEMA_VERSION_MIN};
use crate::freshness::FreshnessTracker;
use crate::links::SetLinkTargetStore;
use crate::registry_store::ControlRegistryStore;

/// File name storing the one-time bootstrap token (mode `0600`, deleted once consumed).
pub const BOOTSTRAP_TOKEN_FILE: &str = "bootstrap.token";
/// File name storing the node's on-disk schema version marker.
pub const SCHEMA_VERSION_FILE: &str = "SCHEMA_VERSION";
/// Default maximum time to wait for a durable Raft proposal commit.
pub const DEFAULT_PROPOSAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Default live feed slot pool capacity.
pub const DEFAULT_LIVE_SLOTS: usize = 256;

/// Real host monotonic + wall clock implementing [`sp_sim::Clock`].
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_mono(&self) -> Mono {
        let ns = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Mono::from_nanos(ns)
    }

    fn now_wall(&self) -> Wall {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Wall::from_nanos(ns)
    }
}

/// Operating topology of a Soundpost server process (`D3-2`, `D3-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppMode {
    /// Single-host mode: 1-voter Raft groups (`[1]`, PR-6) with local HTTPS + embedded UI.
    Single,
    /// Distributed mode: 3-voter mTLS Raft cluster via `PeerTransport`.
    Distributed,
}

impl AppMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            AppMode::Single => "single",
            AppMode::Distributed => "distributed",
        }
    }
}

/// Optional OIDC provider file entry loaded from `--oidc-config`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcFileProvider {
    pub org_id: String,
    pub provider_id: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    #[serde(default)]
    pub authorization_endpoint: String,
    #[serde(default)]
    pub token_endpoint: String,
    #[serde(default)]
    pub jwks_uri: String,
    #[serde(default)]
    pub require_verified_email: bool,
    #[serde(default)]
    pub subject_map: BTreeMap<String, String>,
}

/// Root JSON document accepted by `--oidc-config`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OidcFileConfig {
    #[serde(default)]
    pub providers: Vec<OidcFileProvider>,
}

/// Loaded OIDC runtime state (providers, optional client secrets, optional custom CA PEM, and
/// pending PKCE state store).
pub struct OidcRuntime {
    pub providers: BTreeMap<(Id, String), (OidcProviderMapping, OidcDiscovery)>,
    pub client_secrets: BTreeMap<(Id, String), String>,
    pub extra_ca_pem: Option<Vec<u8>>,
    pub state_store: PendingOidcStore,
}

impl OidcRuntime {
    pub fn empty() -> Self {
        Self {
            providers: BTreeMap::new(),
            client_secrets: BTreeMap::new(),
            extra_ca_pem: None,
            state_store: PendingOidcStore::default(),
        }
    }

    pub fn load_file(path: &Path) -> Result<Self, AppError> {
        let raw = std::fs::read_to_string(path)?;
        let parsed: OidcFileConfig = serde_json::from_str(&raw)
            .map_err(|e| AppError::InvalidConfig(format!("invalid oidc config JSON: {e}")))?;
        let mut rt = Self::empty();
        for p in parsed.providers {
            let org_id: Id = p.org_id.parse().map_err(|_| {
                AppError::InvalidConfig(format!("invalid oidc org_id: {}", p.org_id))
            })?;
            let disc = OidcDiscovery {
                issuer: p.issuer.clone(),
                authorization_endpoint: p.authorization_endpoint.clone(),
                token_endpoint: p.token_endpoint.clone(),
                jwks_uri: p.jwks_uri.clone(),
                id_token_signing_alg_values_supported: vec![
                    "RS256".to_owned(),
                    "ES256".to_owned(),
                    "EdDSA".to_owned(),
                ],
            };
            let mut subject_to_user = BTreeMap::new();
            for (sub, uid_str) in p.subject_map {
                let uid: Id = uid_str.parse().map_err(|_| {
                    AppError::InvalidConfig(format!("invalid oidc mapped user {uid_str}"))
                })?;
                subject_to_user.insert(sub, uid);
            }
            let mapping = OidcProviderMapping {
                provider_id: p.provider_id.clone(),
                org_id,
                issuer: p.issuer,
                client_id: p.client_id,
                redirect_uri: p.redirect_uri,
                require_email_verified: p.require_verified_email,
                subject_to_user,
                group_to_teams: BTreeMap::new(),
            };
            if let Some(secret) = p.client_secret
                && !secret.is_empty()
            {
                rt.client_secrets
                    .insert((org_id, p.provider_id.clone()), secret);
            }
            rt.providers
                .insert((org_id, p.provider_id), (mapping, disc));
        }
        Ok(rt)
    }
}

/// Configuration for opening an [`AppCore`].
#[derive(Clone, Debug)]
pub struct AppConfig {
    pub mode: AppMode,
    pub data_dir: PathBuf,
    pub slots: Vec<RouteSlot>,
    pub node_id: u64,
    pub incarnation: u64,
    pub cluster_config: Option<NodeConfig>,
    pub oidc_config_path: Option<PathBuf>,
    pub trusted_proxies: TrustedProxySelector,
    pub web_dir: Option<PathBuf>,
    pub version: String,
    pub password_params: PasswordParams,
    pub segment_bytes: u64,
    pub cut_every: u64,
    pub watchdog: WatchdogConfig,
    pub acknowledge_uncertain: bool,
    pub live_sse: LiveSseConfig,
    pub proposal_timeout: Duration,
    pub symbolicate_bin: Option<PathBuf>,
    pub symbolicate_cgroup_root: Option<PathBuf>,
    pub worker_interval: Duration,
    pub notify_egress_allow: Vec<String>,
    pub notify_ca_file: Option<PathBuf>,
    pub notify_send_timeout: Duration,
}

impl AppConfig {
    /// Production-default single-mode configuration hosting all 64 slots (`D3-2`).
    pub fn single(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            mode: AppMode::Single,
            data_dir: data_dir.into(),
            slots: all_route_slots(),
            node_id: 1,
            incarnation: 1,
            cluster_config: None,
            oidc_config_path: None,
            trusted_proxies: TrustedProxySelector::default(),
            web_dir: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            password_params: PasswordParams::PRODUCTION,
            segment_bytes: 16 * 1024 * 1024,
            cut_every: 1024,
            watchdog: WatchdogConfig::default(),
            acknowledge_uncertain: false,
            live_sse: LiveSseConfig::default(),
            proposal_timeout: DEFAULT_PROPOSAL_TIMEOUT,
            symbolicate_bin: None,
            symbolicate_cgroup_root: None,
            worker_interval: Duration::from_secs(5),
            notify_egress_allow: Vec::new(),
            notify_ca_file: None,
            notify_send_timeout: Duration::from_secs(5),
        }
    }

    /// Distributed-mode configuration bound to a rendered [`NodeConfig`].
    pub fn distributed(data_dir: impl Into<PathBuf>, cluster_config: NodeConfig) -> Self {
        let node_id = cluster_config.node_id;
        Self {
            mode: AppMode::Distributed,
            data_dir: data_dir.into(),
            slots: all_route_slots(),
            node_id,
            incarnation: 1,
            cluster_config: Some(cluster_config),
            oidc_config_path: None,
            trusted_proxies: TrustedProxySelector::default(),
            web_dir: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            password_params: PasswordParams::PRODUCTION,
            segment_bytes: 16 * 1024 * 1024,
            cut_every: 1024,
            watchdog: WatchdogConfig::default(),
            acknowledge_uncertain: false,
            live_sse: LiveSseConfig::default(),
            proposal_timeout: DEFAULT_PROPOSAL_TIMEOUT,
            symbolicate_bin: None,
            symbolicate_cgroup_root: None,
            worker_interval: Duration::from_secs(5),
            notify_egress_allow: Vec::new(),
            notify_ca_file: None,
            notify_send_timeout: Duration::from_secs(5),
        }
    }
}

/// Returns all 64 canonical [`RouteSlot`]s (`0..64`).
pub fn all_route_slots() -> Vec<RouteSlot> {
    (0..sp_model::ROUTE_SLOTS)
        .map(|i| RouteSlot::new(i).expect("valid route slot"))
        .collect()
}

/// Snapshot of a single hosted Raft slot's membership state (served via `membership.sock`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotMembershipStatus {
    pub slot: u16,
    pub group: String,
    pub term: u64,
    pub leader: u64,
    pub is_leader: bool,
    pub committed_index: u64,
    pub applied_index: u64,
    pub voters: Vec<u64>,
    pub learners: Vec<u64>,
    pub in_joint: bool,
    pub latched: bool,
}

/// Node-wide membership status report served by `<data-dir>/membership.sock` (`GET /status`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MembershipStatusReport {
    pub mode: String,
    pub node_id: u64,
    pub incarnation: u64,
    pub peer_listen: Option<String>,
    pub ready: bool,
    pub groups: Vec<SlotMembershipStatus>,
}

/// Outcome of a membership mutation (`add-learner` / `replace`) submitted via `membership.sock`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MembershipStepOutcome {
    pub ok: bool,
    pub action: String,
    pub slot: u16,
    pub voters: Vec<u64>,
    pub learners: Vec<u64>,
    pub message: String,
}

/// Durable cluster seed written by `soundpost cluster-seed`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterSeedFile {
    pub format_version: u16,
    pub cluster_id: String,
    pub control_group: String,
    pub seed_hex: String,
}

/// Generates and atomically writes a cluster seed file with mode `0600`.
pub fn write_cluster_seed(out_path: &Path) -> Result<ClusterSeedFile, AppError> {
    let mut rng = OsRng;
    let mut seed_bytes = [0u8; 32];
    rng.fill_bytes(&mut seed_bytes);
    let seed = ClusterSeedFile {
        format_version: 1,
        cluster_id: rng.random_id().to_string(),
        control_group: rng.random_id().to_string(),
        seed_hex: hex_encode(&seed_bytes),
    };
    let mut json = serde_json::to_vec_pretty(&seed)
        .map_err(|e| AppError::InvalidConfig(format!("encode cluster seed: {e}")))?;
    json.push(b'\n');
    write_private_file(out_path, &json, 0o600)?;
    Ok(seed)
}

/// Verifies or initializes `<data-dir>/SCHEMA_VERSION`.
pub fn check_or_init_schema_version(data_dir: &Path) -> Result<u8, AppError> {
    let path = data_dir.join(SCHEMA_VERSION_FILE);
    if !path.exists() {
        write_private_file(
            &path,
            format!("{SCHEMA_VERSION_CURRENT}\n").as_bytes(),
            0o600,
        )?;
        return Ok(SCHEMA_VERSION_CURRENT);
    }
    let raw = std::fs::read_to_string(&path)?;
    let observed: u8 = raw.trim().parse().map_err(|_| {
        AppError::InvalidConfig(format!(
            "invalid schema version marker in {}",
            path.display()
        ))
    })?;
    if observed > SCHEMA_VERSION_CURRENT {
        return Err(AppError::SchemaNewer { observed });
    }
    if observed < SCHEMA_VERSION_MIN {
        return Err(AppError::SchemaOld { observed });
    }
    Ok(observed)
}

type ScanSignalReply = oneshot::Sender<Result<(Vec<ScannedRow>, Vec<Cursor>), Fault>>;

/// Commands delivered from callers to the single-owner Raft driver task.
enum DriverCmd {
    Propose {
        slot: RouteSlot,
        token: u64,
        scope: Box<Scope>,
        batch: Box<NormalizedBatch>,
        required_control_index: u64,
        reply: oneshot::Sender<Outcome<Receipt>>,
    },
    ProposalDeadline {
        slot: RouteSlot,
        token: u64,
    },
    LookupReceipt {
        slot: RouteSlot,
        key: ReceiptKey,
        reply: oneshot::Sender<Result<Option<sp_storage::meta::Receipt>, Fault>>,
    },
    ScanSignal {
        scope: Box<Scope>,
        projects: Vec<Id>,
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
        now_wall_ns: u64,
        reply: ScanSignalReply,
    },
    MembershipStatus {
        reply: oneshot::Sender<Vec<SlotMembershipStatus>>,
    },
    AddLearner {
        slot: RouteSlot,
        learner_id: u64,
        peer_addr: Option<SocketAddr>,
        incarnation: u64,
        reply: oneshot::Sender<Result<MembershipStepOutcome, AppError>>,
    },
    ReplaceVoter {
        slot: RouteSlot,
        old_voter: u64,
        new_learner: u64,
        node_of: BTreeMap<u64, u64>,
        reply: oneshot::Sender<Result<MembershipStepOutcome, AppError>>,
    },
    ControlLatched(bool),
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Live application runtime hosting storage, replication, control, auth, ingest, live SSE,
/// link resolution, freshness tracking, and UI shell (`D3-2`, `C04-2`, `D6-13`).
pub struct AppCore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub config: AppConfig,
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub keys: InstallKeys,
    pub policy_signer: Arc<CapturePolicySigner>,
    pub control: Arc<Mutex<ControlDomain<D>>>,
    pub auth: Arc<Mutex<AuthService<ControlRegistryStore<D>>>>,
    pub oidc: Arc<Mutex<OidcRuntime>>,
    pub freshness: Arc<Mutex<FreshnessTracker>>,
    pub links: Arc<Mutex<SetLinkTargetStore>>,
    pub ui_bundle: Arc<UiBundle>,
    pub live_slots: Arc<SlotPool>,
    live_sources: Vec<ViewSubscribeSource>,
    driver_tx: mpsc::UnboundedSender<DriverCmd>,
    driver_handle: Mutex<Option<JoinHandle<()>>>,
    next_token: AtomicU64,
    readiness_snapshot: Arc<Mutex<NodeReadiness>>,
    peer_listen_addr: Option<SocketAddr>,
    pub startup_hold: Arc<AtomicBool>,
    pub schema_refused: Arc<AtomicBool>,
    pub starting: Arc<AtomicBool>,
    pub closing: Arc<AtomicBool>,
    pub has_bootstrap_token_file: AtomicBool,
    pub allowed_origins_cache: Arc<Mutex<BTreeSet<String>>>,
    pub control_group_id: Id,
    pub phase4: Arc<crate::phase4::Phase4Runtime>,
    pub phase5: Arc<crate::phase5::Phase5Runtime<D>>,
}

impl<D> AppCore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    /// Opens an [`AppCore`] using `make_disk` to construct a fresh `D` per independent write
    /// domain (control + each hosted data slot).
    pub async fn open_with_disk<F>(
        config: AppConfig,
        mut make_disk: F,
        pressure_tracker: Option<PressureTracker>,
    ) -> Result<Arc<Self>, AppError>
    where
        F: FnMut(&Path) -> Result<D, AppError>,
    {
        std::fs::create_dir_all(&config.data_dir)?;
        check_or_init_schema_version(&config.data_dir)?;

        let keys = InstallKeys::load_or_create(&config.data_dir)?;
        let policy_signer = Arc::new(keys.policy_signer()?);

        let ui_bundle = match &config.web_dir {
            Some(dir) => UiBundle::from_dir(dir).map_err(|e| {
                AppError::InvalidConfig(format!("invalid --web-dir {}: {e}", dir.display()))
            })?,
            None => UiBundle::builtin(),
        };

        let oidc = match &config.oidc_config_path {
            Some(path) => OidcRuntime::load_file(path)?,
            None => OidcRuntime::empty(),
        };

        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock::new());

        // 1. Open or create durable ControlDomain under `<data-dir>/control`.
        let control_dir = config.data_dir.join("control");
        std::fs::create_dir_all(&control_dir)?;

        let (cluster_id, control_group) = load_or_derive_cluster_identity(&config, &keys)?;
        let ctl_identity = ControlIdentity::new(
            cluster_id,
            config.node_id,
            config.incarnation,
            control_group,
        );
        let ctl_cfg = ControlDomainConfig {
            identity: ctl_identity,
            retry: RetryConfig::default(),
            cut: ControlCutPolicy::default(),
            segment_bytes: config.segment_bytes,
            initial_layout: None,
        };
        let control_disk = make_disk(&control_dir)?;
        let control_rel = Path::new("domain");
        let control_domain = if control_dir.join(control_rel).join("CONTROL_ID").exists() {
            let (dom, _report) = ControlDomain::open_existing(control_disk, control_rel, ctl_cfg)?;
            dom
        } else {
            ControlDomain::create(control_disk, control_rel, ctl_cfg)?
        };
        // PR-5: Publish initial authority snapshot from durable ControlState so data groups see
        // the live applied watermark immediately on open.
        control_domain
            .authority()
            .publish_from_state(control_domain.state());
        let authority_cell = control_domain.authority().storage_cell();

        let control = Arc::new(Mutex::new(control_domain));

        // 2. Hydrate durable ControlRegistryStore + AuthService.
        let store = ControlRegistryStore::open(control.clone(), clock.clone());
        let token_hash_key = keys.token_hash_key()?;
        let mut auth_svc = AuthService::new(
            store,
            token_hash_key,
            SessionConfig::default(),
            ThrottleConfig::default(),
        )
        .with_password_params(config.password_params);

        // 3. Provision one-time bootstrap.token (mode 0600, NEVER logged) if unbootstrapped.
        let mut has_bootstrap_file = false;
        let bs_path = config.data_dir.join(BOOTSTRAP_TOKEN_FILE);
        let needs_bootstrap = auth_svc.store().get_bootstrap_record().is_none();
        if needs_bootstrap {
            let mut rng = OsRng;
            let (raw_token, record) =
                BootstrapTokenRecord::generate(auth_svc.token_hash_key(), &mut rng)
                    .map_err(|e| AppError::InvalidConfig(format!("bootstrap token: {e}")))?;
            auth_svc.store_mut().put_bootstrap(record)?;
            write_private_file(&bs_path, raw_token.expose().as_bytes(), 0o600)?;
            has_bootstrap_file = true;
        } else if auth_svc
            .store()
            .get_bootstrap_record()
            .is_some_and(BootstrapTokenRecord::is_consumed)
        {
            let _ = std::fs::remove_file(&bs_path);
        } else if bs_path.exists() {
            has_bootstrap_file = true;
        }

        // Cache initial browser allowed origins from hydrated sources.
        let mut initial_origins = BTreeSet::new();
        {
            let ctl = control.lock().unwrap_or_else(PoisonError::into_inner);
            for src in ctl.state().registry().sources().values() {
                if !src.revoked {
                    for o in &src.allowed_origins {
                        initial_origins.insert(o.clone());
                    }
                }
            }
        }

        // 4. Optional distributed mTLS PeerTransport.
        let (transport, peer_listen_addr, voters, peer_map) = match config.mode {
            AppMode::Single => (None, None, vec![config.node_id], BTreeMap::new()),
            AppMode::Distributed => {
                let nc = config.cluster_config.as_ref().ok_or_else(|| {
                    AppError::InvalidConfig(
                        "--cluster-config is required in distributed mode".to_owned(),
                    )
                })?;
                let (tr, listen_addr, voters, peers) =
                    bind_distributed_transport(nc, config.incarnation).await?;
                (Some(Arc::new(tr)), Some(listen_addr), voters, peers)
            }
        };

        // 5. Open ReplicatedNode + all configured ReplicatedGroups.
        let slots_root = config.data_dir.join("slots");
        std::fs::create_dir_all(&slots_root)?;

        let mut rep_node =
            ReplicatedNode::with_watchdog(config.node_id, authority_cell.clone(), config.watchdog);
        if let Some(pt) = pressure_tracker {
            rep_node.attach_pressure_tracker(pt);
        }

        let mut controllers: BTreeMap<RouteSlot, MembershipController> = BTreeMap::new();
        let mut live_sources: Vec<ViewSubscribeSource> = Vec::with_capacity(config.slots.len());
        let mut group_id_to_slot: BTreeMap<u128, RouteSlot> = BTreeMap::new();

        for &slot in &config.slots {
            let slot_dir = slots_root.join(format!("slot-{:02}", slot.get()));
            std::fs::create_dir_all(&slot_dir)?;
            let slot_disk = make_disk(&slot_dir)?;
            let gcfg = ReplicatedGroupConfig {
                slot,
                raft_id: config.node_id,
                voters: voters.clone(),
                incarnation: config.incarnation,
                owner_generation: 1,
                segment_bytes: config.segment_bytes,
                cut_every: config.cut_every,
                domain_name: format!("slot-{:02}", slot.get()),
                acknowledge: config.acknowledge_uncertain,
            };
            let seed =
                Seed(0x5350_0000_0000_0000u64 ^ (config.node_id << 16) ^ u64::from(slot.get()));
            let timeouts = Box::new(RngTimeouts::new(SimRng::new(seed)));
            let (mut group, init_step) = ReplicatedGroup::open(
                slot_disk,
                "group",
                &gcfg,
                Some(authority_cell.clone()),
                timeouts,
                SharedCrash::none(),
            )?;

            // Drain any initial recovery I/O.
            drain_group_io_inline(&mut group, init_step, clock.as_ref());

            // In Single mode (1-voter PR-6), immediately elect this voter so the node is ready
            // to serve durable commits right away without waiting for an election timeout.
            if config.mode == AppMode::Single && !group.is_leader() {
                let step = group.campaign(Some(clock.as_ref()));
                drain_group_io_inline(&mut group, step, clock.as_ref());
            }

            live_sources.push(ViewSubscribeSource {
                group: group.group(),
                cell: group.cell().clone(),
                source: group.source().clone(),
                deny: group.deny().clone(),
            });
            group_id_to_slot.insert(u128::from(group.wal_group()), slot);
            controllers.insert(slot, MembershipController::new(group.wal_group()));
            rep_node.insert_group(group);
        }

        let initial_readiness = rep_node.node_readiness();
        let readiness_snapshot = Arc::new(Mutex::new(initial_readiness));
        let freshness = Arc::new(Mutex::new(FreshnessTracker::new()));

        // Seed freshness tracker cursors from recovered groups.
        {
            let mut fr = freshness.lock().unwrap_or_else(PoisonError::into_inner);
            for (slot, g) in rep_node.slots() {
                let pub_idx = g.published_index();
                fr.update_cursors(slot, g.committed_index().max(pub_idx), pub_idx, pub_idx);
            }
        }

        let (driver_tx, driver_rx) = mpsc::unbounded_channel();
        let closing = Arc::new(AtomicBool::new(false));
        let driver_handle = spawn_raft_driver(
            rep_node,
            controllers,
            group_id_to_slot,
            transport,
            peer_map,
            driver_rx,
            clock.clone(),
            readiness_snapshot.clone(),
            freshness.clone(),
            closing.clone(),
            config.mode == AppMode::Distributed
                && config
                    .cluster_config
                    .as_ref()
                    .is_some_and(|nc| nc.initial_leader == config.node_id),
        );

        let auth = Arc::new(Mutex::new(auth_svc));
        let artifacts_root = config.data_dir.join("artifacts_store");
        std::fs::create_dir_all(artifacts_root.join("artifacts"))?;
        let artifacts_disk = make_disk(&artifacts_root)?;
        let p5_envelope_key = crate::crypto::decode_hex_32(&keys.envelope_key_hex)?;
        let phase5 = crate::phase5::Phase5Runtime::open(
            &config.data_dir,
            p5_envelope_key,
            artifacts_disk,
            control.clone(),
            auth.clone(),
            clock.clone(),
            config.symbolicate_bin.as_deref(),
            config.symbolicate_cgroup_root.clone(),
        )?;
        let worker_interval = config.worker_interval;

        let phase4 = Arc::new(crate::phase4::Phase4Runtime::open(&config.data_dir));
        let core = Arc::new(Self {
            config,
            clock,
            keys,
            policy_signer,
            control,
            auth,
            oidc: Arc::new(Mutex::new(oidc)),
            freshness,
            links: Arc::new(Mutex::new(SetLinkTargetStore::new())),
            ui_bundle,
            live_slots: SlotPool::new(DEFAULT_LIVE_SLOTS),
            live_sources,
            driver_tx,
            driver_handle: Mutex::new(Some(driver_handle)),
            next_token: AtomicU64::new(1),
            readiness_snapshot,
            peer_listen_addr,
            startup_hold: Arc::new(AtomicBool::new(false)),
            schema_refused: Arc::new(AtomicBool::new(false)),
            starting: Arc::new(AtomicBool::new(false)),
            closing,
            has_bootstrap_token_file: AtomicBool::new(has_bootstrap_file),
            allowed_origins_cache: Arc::new(Mutex::new(initial_origins)),
            control_group_id: control_group,
            phase4,
            phase5,
        });
        let outbox_task = crate::phase5::spawn_outbox_worker(core.clone(), worker_interval);
        *core
            .phase5
            .outbox_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(outbox_task);
        let rules_task = crate::phase4::spawn_rules_worker(core.clone(), worker_interval);
        *core
            .phase4
            .rules_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(rules_task);
        Ok(core)
    }

    /// Removes `<data-dir>/bootstrap.token` after bootstrap succeeds.
    pub fn remove_bootstrap_token_file(&self) {
        let bs_path = self.config.data_dir.join(BOOTSTRAP_TOKEN_FILE);
        let _ = std::fs::remove_file(bs_path);
        self.has_bootstrap_token_file
            .store(false, Ordering::Release);
    }

    /// Returns the latest non-blocking [`NodeReadiness`] snapshot without touching disk.
    pub fn node_readiness(&self) -> NodeReadiness {
        self.readiness_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the bound peer transport listen address (in distributed mode).
    pub fn peer_listen_addr(&self) -> Option<SocketAddr> {
        self.peer_listen_addr
    }

    /// Re-synchronizes the auth store projection from durable `ControlDomain` and publishes
    /// the latest PR-5 `AuthorityView` immediately.
    pub fn sync_control_to_auth(&self) {
        let latched = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.authority().publish_from_state(ctl.state());
            // Refresh browser origin allowlist cache.
            let mut origins = self
                .allowed_origins_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            origins.clear();
            for src in ctl.state().registry().sources().values() {
                if !src.revoked {
                    for o in &src.allowed_origins {
                        origins.insert(o.clone());
                    }
                }
            }
            ctl.is_latched()
        };
        if latched {
            let _ = self.driver_tx.send(DriverCmd::ControlLatched(true));
        }
        let mut auth = self.auth.lock().unwrap_or_else(PoisonError::into_inner);
        auth.store_mut().hydrate_from_control();
    }

    /// Commits a control-plane [`Body`] durably via [`ControlDomain`] and refreshes authority.
    pub fn commit_control_command(
        &self,
        scope: CommandScope,
        precondition: Precondition,
        body: Body,
    ) -> Result<sp_control::command::CommandResult, Fault> {
        self.commit_control_command_checked(OsRng.random_id(), None, scope, precondition, body)
    }

    /// Atomically verifies an optional `expected_revision` under the control lock, commits `body`
    /// with caller-supplied idempotency `cmd_id` durably via [`ControlDomain`], and refreshes
    /// authority (`O56-1`).
    pub fn commit_control_command_checked(
        &self,
        cmd_id: Id,
        expected_revision: Option<u64>,
        scope: CommandScope,
        precondition: Precondition,
        body: Body,
    ) -> Result<sp_control::command::CommandResult, Fault> {
        let now_ns = i64::try_from(self.clock.now_wall().as_nanos()).unwrap_or(i64::MAX);
        let cmd = Command {
            id: cmd_id,
            issued_at_ns: now_ns,
            scope,
            precondition,
            body,
        };
        let outcome = {
            let mut ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(expected) = expected_revision
                && ctl.state().applied_index() != expected
            {
                return Err(Fault::from(Cause::Conflict));
            }
            let (out, _cut) = ctl
                .commit_command(cmd, now_ns, 1)
                .map_err(|e| e.to_fault())?;
            ctl.authority().publish_from_state(ctl.state());
            out
        };
        self.sync_control_to_auth();
        match outcome {
            Outcome::Applied(res) => Ok(res),
            Outcome::NotCommitted(u) => Err(*u.fault()),
            Outcome::Ambiguous(u) => Err(*u.fault()),
            Outcome::AppliedRejected(r) => Err(*r.fault()),
        }
    }

    /// Returns the current applied control index (monotonic watermark).
    pub fn control_applied_index(&self) -> u64 {
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        ctl.state().applied_index()
    }

    /// Durably proposes a validated [`NormalizedBatch`] to `slot`'s Raft group and waits for the
    /// quorum + Safe ReadIndex release gate to return a [`Receipt`].
    pub async fn propose_batch_durable(
        &self,
        slot: RouteSlot,
        scope: Scope,
        batch: NormalizedBatch,
        required_control_index: u64,
    ) -> Outcome<Receipt> {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if self
            .driver_tx
            .send(DriverCmd::Propose {
                slot,
                token,
                scope: Box::new(scope),
                batch: Box::new(batch),
                required_control_index,
                reply: tx,
            })
            .is_err()
        {
            return Outcome::not_committed(Cause::Closing);
        }
        match tokio::time::timeout(self.config.proposal_timeout, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Outcome::ambiguous(Cause::Closing),
            Err(_) => {
                let _ = self
                    .driver_tx
                    .send(DriverCmd::ProposalDeadline { slot, token });
                Outcome::ambiguous(Cause::RetryableRefusal(Refusal::Overloaded))
            }
        }
    }

    /// Looks up a previously committed receipt by `(org, project, source, producer, slot, batch_id)`
    /// without triggering re-admission or WAL writes (`C03-5`).
    pub async fn lookup_receipt_durable(
        &self,
        slot: RouteSlot,
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        batch_id: Id,
    ) -> Result<Option<sp_storage::meta::Receipt>, Fault> {
        let (tx, rx) = oneshot::channel();
        let key = ReceiptKey::new(org, project, source, producer, slot.get() as u8, batch_id)?;
        if self
            .driver_tx
            .send(DriverCmd::LookupReceipt {
                slot,
                key,
                reply: tx,
            })
            .is_err()
        {
            return Err(Fault::from(Cause::Closing));
        }
        rx.await.map_err(|_| Fault::from(Cause::Closing))?
    }

    /// Scans all hosted slots for `signal` records visible under `scope` across `projects`
    /// in `[start_ns, end_ns)` via [`ReplicatedNode::scan_slot_fenced`].
    pub async fn scan_signal_durable(
        &self,
        scope: &Scope,
        projects: &[Id],
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
    ) -> Result<(Vec<ScannedRow>, Vec<Cursor>), Fault> {
        let (tx, rx) = oneshot::channel();
        let now_wall_ns = self.clock.now_wall().as_nanos();
        if self
            .driver_tx
            .send(DriverCmd::ScanSignal {
                scope: Box::new(scope.clone()),
                projects: projects.to_vec(),
                signal,
                start_ns,
                end_ns,
                now_wall_ns,
                reply: tx,
            })
            .is_err()
        {
            return Err(Fault::from(Cause::Closing));
        }
        rx.await.map_err(|_| Fault::from(Cause::Closing))?
    }

    /// Opens a real pull-only [`sp_storage::live::Feed`] over the hosted groups' live `ViewCell`s.
    pub fn subscribe_live(
        &self,
        ctx: &Ctx,
        scope: &Scope,
        request: SubscribeRequest,
    ) -> Result<Feed, Fault> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Fault::from(Cause::Closing));
        }
        subscribe_views(
            self.live_sources.clone(),
            self.clock.clone(),
            self.closing.clone(),
            ReadLimits::default(),
            &self.live_slots,
            ctx,
            scope,
            request,
        )
    }

    /// Returns the envelope sealing key for TOTP secrets (`install-k1`).
    pub fn envelope_key(&self) -> Result<EnvelopeKey, AppError> {
        self.keys.envelope_key()
    }

    /// Authorizes an internal per-org worker principal (`O1-1`): strictly scoped to one org and
    /// never crosses org boundaries or grants instance admin.
    pub fn authorize_internal_worker(
        &self,
        org: Id,
        project: Id,
        permission: Permission,
    ) -> Result<Scope, Fault> {
        let auth = self.auth.lock().unwrap_or_else(PoisonError::into_inner);
        auth.authorize_worker(org, &[project], permission, self.clock.as_ref())
    }

    /// Queries the live Raft membership status of every hosted group (for `membership.sock`).
    pub async fn membership_status(&self) -> Result<MembershipStatusReport, AppError> {
        let (tx, rx) = oneshot::channel();
        self.driver_tx
            .send(DriverCmd::MembershipStatus { reply: tx })
            .map_err(|_| AppError::Membership("raft driver stopped".to_owned()))?;
        let groups = rx
            .await
            .map_err(|_| AppError::Membership("raft driver channel closed".to_owned()))?;
        let ready = self.node_readiness().is_ready();
        Ok(MembershipStatusReport {
            mode: self.config.mode.as_str().to_owned(),
            node_id: self.config.node_id,
            incarnation: self.config.incarnation,
            peer_listen: self.peer_listen_addr.map(|a| a.to_string()),
            ready,
            groups,
        })
    }

    /// Adds a learner to `slot`'s Raft group via [`MembershipController`] (`D7.2-9`).
    pub async fn membership_add_learner(
        &self,
        slot: RouteSlot,
        learner_id: u64,
        peer_addr: Option<SocketAddr>,
        incarnation: u64,
    ) -> Result<MembershipStepOutcome, AppError> {
        let (tx, rx) = oneshot::channel();
        self.driver_tx
            .send(DriverCmd::AddLearner {
                slot,
                learner_id,
                peer_addr,
                incarnation,
                reply: tx,
            })
            .map_err(|_| AppError::Membership("raft driver stopped".to_owned()))?;
        rx.await
            .map_err(|_| AppError::Membership("raft driver channel closed".to_owned()))?
    }

    /// Replaces `old_voter` with caught-up `new_learner` in `slot` via joint consensus (`D7.2-9`).
    pub async fn membership_replace_voter(
        &self,
        slot: RouteSlot,
        old_voter: u64,
        new_learner: u64,
        node_of: BTreeMap<u64, u64>,
    ) -> Result<MembershipStepOutcome, AppError> {
        let (tx, rx) = oneshot::channel();
        self.driver_tx
            .send(DriverCmd::ReplaceVoter {
                slot,
                old_voter,
                new_learner,
                node_of,
                reply: tx,
            })
            .map_err(|_| AppError::Membership("raft driver stopped".to_owned()))?;
        rx.await
            .map_err(|_| AppError::Membership("raft driver channel closed".to_owned()))?
    }

    /// Gracefully shuts down the Raft driver, peer transport, outbox/rules workers, and live feeds.
    pub async fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        let rules_h = self
            .phase4
            .rules_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(rh) = rules_h {
            rh.abort();
            let _ = tokio::time::timeout(Duration::from_secs(2), rh).await;
        }
        let outbox = self
            .phase5
            .outbox_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(oh) = outbox {
            oh.abort();
            let _ = tokio::time::timeout(Duration::from_secs(2), oh).await;
        }
        let (tx, rx) = oneshot::channel();
        if self
            .driver_tx
            .send(DriverCmd::Shutdown { reply: tx })
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(5), rx).await;
        }
        let handle = self
            .driver_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
    }
}

#[cfg(target_os = "linux")]
pub type HostDisk = sp_durablefs::LinuxDisk;

#[cfg(not(target_os = "linux"))]
pub type HostDisk = sp_sim::SimDisk;

#[cfg(target_os = "linux")]
impl AppCore<sp_durablefs::LinuxDisk> {
    /// Production Linux constructor over real [`sp_durablefs::LinuxDisk`] and
    /// [`sp_durablefs::LinuxPressureMeter`].
    pub async fn open_linux(config: AppConfig) -> Result<Arc<Self>, AppError> {
        let data_dir = config.data_dir.clone();
        std::fs::create_dir_all(&data_dir)?;
        let meter = Arc::new(sp_durablefs::LinuxPressureMeter::new(&data_dir));
        let pressure = PressureTracker::new(meter);
        Self::open_with_disk(
            config,
            |dir| sp_durablefs::LinuxDisk::new(dir).map_err(AppError::Io),
            Some(pressure),
        )
        .await
    }

    /// Host-default constructor (`LinuxDisk` + `LinuxPressureMeter` on Linux).
    pub async fn open_host(config: AppConfig) -> Result<Arc<Self>, AppError> {
        Self::open_linux(config).await
    }
}

#[cfg(not(target_os = "linux"))]
impl AppCore<sp_sim::SimDisk> {
    /// Host-default fallback constructor on non-Linux hosts.
    pub async fn open_host(config: AppConfig) -> Result<Arc<Self>, AppError> {
        Self::open_with_disk(config, |_dir| Ok(sp_sim::SimDisk::new()), None).await
    }
}

/// Loads cluster identity from `cluster_config.seed` if present, or derives a stable deterministic
/// single-host identity from `InstallKeys`.
fn load_or_derive_cluster_identity(
    config: &AppConfig,
    keys: &InstallKeys,
) -> Result<(Id, Id), AppError> {
    if let Some(ref nc) = config.cluster_config
        && !nc.seed.is_empty()
        && Path::new(&nc.seed).exists()
    {
        let raw = std::fs::read_to_string(&nc.seed)?;
        if let Ok(seed) = serde_json::from_str::<ClusterSeedFile>(&raw) {
            let cid: Id = seed
                .cluster_id
                .parse()
                .map_err(|_| AppError::InvalidConfig("invalid cluster_id in seed".to_owned()))?;
            let cg: Id = seed
                .control_group
                .parse()
                .map_err(|_| AppError::InvalidConfig("invalid control_group in seed".to_owned()))?;
            return Ok((cid, cg));
        }
        let h1 = sp_model::sha256(raw.as_bytes());
        let h2 = sp_model::sha256(&h1);
        let mut b1 = [0u8; 16];
        let mut b2 = [0u8; 16];
        b1.copy_from_slice(&h1[..16]);
        b2.copy_from_slice(&h2[..16]);
        b1[0] |= 1;
        b2[0] |= 1;
        return Ok((
            Id::from_bytes(b1).expect("nonzero"),
            Id::from_bytes(b2).expect("nonzero"),
        ));
    }
    let cid = keys.cluster_id()?;
    let h2 = sp_model::sha256(keys.cluster_id.as_bytes());
    let mut b2 = [0u8; 16];
    b2.copy_from_slice(&h2[..16]);
    b2[0] |= 1;
    Ok((cid, Id::from_bytes(b2).expect("nonzero")))
}

async fn bind_distributed_transport(
    nc: &NodeConfig,
    incarnation: u64,
) -> Result<
    (
        PeerTransport,
        SocketAddr,
        Vec<u64>,
        BTreeMap<u64, SocketAddr>,
    ),
    AppError,
> {
    let cert_pem = std::fs::read(&nc.certificate)?;
    let key_pem = std::fs::read(&nc.private_key)?;
    let ca_pem = std::fs::read(&nc.ca)?;

    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AppError::InvalidConfig(format!("parse peer cert PEM: {e}")))?;
    if cert_chain.is_empty() {
        return Err(AppError::InvalidConfig(
            "peer certificate PEM is empty".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|e| AppError::InvalidConfig(format!("parse peer private key PEM: {e}")))?;
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AppError::InvalidConfig(format!("parse peer CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(AppError::InvalidConfig("peer CA PEM is empty".to_owned()));
    }

    let peer_ident = extract_peer_identity(cert_chain[0].as_ref())
        .map_err(|e| AppError::InvalidConfig(format!("extract peer SPIFFE identity: {e}")))?;
    let tls_material = TlsMaterial {
        ca_cert_der: ca_certs[0].as_ref().to_vec(),
        node_cert_der: cert_chain[0].as_ref().to_vec(),
        node_key_der: key.secret_der().to_vec(),
    };
    let mut allowed_set = BTreeSet::new();
    for m in &nc.members.nodes {
        allowed_set.insert(m.id);
    }
    allowed_set.insert(nc.node_id);
    let tls_policy = PeerTlsPolicy {
        installation: peer_ident.installation,
        local_role: PeerRole::Peer,
        expected_remote_role: PeerRole::Peer,
        allowed_nodes: Arc::new(std::sync::RwLock::new(allowed_set)),
    };

    let bind_addr: SocketAddr = nc.peer_listen.parse().map_err(|e| {
        AppError::InvalidConfig(format!("invalid peer_listen {}: {e}", nc.peer_listen))
    })?;
    let pt_cfg = PeerTransportConfig::new(
        nc.node_id,
        incarnation,
        PeerRole::Peer,
        Seed(0x5054_0000_0000_0000u64 ^ nc.node_id),
    );
    let transport = PeerTransport::bind(bind_addr, pt_cfg, tls_material, tls_policy)
        .await
        .map_err(|e| AppError::InvalidConfig(format!("bind peer transport: {e}")))?;
    let local_addr = transport.local_addr();

    let mut voters = Vec::new();
    let mut peers = BTreeMap::new();
    for m in &nc.members.nodes {
        if !m.learner {
            voters.push(m.id);
        }
        if m.id != nc.node_id {
            let addr_str = m.address.strip_prefix("https://").unwrap_or(&m.address);
            if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                transport.set_expected_incarnation(m.id, incarnation);
                transport.add_peer(m.id, addr);
                peers.insert(m.id, addr);
            }
        }
    }
    if voters.is_empty() {
        voters.push(nc.node_id);
    }
    Ok((transport, local_addr, voters, peers))
}

fn drain_group_io_inline<D>(group: &mut ReplicatedGroup<D>, initial: StepOutput, clock: &dyn Clock)
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let mut queue = std::collections::VecDeque::from(initial.io);
    let mut guard = 0usize;
    while let Some(work) = queue.pop_front() {
        guard += 1;
        if guard > 256 {
            break;
        }
        let next = group.execute_io(work, clock);
        queue.extend(next.io);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_raft_driver<D>(
    mut node: ReplicatedNode<D>,
    mut controllers: BTreeMap<RouteSlot, MembershipController>,
    group_id_to_slot: BTreeMap<u128, RouteSlot>,
    transport: Option<Arc<PeerTransport>>,
    mut peer_map: BTreeMap<u64, SocketAddr>,
    mut cmd_rx: mpsc::UnboundedReceiver<DriverCmd>,
    clock: Arc<dyn Clock + Send + Sync>,
    readiness_snapshot: Arc<Mutex<NodeReadiness>>,
    freshness: Arc<Mutex<FreshnessTracker>>,
    closing: Arc<AtomicBool>,
    campaign_on_start: bool,
) -> JoinHandle<()>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut waiters: BTreeMap<(RouteSlot, u64), oneshot::Sender<Outcome<Receipt>>> =
            BTreeMap::new();
        let mut tick_interval = tokio::time::interval(TICK_INTERVAL);
        tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        if campaign_on_start {
            let slots: Vec<RouteSlot> = node.slots().map(|(s, _)| s).collect();
            for slot in slots {
                if let Some(group) = node.group_mut(slot) {
                    let step = group.campaign(Some(clock.as_ref()));
                    process_step_output(
                        &mut node,
                        slot,
                        step,
                        clock.as_ref(),
                        transport.as_deref(),
                        &mut waiters,
                        &mut controllers,
                        &freshness,
                    );
                }
            }
        }

        // Background receiver forwarding PeerTransport inbound frames into a channel so the
        // single-owner select! loop handles both DriverCmd and network frames cleanly.
        let (net_tx, mut net_rx) = mpsc::unbounded_channel();
        let net_task = transport.as_ref().map(|tr| {
            let tr_clone = tr.clone();
            tokio::spawn(async move {
                while let Some((frame, _peer)) = tr_clone.recv_authenticated().await {
                    if net_tx.send(frame).is_err() {
                        break;
                    }
                }
            })
        });

        loop {
            tokio::select! {
                _ = tick_interval.tick() => {
                    let now_ns = clock.now_mono().as_nanos();
                    let (_wd_status, wd_steps) = node.poll_watchdog_steps(now_ns);
                    for (slot, step) in wd_steps {
                        process_step_output(
                            &mut node,
                            slot,
                            step,
                            clock.as_ref(),
                            transport.as_deref(),
                            &mut waiters,
                            &mut controllers,
                            &freshness,
                        );
                    }
                    let _ = node.sample_pressure();
                    if let Some(tr) = transport.as_deref() {
                        for notice in tr.poll_notices() {
                            if let Some(&slot) = group_id_to_slot.get(&notice.group)
                                && let Some(group) = node.group_mut(slot)
                            {
                                let step = group.on_unreachable(notice.peer, Some(clock.as_ref()));
                                process_step_output(
                                    &mut node,
                                    slot,
                                    step,
                                    clock.as_ref(),
                                    Some(tr),
                                    &mut waiters,
                                    &mut controllers,
                                    &freshness,
                                );
                            }
                        }
                    }
                    let slots: Vec<RouteSlot> = node.slots().map(|(s, _)| s).collect();
                    for slot in slots {
                        if let Some(group) = node.group_mut(slot) {
                            let step = group.tick(Some(clock.as_ref()));
                            process_step_output(
                                &mut node,
                                slot,
                                step,
                                clock.as_ref(),
                                transport.as_deref(),
                                &mut waiters,
                                &mut controllers,
                                &freshness,
                            );
                        }
                    }
                    *readiness_snapshot
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = node.node_readiness();
                }

                Some(frame) = net_rx.recv() => {
                    if frame.kind == FrameKind::Raft
                        && let Some(&slot) = group_id_to_slot.get(&frame.group)
                        && let Ok(msg) = decode_raft_message(&frame.payload)
                        && let Some(group) = node.group_mut(slot)
                    {
                        let step = group.on_message(msg, Some(clock.as_ref()));
                        process_step_output(
                            &mut node,
                            slot,
                            step,
                            clock.as_ref(),
                            transport.as_deref(),
                            &mut waiters,
                            &mut controllers,
                            &freshness,
                        );
                    }
                }

                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    match cmd {
                        DriverCmd::Propose {
                            slot,
                            token,
                            scope,
                            batch,
                            required_control_index,
                            reply,
                        } => {
                            waiters.insert((slot, token), reply);
                            let step = node.propose_batch(
                                slot,
                                token,
                                &scope,
                                &batch,
                                required_control_index,
                                Some(clock.as_ref()),
                            );
                            process_step_output(
                                &mut node,
                                slot,
                                step,
                                clock.as_ref(),
                                transport.as_deref(),
                                &mut waiters,
                                &mut controllers,
                                &freshness,
                            );
                        }
                        DriverCmd::ProposalDeadline { slot, token } => {
                            waiters.remove(&(slot, token));
                            if let Some(group) = node.group_mut(slot) {
                                let step = group.on_proposal_deadline(token, Some(clock.as_ref()));
                                process_step_output(
                                    &mut node,
                                    slot,
                                    step,
                                    clock.as_ref(),
                                    transport.as_deref(),
                                    &mut waiters,
                                    &mut controllers,
                                    &freshness,
                                );
                            }
                        }
                        DriverCmd::LookupReceipt { slot, key, reply } => {
                            let res = match node.group_mut(slot) {
                                Some(g) => g.lookup_raw(&key),
                                None => Err(Fault::from(Cause::Invalid(InvalidReason::Route))),
                            };
                            let _ = reply.send(res);
                        }
                        DriverCmd::ScanSignal {
                            scope,
                            projects,
                            signal,
                            start_ns,
                            end_ns,
                            now_wall_ns,
                            reply,
                        } => {
                            let slots: Vec<RouteSlot> = node.slots().map(|(s, _)| s).collect();
                            let mut all_rows = Vec::new();
                            let mut watermarks = Vec::new();
                            let mut first_err: Option<Fault> = None;
                            for slot in slots {
                                match node.scan_slot_fenced(
                                    slot,
                                    0,
                                    &scope,
                                    &projects,
                                    signal,
                                    start_ns,
                                    end_ns,
                                    now_wall_ns,
                                ) {
                                    Ok((mut rows, wm)) => {
                                        all_rows.append(&mut rows);
                                        watermarks.push(Cursor {
                                            group: wm.group,
                                            index: wm.applied_index,
                                        });
                                    }
                                    Err(err) => {
                                        first_err = Some(err.fault());
                                        break;
                                    }
                                }
                            }
                            if let Some(f) = first_err {
                                let _ = reply.send(Err(f));
                            } else {
                                all_rows.sort_by_key(|r| (r.time_ns, r.slot.get(), r.index));
                                let _ = reply.send(Ok((all_rows, watermarks)));
                            }
                        }
                        DriverCmd::MembershipStatus { reply } => {
                            let statuses: Vec<SlotMembershipStatus> = node
                                .slots()
                                .map(|(slot, g)| {
                                    let (voters, learners) = g.conf_members();
                                    SlotMembershipStatus {
                                        slot: slot.get(),
                                        group: g.group().to_string(),
                                        term: g.term(),
                                        leader: g.leader_id(),
                                        is_leader: g.is_leader(),
                                        committed_index: g.committed_index(),
                                        applied_index: g.published_index(),
                                        voters,
                                        learners,
                                        in_joint: g.is_in_joint(),
                                        latched: g.is_latched(),
                                    }
                                })
                                .collect();
                            let _ = reply.send(statuses);
                        }
                        DriverCmd::AddLearner {
                            slot,
                            learner_id,
                            peer_addr,
                            incarnation,
                            reply,
                        } => {
                            if let (Some(tr), Some(addr)) = (transport.as_deref(), peer_addr) {
                                tr.set_expected_incarnation(learner_id, incarnation);
                                tr.add_peer(learner_id, addr);
                                peer_map.insert(learner_id, addr);
                            }
                            let res = handle_add_learner(
                                &mut node,
                                &mut controllers,
                                slot,
                                learner_id,
                                incarnation,
                                clock.as_ref(),
                                transport.as_deref(),
                                &mut waiters,
                                &freshness,
                            );
                            let _ = reply.send(res);
                        }
                        DriverCmd::ReplaceVoter {
                            slot,
                            old_voter,
                            new_learner,
                            node_of,
                            reply,
                        } => {
                            let res = handle_replace_voter(
                                &mut node,
                                &mut controllers,
                                slot,
                                old_voter,
                                new_learner,
                                &node_of,
                                clock.as_ref(),
                                transport.as_deref(),
                                &mut waiters,
                                &freshness,
                            );
                            let _ = reply.send(res);
                        }
                        DriverCmd::ControlLatched(latched) => {
                            node.set_control_latched(latched);
                            *readiness_snapshot
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = node.node_readiness();
                        }
                        DriverCmd::Shutdown { reply } => {
                            closing.store(true, Ordering::Release);
                            node.begin_close();
                            for (_, tx) in waiters.drain_all() {
                                let _ = tx.send(Outcome::ambiguous(Cause::Closing));
                            }
                            *readiness_snapshot
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = node.node_readiness();
                            let _ = reply.send(());
                            break;
                        }
                    }
                }
            }
        }

        if let Some(tr) = transport {
            tr.shutdown().await;
        }
        if let Some(h) = net_task {
            h.abort();
        }
        let _ = peer_map;
    })
}

trait DrainAll<K, V> {
    fn drain_all(&mut self) -> Vec<(K, V)>;
}

impl<K: Ord, V> DrainAll<K, V> for BTreeMap<K, V> {
    fn drain_all(&mut self) -> Vec<(K, V)> {
        core::mem::take(self).into_iter().collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn process_step_output<D>(
    node: &mut ReplicatedNode<D>,
    slot: RouteSlot,
    initial: StepOutput,
    clock: &dyn Clock,
    transport: Option<&PeerTransport>,
    waiters: &mut BTreeMap<(RouteSlot, u64), oneshot::Sender<Outcome<Receipt>>>,
    controllers: &mut BTreeMap<RouteSlot, MembershipController>,
    freshness: &Arc<Mutex<FreshnessTracker>>,
) where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let mut io_queue = std::collections::VecDeque::from(initial.io);
    let mut events_queue = std::collections::VecDeque::from(initial.events);
    let mut loops = 0usize;

    loop {
        while let Some(ev) = events_queue.pop_front() {
            match ev {
                GroupOutEvent::Send { to, message } => {
                    if let Some(tr) = transport
                        && let Some(group) = node.group(slot)
                        && let Ok(frame) = OutboundFrame::from_raft_message(
                            u128::from(group.wal_group()),
                            &message,
                        )
                    {
                        let _ = tr.send(to, frame);
                    }
                }
                GroupOutEvent::Reply { token, outcome } => {
                    if let Some(tx) = waiters.remove(&(slot, token)) {
                        let _ = tx.send(outcome);
                    }
                }
                GroupOutEvent::LeaderChanged { .. } => {
                    if let Some(ctrl) = controllers.get_mut(&slot)
                        && let Some(group) = node.group_mut(slot)
                    {
                        let leave = group.leave_joint_if_stuck(ctrl, Some(clock));
                        io_queue.extend(leave.io);
                        events_queue.extend(leave.events);
                    }
                }
                GroupOutEvent::Latched { .. }
                | GroupOutEvent::ReadReady { .. }
                | GroupOutEvent::ReadFailed { .. }
                | GroupOutEvent::Fence(_)
                | GroupOutEvent::FetchSnapshot { .. }
                | GroupOutEvent::Point(_) => {}
            }
        }

        let Some(work) = io_queue.pop_front() else {
            break;
        };
        loops += 1;
        if loops > 512 {
            break;
        }
        let op_kind = match &work {
            GroupIoWork::Wal(_) => DiskOpKind::Sync,
            GroupIoWork::Meta { .. } => DiskOpKind::Write,
            GroupIoWork::Cut(_) => DiskOpKind::Write,
        };
        let start_ns = clock.now_mono().as_nanos();
        let op_id = node.begin_disk_op(DomainName::slot(slot), op_kind, start_ns);
        let next = match node.group_mut(slot) {
            Some(group) => group.execute_io(work, clock),
            None => StepOutput::default(),
        };
        let end_ns = clock.now_mono().as_nanos();
        let (_, wd_out) = node.complete_disk_op_steps(op_id, end_ns);
        io_queue.extend(next.io);
        events_queue.extend(next.events);
        for (wd_slot, wd_step) in wd_out {
            if wd_slot == slot {
                io_queue.extend(wd_step.io);
                events_queue.extend(wd_step.events);
            }
        }
    }

    if let Some(g) = node.group(slot) {
        let committed = g.committed_index();
        let applied = g.published_index();
        let mut fr = freshness.lock().unwrap_or_else(PoisonError::into_inner);
        fr.update_cursors(slot, committed.max(applied), applied, applied);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_add_learner<D>(
    node: &mut ReplicatedNode<D>,
    controllers: &mut BTreeMap<RouteSlot, MembershipController>,
    slot: RouteSlot,
    learner_id: u64,
    incarnation: u64,
    clock: &dyn Clock,
    transport: Option<&PeerTransport>,
    waiters: &mut BTreeMap<(RouteSlot, u64), oneshot::Sender<Outcome<Receipt>>>,
    freshness: &Arc<Mutex<FreshnessTracker>>,
) -> Result<MembershipStepOutcome, AppError>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let Some(group) = node.group_mut(slot) else {
        return Err(AppError::Membership(format!(
            "slot {} not hosted",
            slot.get()
        )));
    };
    let mut membership = ControlMembership::new(group.group());
    let (voters, learners) = group.conf_members();
    for v in &voters {
        membership.upsert(MemberRecord {
            raft_id: *v,
            node_id: *v,
            incarnation: 1,
            role: MemberRole::Voter,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
    }
    for l in &learners {
        membership.upsert(MemberRecord {
            raft_id: *l,
            node_id: *l,
            incarnation: 1,
            role: MemberRole::BootstrappingLearner,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
        });
    }
    membership.upsert(MemberRecord {
        raft_id: learner_id,
        node_id: learner_id,
        incarnation,
        role: MemberRole::BootstrappingLearner,
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
    });

    let ctrl = controllers
        .entry(slot)
        .or_insert_with(|| MembershipController::new(group.wal_group()));
    let token = 900_000u64.saturating_add(learner_id);
    let step = group
        .propose_add_learner(ctrl, token, learner_id, &membership, Some(clock))
        .map_err(|e| AppError::Membership(e.to_string()))?;
    process_step_output(
        node,
        slot,
        step,
        clock,
        transport,
        waiters,
        controllers,
        freshness,
    );
    let (voters_after, learners_after) = node
        .group(slot)
        .map(ReplicatedGroup::conf_members)
        .unwrap_or_default();
    Ok(MembershipStepOutcome {
        ok: true,
        action: "add-learner".to_owned(),
        slot: slot.get(),
        voters: voters_after,
        learners: learners_after,
        message: format!("proposed learner {learner_id} on slot {}", slot.get()),
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_replace_voter<D>(
    node: &mut ReplicatedNode<D>,
    controllers: &mut BTreeMap<RouteSlot, MembershipController>,
    slot: RouteSlot,
    old_voter: u64,
    new_learner: u64,
    node_of: &BTreeMap<u64, u64>,
    clock: &dyn Clock,
    transport: Option<&PeerTransport>,
    waiters: &mut BTreeMap<(RouteSlot, u64), oneshot::Sender<Outcome<Receipt>>>,
    freshness: &Arc<Mutex<FreshnessTracker>>,
) -> Result<MembershipStepOutcome, AppError>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let Some(group) = node.group_mut(slot) else {
        return Err(AppError::Membership(format!(
            "slot {} not hosted",
            slot.get()
        )));
    };
    let ctrl = controllers
        .entry(slot)
        .or_insert_with(|| MembershipController::new(group.wal_group()));
    let token = 950_000u64.saturating_add(new_learner);
    let step = group
        .propose_replace_voter(ctrl, token, old_voter, new_learner, node_of, Some(clock))
        .map_err(|e| AppError::Membership(e.to_string()))?;
    process_step_output(
        node,
        slot,
        step,
        clock,
        transport,
        waiters,
        controllers,
        freshness,
    );
    let (voters_after, learners_after) = node
        .group(slot)
        .map(ReplicatedGroup::conf_members)
        .unwrap_or_default();
    Ok(MembershipStepOutcome {
        ok: true,
        action: "replace".to_owned(),
        slot: slot.get(),
        voters: voters_after,
        learners: learners_after,
        message: format!(
            "proposed replacing voter {old_voter} with learner {new_learner} on slot {}",
            slot.get()
        ),
    })
}
