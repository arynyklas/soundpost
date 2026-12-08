// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Background notification outbox delivery worker using strictly org-scoped internal worker
//! principals (`O1-1`), leader-fenced durable leases (`Body::ClaimOutboxIntent` /
//! `Body::CompleteOutboxIntent`), and SSRF-pinned `WebhookSender` (`C05-7`, `C08-2`, `C08-4`).

#![forbid(unsafe_code)]

use core::time::Duration;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sp_auth::Permission;
use sp_auth::egress::{EgressPolicy, IpCidr};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::workflow_ledger::{
    MAX_OUTBOX_ATTEMPTS, NotificationChannelKind, OutboxDeliveryOutcome, OutboxIntentRecord,
};
use sp_durablefs::DurableDisk;
use sp_model::Id;
use sp_workflow::notify::{
    DEFAULT_LEASE_TTL_NS, DeliveryOutcome, EgressDialer, EgressHttpError, MIN_WEBHOOK_SECRET_LEN,
    WebhookSender, sign_webhook,
};
use tokio::task::JoinHandle;

use crate::crypto::OsRng;
use crate::node::AppCore;

/// Spawns the periodic background outbox delivery worker task, terminating cleanly when
/// `core.closing` is set during [`AppCore::shutdown`].
pub fn spawn_outbox_worker<D>(core: Arc<AppCore<D>>, interval: Duration) -> JoinHandle<()>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let worker_id = OsRng.random_id();
    let tick_every = interval.clamp(Duration::from_millis(100), Duration::from_secs(1));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(tick_every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate tick so startup stays lightweight.
        ticker.tick().await;
        while !core.closing.load(Ordering::Acquire) {
            ticker.tick().await;
            if core.closing.load(Ordering::Acquire) {
                break;
            }
            let _ = run_outbox_pass_once(&core, worker_id).await;
        }
    })
}

/// Builds the production SSRF-pinned HTTPS [`EgressDialer`] honoring `--notify-egress-allow`,
/// `--notify-ca-file`, and `--notify-send-timeout`.
pub(crate) fn build_egress_dialer<D>(core: &AppCore<D>) -> Option<EgressDialer>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let tls_cfg = Arc::new(build_outbox_tls_config(
        core.config.notify_ca_file.as_deref(),
    ));
    let mut allowlist = Vec::new();
    for raw in &core.config.notify_egress_allow {
        if let Ok(cidr) = IpCidr::parse(raw) {
            allowlist.push(cidr);
        }
    }
    let egress_policy = if allowlist.is_empty() {
        EgressPolicy::default()
    } else {
        EgressPolicy::strict_https()
            .with_allowlist(allowlist)
            .unwrap_or_default()
    };
    let send_timeout = core
        .config
        .notify_send_timeout
        .max(Duration::from_millis(250));
    EgressDialer::new(egress_policy, tls_cfg, send_timeout).ok()
}

/// Runs a single bounded outbox delivery pass over all due intents in `ControlDomain`
/// and due event webhook deliveries in `Phase5Runtime`.
///
/// Enforces `O1-1` by authorizing an internal per-org worker principal scoped strictly to
/// `(intent.org, intent.project)` before claiming or delivering any intent.
pub async fn run_outbox_pass_once<D>(core: &Arc<AppCore<D>>, worker_id: Id) -> usize
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let now_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(1);
    let due: Vec<OutboxIntentRecord> = {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        ctl.state()
            .workflow()
            .outbox_intents()
            .values()
            .filter(|rec| {
                !rec.outcome.is_terminal()
                    && rec.attempts < MAX_OUTBOX_ATTEMPTS
                    && (rec.outcome != OutboxDeliveryOutcome::Claimed
                        || rec.lease_until_ns <= now_ns)
            })
            .take(16)
            .cloned()
            .collect()
    };
    let due_events: Vec<crate::phase5::StoredEventDelivery> = {
        let map = core
            .phase5
            .event_deliveries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.values()
            .filter(|d| {
                d.phase != "complete"
                    && d.attempts < 12
                    && d.next_at_ns.unwrap_or(d.eligible_at_ns) <= now_ns
            })
            .take(16)
            .cloned()
            .collect()
    };

    if due.is_empty() && due_events.is_empty() {
        return 0;
    }

    let Some(dialer) = build_egress_dialer(core) else {
        return 0;
    };
    let sender = WebhookSender::new(dialer.clone());

    let mut processed = 0usize;
    for intent in due {
        if core.closing.load(Ordering::Acquire) {
            break;
        }
        // O1-1: authorize a strictly single-org internal worker principal before touching tenant state.
        // (`is_worker_permission_allowed` permits `TelemetryRead`, `IssuesWrite`, `PolicyWrite`, `OrgAdmin`.)
        let Ok(_worker_scope) =
            core.authorize_internal_worker(intent.org, intent.project, Permission::TelemetryRead)
        else {
            continue;
        };

        let lease_until_ns = now_ns.saturating_add(DEFAULT_LEASE_TTL_NS);
        if core
            .commit_control_command(
                CommandScope::OrgScoped { org: intent.org },
                Precondition::None,
                Body::ClaimOutboxIntent {
                    org: intent.org,
                    intent_id: intent.intent_id,
                    worker_id,
                    lease_until_ns,
                },
            )
            .is_err()
        {
            continue;
        }

        let claimed_epoch = {
            let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .workflow()
                .outbox_intent(intent.org, intent.intent_id)
                .map_or(intent.claim_epoch.saturating_add(1), |r| r.claim_epoch)
        };

        let dest_opt = {
            let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .workflow()
                .notification_destination(intent.org, intent.target_id)
                .cloned()
        };

        let (outcome, status_s, last_out_s, last_code_s) = match dest_opt {
            None => (
                OutboxDeliveryOutcome::Terminal,
                "failed",
                "terminal",
                "destination_missing".to_owned(),
            ),
            Some(dest) if !dest.enabled => (
                OutboxDeliveryOutcome::Terminal,
                "failed",
                "terminal",
                "destination_disabled".to_owned(),
            ),
            Some(dest) => match dest.kind {
                NotificationChannelKind::Webhook => {
                    let secret = core
                        .phase5
                        .destination_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&(intent.org, dest.dest_id))
                        .map(|s| s.secret.clone())
                        .unwrap_or_default();
                    if secret.len() < MIN_WEBHOOK_SECRET_LEN {
                        (
                            OutboxDeliveryOutcome::Terminal,
                            "failed",
                            "terminal",
                            "secret_invalid".to_owned(),
                        )
                    } else {
                        let attempt_unix_secs = (now_ns / 1_000_000_000).max(1);
                        let delivery_id = intent.delivery_id.to_string();
                        match sender
                            .send(
                                &dest.endpoint,
                                secret.as_bytes(),
                                &delivery_id,
                                attempt_unix_secs,
                                &intent.payload,
                            )
                            .await
                        {
                            DeliveryOutcome::Accepted { .. } => (
                                OutboxDeliveryOutcome::Accepted,
                                "accepted",
                                "accepted",
                                "ok".to_owned(),
                            ),
                            DeliveryOutcome::Retry { code, .. } => {
                                (OutboxDeliveryOutcome::Retry, "retrying", "retry", code)
                            }
                            DeliveryOutcome::Terminal { code } => {
                                (OutboxDeliveryOutcome::Terminal, "failed", "terminal", code)
                            }
                            DeliveryOutcome::Unknown { code } => (
                                OutboxDeliveryOutcome::Unknown,
                                "uncertain",
                                "unknown",
                                if code == "transport_after_write" || code == "body_read_timeout" {
                                    "timeout".to_owned()
                                } else {
                                    code
                                },
                            ),
                        }
                    }
                }
                NotificationChannelKind::Smtp | NotificationChannelKind::Telegram => (
                    OutboxDeliveryOutcome::Retry,
                    "retrying",
                    "retry",
                    "provider_unconfigured".to_owned(),
                ),
            },
        };
        let done_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(now_ns);
        {
            let mut meta_map = core
                .phase5
                .outbox_delivery_meta
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(m) = meta_map.get_mut(&(intent.org, intent.intent_id)) {
                m.attempts = m.attempts.saturating_add(1);
                m.status = status_s.to_owned();
                m.phase = if outcome.is_terminal() {
                    "complete".to_owned()
                } else {
                    "pending".to_owned()
                };
                m.last_outcome = Some(last_out_s.to_owned());
                m.last_code = Some(last_code_s);
                m.last_at_ns = Some(done_ns);
            }
            let _ = core.phase5.state_store.save_outbox_delivery_meta(&meta_map);
        }

        let _ = core.commit_control_command(
            CommandScope::OrgScoped { org: intent.org },
            Precondition::None,
            Body::CompleteOutboxIntent {
                org: intent.org,
                intent_id: intent.intent_id,
                claim_epoch: claimed_epoch,
                outcome,
            },
        );
        processed += 1;
    }

    // Deliver due event webhook deliveries (`O93-1`) with HMAC-SHA256 dual-secret overlap signing.
    for ev in due_events {
        if core.closing.load(Ordering::Acquire) {
            break;
        }
        let Ok(_worker_scope) =
            core.authorize_internal_worker(ev.org, ev.project, Permission::TelemetryRead)
        else {
            continue;
        };
        let ep_opt = core
            .phase5
            .event_webhook_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(ev.org, ev.endpoint_id))
            .cloned();
        let (phase_s, status_s, last_out_s, last_code_s, uncertain, retryable) = match ep_opt {
            None => (
                "complete",
                "failed",
                "terminal",
                "endpoint_missing".to_owned(),
                false,
                false,
            ),
            Some(ep) if !ep.enabled => (
                "complete",
                "failed",
                "terminal",
                "endpoint_disabled".to_owned(),
                false,
                false,
            ),
            Some(ep) => {
                let primary_secret = {
                    let ws = core
                        .phase5
                        .webhook_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ws.get(&(ev.org, ep.project, ep.id))
                        .or_else(|| ws.get(&(ev.org, ev.org, ep.id)))
                        .cloned()
                        .unwrap_or_default()
                };
                let prev_secret = {
                    let pws = core
                        .phase5
                        .previous_webhook_secrets
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    pws.get(&(ev.org, ep.id))
                        .filter(|(_, until)| *until > now_ns)
                        .map(|(s, _)| s.clone())
                };
                let attempt_unix_secs = (now_ns / 1_000_000_000).max(1);
                let delivery_id_s = ev.id.to_string();
                let mut sigs = Vec::new();
                if primary_secret.len() >= MIN_WEBHOOK_SECRET_LEN
                    && let Ok(sig) = sign_webhook(
                        primary_secret.as_bytes(),
                        attempt_unix_secs,
                        &delivery_id_s,
                        &ev.payload,
                    )
                {
                    sigs.push(sig);
                }
                if let Some(ref prev) = prev_secret
                    && prev.len() >= MIN_WEBHOOK_SECRET_LEN
                    && let Ok(sig) = sign_webhook(
                        prev.as_bytes(),
                        attempt_unix_secs,
                        &delivery_id_s,
                        &ev.payload,
                    )
                {
                    sigs.push(sig);
                }
                if sigs.is_empty() {
                    (
                        "complete",
                        "failed",
                        "terminal",
                        "secret_invalid".to_owned(),
                        false,
                        false,
                    )
                } else {
                    let headers = [
                        ("content-type", "application/json".to_owned()),
                        ("soundpost-event", ev.event.clone()),
                        ("soundpost-delivery-id", delivery_id_s),
                        ("soundpost-timestamp", attempt_unix_secs.to_string()),
                        ("soundpost-signature", sigs.join(",")),
                    ];
                    match dialer
                        .send_https(
                            sp_httpapi::Method::POST,
                            &ep.url,
                            &headers,
                            sp_httpapi::Bytes::from(ev.payload.clone()),
                        )
                        .await
                    {
                        Ok((status, _, _)) => {
                            let code = status.as_u16();
                            if (200..300).contains(&code) {
                                (
                                    "complete",
                                    "accepted",
                                    "accepted",
                                    "ok".to_owned(),
                                    false,
                                    false,
                                )
                            } else if code == 429 || code >= 500 {
                                (
                                    "pending",
                                    "retrying",
                                    "retry",
                                    format!("http_{code}"),
                                    false,
                                    true,
                                )
                            } else if (300..400).contains(&code) {
                                (
                                    "complete",
                                    "failed",
                                    "terminal",
                                    "redirect_refused".to_owned(),
                                    false,
                                    false,
                                )
                            } else {
                                (
                                    "complete",
                                    "failed",
                                    "terminal",
                                    format!("http_{code}"),
                                    false,
                                    false,
                                )
                            }
                        }
                        Err(EgressHttpError::Blocked) => (
                            "complete",
                            "failed",
                            "terminal",
                            "egress_blocked".to_owned(),
                            false,
                            false,
                        ),
                        Err(EgressHttpError::BeforeWrite(code)) => {
                            ("pending", "retrying", "retry", code.to_owned(), false, true)
                        }
                        Err(EgressHttpError::AfterWriteUnknown(code)) => (
                            "complete",
                            "uncertain",
                            "unknown",
                            code.to_owned(),
                            true,
                            false,
                        ),
                    }
                }
            }
        };
        let done_ns = i64::try_from(core.clock.now_wall().as_nanos()).unwrap_or(now_ns);
        {
            let mut map = core
                .phase5
                .event_deliveries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(d) = map.get_mut(&(ev.org, ev.id)) {
                d.attempts = d.attempts.saturating_add(1);
                let exhausted = retryable && d.attempts >= 12;
                d.phase = if exhausted {
                    "complete".to_owned()
                } else {
                    phase_s.to_owned()
                };
                d.status = if exhausted {
                    "failed".to_owned()
                } else {
                    status_s.to_owned()
                };
                d.code = Some(last_code_s.clone());
                d.uncertain = uncertain;
                d.last_outcome = Some(last_out_s.to_owned());
                d.last_code = Some(last_code_s);
                d.last_at_ns = Some(done_ns);
                d.next_at_ns = if retryable && !exhausted {
                    Some(done_ns.saturating_add(2_000_000_000))
                } else {
                    None
                };
            }
            let _ = core.phase5.state_store.save_event_deliveries(&map);
        }
        processed += 1;
    }

    processed
}

const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

fn build_outbox_tls_config(extra_ca: Option<&std::path::Path>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;
    if let Some(ca_path) = extra_ca
        && let Ok(pem) = std::fs::read(ca_path)
    {
        for cert in CertificateDer::pem_slice_iter(&pem).flatten() {
            if roots.add(cert).is_ok() {
                loaded += 1;
            }
        }
    }
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && !path.trim().is_empty()
        && let Ok(pem) = std::fs::read(&path)
    {
        for cert in CertificateDer::pem_slice_iter(&pem).flatten() {
            if roots.add(cert).is_ok() {
                loaded += 1;
            }
        }
    }
    if loaded == 0 {
        for bundle in SYSTEM_CA_BUNDLES {
            if let Ok(pem) = std::fs::read(bundle) {
                for cert in CertificateDer::pem_slice_iter(&pem).flatten() {
                    if roots.add(cert).is_ok() {
                        loaded += 1;
                    }
                }
                if loaded > 0 {
                    break;
                }
            }
        }
    }
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("tls defaults")
        .with_root_certificates(roots)
        .with_no_client_auth()
}
