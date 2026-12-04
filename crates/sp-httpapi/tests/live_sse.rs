// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! SSE live feed tests (`C05-10`, `C06-3`, controller ruling `R-25`):
//! - Poll interval is strictly clamped to `<= 5 s` so even an idle/unpolled live subscription
//!   revalidates and terminates on revocation within the 5 s bound.
//! - Emits monotonic `id: <seq>` and typed `event: row | watermark | gap | revoke | error`.
//! - Revalidates scope on every emitted chunk and terminates immediately on `Revoked`.
//! - Reports `Stale` to the client without crashing or dropping visibility truth.
//! - Replays buffered frames on `Last-Event-ID` ONLY within the 60-second replay window; past 60 s
//!   emits an explicit `gap` event (`replay_window_expired`).
//! - Enforces single-param `?ticket=<32hex>`, rejects `HEAD` with `405`, and forbids elevation.

use core::time::Duration;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use sp_httpapi::{
    ApiBackends, ApiRouterConfig, BoxFuture, CallerIdentity, CursorDto, CursorKey,
    DEFAULT_HTTP_SESSION_COOKIE, HEADER_CSRF_PRIMARY, HEADER_ELEVATION, HealthBackend, LiveBackend,
    LiveFeedItem, LiveFeedStream, LiveReplayBuffer, LiveSseConfig, LiveTicketRequest,
    LiveTicketResponse, MAX_LIVE_POLL_INTERVAL, MAX_LIVE_REPLAY_WINDOW, ReadyzReport,
    ReplayOutcome, build_router, build_sse_response, format_sse_frame, parse_live_params,
};
use sp_model::{Cause, Ctx, Cursor, Fault, Id};
use sp_sim::{Clock, Mono, SimClock, Wall};
use tower::ServiceExt;

fn id_n(n: u8) -> Id {
    let mut b = [0u8; 16];
    b[15] = n;
    Id::from_bytes(b).expect("nonzero id")
}

/// Scripted pull-only live feed testing idle polling, revocation, staleness, gaps, and rows.
struct ScriptedLiveFeed {
    items: VecDeque<Result<Option<LiveFeedItem>, Fault>>,
    poll_count: Arc<AtomicUsize>,
    revoked_flag: Arc<AtomicBool>,
    revalidate_calls: Arc<AtomicUsize>,
    block_when_empty: bool,
}

impl LiveFeedStream for ScriptedLiveFeed {
    fn next_item<'a>(
        &'a mut self,
        ctx: &'a Ctx,
    ) -> BoxFuture<'a, Result<Option<LiveFeedItem>, Fault>> {
        Box::pin(async move {
            self.poll_count.fetch_add(1, Ordering::SeqCst);
            if self.revoked_flag.load(Ordering::SeqCst) {
                return Ok(Some(LiveFeedItem::Revoked {
                    reason: "authority_revoked",
                }));
            }
            if let Some(next) = self.items.pop_front() {
                return next;
            }
            if self.block_when_empty {
                // Simulate an idle feed that does not push anything: wait briefly until cancelled
                // or let the SSE driver's poll_interval timeout trigger periodic revalidation.
                loop {
                    if ctx.token().is_cancelled() {
                        return Err(Fault::from(Cause::Cancelled));
                    }
                    if self.revoked_flag.load(Ordering::SeqCst) {
                        return Ok(Some(LiveFeedItem::Revoked {
                            reason: "authority_revoked",
                        }));
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            Ok(None)
        })
    }

    fn revalidate(&mut self) -> BoxFuture<'_, Result<(), Fault>> {
        Box::pin(async move {
            self.revalidate_calls.fetch_add(1, Ordering::SeqCst);
            if self.revoked_flag.load(Ordering::SeqCst) {
                return Err(Fault::from(Cause::Forbidden));
            }
            Ok(())
        })
    }
}

// obligation: C05-10
#[tokio::test]
async fn sse_driver_clamps_poll_interval_to_5s_and_revokes_idle_stream_promptly() {
    // Clamping verification: asking for 60s poll interval MUST clamp strictly to 5s (R-25).
    let oversized = LiveSseConfig {
        poll_interval: Duration::from_secs(60),
        ..Default::default()
    };
    assert_eq!(oversized.effective_poll_interval(), MAX_LIVE_POLL_INTERVAL);
    assert_eq!(MAX_LIVE_POLL_INTERVAL, Duration::from_secs(5));

    let poll_count = Arc::new(AtomicUsize::new(0));
    let revoked_flag = Arc::new(AtomicBool::new(false));
    let reval_count = Arc::new(AtomicUsize::new(0));

    let feed = ScriptedLiveFeed {
        items: VecDeque::new(),
        poll_count: poll_count.clone(),
        revoked_flag: revoked_flag.clone(),
        revalidate_calls: reval_count.clone(),
        block_when_empty: true,
    };

    let clock = Arc::new(sp_httpapi::SystemClock::new());
    let cfg = LiveSseConfig {
        poll_interval: Duration::from_millis(30),
        replay_window: MAX_LIVE_REPLAY_WINDOW,
        max_replay_events: 64,
        write_timeout: Duration::from_secs(2),
    };
    let resp = build_sse_response(Box::new(feed), None, None, clock, cfg);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );

    // Revoke after 80ms while stream is completely idle (no rows arriving).
    let rev_trigger = revoked_flag.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        rev_trigger.store(true, Ordering::SeqCst);
    });

    // Stream MUST finish promptly with `event: revoke` and terminate.
    let body_bytes = tokio::time::timeout(Duration::from_secs(2), async {
        resp.into_body()
            .collect()
            .await
            .expect("collect sse body")
            .to_bytes()
    })
    .await
    .expect("idle revoked stream must terminate well within 5s bound");

    let text = String::from_utf8(body_bytes.to_vec()).expect("utf8 sse");
    assert!(text.starts_with(": soundpost live\n\n"));
    assert!(
        text.contains("event: revoke\n"),
        "expected revoke event in SSE output: {text}"
    );
    assert!(
        poll_count.load(Ordering::SeqCst) >= 2,
        "expected periodic next_item polls on idle stream"
    );
    assert!(
        reval_count.load(Ordering::SeqCst) >= 1,
        "expected periodic revalidate calls on idle stream"
    );
}

// obligation: C05-10, C06-3
#[tokio::test]
async fn sse_emits_monotonic_ids_row_watermark_gap_stale_and_revalidates_every_chunk() {
    let group_id = id_n(9);
    let poll_count = Arc::new(AtomicUsize::new(0));
    let revoked_flag = Arc::new(AtomicBool::new(false));
    let reval_count = Arc::new(AtomicUsize::new(0));

    let items = VecDeque::from(vec![
        Ok(Some(LiveFeedItem::Row {
            watermark: vec![CursorDto::from(Cursor {
                group: group_id,
                index: 10,
            })],
            row: serde_json::json!({"metric": "up", "val": "3ff0000000000000"}),
        })),
        Ok(Some(LiveFeedItem::Watermark {
            watermarks: vec![CursorDto::from(Cursor {
                group: group_id,
                index: 11,
            })],
        })),
        Ok(Some(LiveFeedItem::Gap {
            group: group_id,
            from: 12,
            to: 20,
            lag_commits: 9,
            lag_age_ms: 1500,
        })),
        Ok(Some(LiveFeedItem::Stale {
            shards: vec!["slot-03".to_owned()],
            detail: "read_behind",
        })),
        Ok(Some(LiveFeedItem::Revoked {
            reason: "authority_revoked",
        })),
        // Must NEVER be emitted after Revoked!
        Ok(Some(LiveFeedItem::Row {
            watermark: vec![],
            row: serde_json::json!({"leaked": true}),
        })),
    ]);

    let feed = ScriptedLiveFeed {
        items,
        poll_count: poll_count.clone(),
        revoked_flag: revoked_flag.clone(),
        revalidate_calls: reval_count.clone(),
        block_when_empty: false,
    };

    let replay_buf = Arc::new(Mutex::new(LiveReplayBuffer::new(
        MAX_LIVE_REPLAY_WINDOW,
        64,
    )));
    let clock = Arc::new(sp_httpapi::SystemClock::new());
    let resp = build_sse_response(
        Box::new(feed),
        None,
        Some(replay_buf.clone()),
        clock,
        LiveSseConfig::default(),
    );

    let raw = resp
        .into_body()
        .collect()
        .await
        .expect("collect sse")
        .to_bytes();
    let text = String::from_utf8(raw.to_vec()).expect("utf8");

    assert!(text.contains("id: 1\nevent: row\n"), "row id 1: {text}");
    assert!(
        text.contains("id: 2\nevent: watermark\n"),
        "watermark id 2: {text}"
    );
    assert!(text.contains("id: 3\nevent: gap\n"), "gap id 3: {text}");
    assert!(
        text.contains("event: error\n")
            && text.contains("\"code\":\"stale\"")
            && text.contains("slot-03"),
        "stale event with shard: {text}"
    );
    assert!(text.contains("event: revoke\n"), "revoke event: {text}");
    assert!(
        !text.contains("leaked"),
        "NO row may ever be emitted after Revoked: {text}"
    );
    // Revalidate was called before each of the 3 sequenced chunks (row, watermark, gap).
    assert_eq!(reval_count.load(Ordering::SeqCst), 3);
    assert_eq!(replay_buf.lock().unwrap().last_seq(), 3);
}

// obligation: C06-3
#[test]
fn replay_buffer_replays_within_60s_and_expires_strictly_past_60s() {
    let mut buf = LiveReplayBuffer::new(MAX_LIVE_REPLAY_WINDOW, 64);
    let t0 = Mono::from_nanos(1_000_000_000);
    buf.push(1, t0, format_sse_frame(Some(1), "row", "{\"n\":1}"));
    buf.push(
        2,
        t0.plus(Duration::from_secs(10)),
        format_sse_frame(Some(2), "row", "{\"n\":2}"),
    );
    buf.push(
        3,
        t0.plus(Duration::from_secs(20)),
        format_sse_frame(Some(3), "row", "{\"n\":3}"),
    );

    // At t0 + 50s (all frames within 60s), Last-Event-ID: 1 replays frames 2 and 3.
    let within = buf.replay_after(1, t0.plus(Duration::from_secs(50)));
    match within {
        ReplayOutcome::Frames(frames) => {
            assert_eq!(frames.len(), 2);
            assert!(String::from_utf8_lossy(&frames[0]).contains("id: 2"));
            assert!(String::from_utf8_lossy(&frames[1]).contains("id: 3"));
        }
        other => panic!("expected Frames within 60s, got {other:?}"),
    }

    // At t0 + 65s, frame 1 aged out (>60s), frame 2 is at 55s (still alive), frame 3 at 45s.
    // Reconnecting with Last-Event-ID: 0 misses evicted frame 1 -> WindowExpired!
    let expired = buf.replay_after(0, t0.plus(Duration::from_secs(65)));
    assert_eq!(
        expired,
        ReplayOutcome::WindowExpired {
            earliest_available: Some(2)
        }
    );

    // At t0 + 90s, ALL frames aged out past 60s -> WindowExpired { earliest_available: None }.
    let all_gone = buf.replay_after(2, t0.plus(Duration::from_secs(90)));
    assert_eq!(
        all_gone,
        ReplayOutcome::WindowExpired {
            earliest_available: None
        }
    );
}

// obligation: C06-3
#[tokio::test]
async fn live_routes_enforce_ticket_params_last_event_id_head_405_and_no_elevation() {
    let ticket_id = id_n(77);

    // Direct parameter validation: extra query keys (telemetry text in URL) MUST be rejected.
    let mut headers = HeaderMap::new();
    assert!(parse_live_params(Some(&format!("ticket={ticket_id}&expr=up")), &headers).is_err());
    assert!(parse_live_params(Some(&format!("ticket={ticket_id}")), &headers).is_ok());

    headers.insert("last-event-id", "01".parse().unwrap());
    assert!(
        parse_live_params(Some(&format!("ticket={ticket_id}")), &headers).is_err(),
        "non-canonical Last-Event-ID must be rejected"
    );
    headers.insert("last-event-id", "42".parse().unwrap());
    assert_eq!(
        parse_live_params(Some(&format!("ticket={ticket_id}")), &headers).unwrap(),
        (ticket_id, Some(42))
    );

    // End-to-end router check for POST /api/v1/live-tickets + HEAD/GET /api/v1/live with Last-Event-ID.
    struct LiveTestHealth;
    impl HealthBackend for LiveTestHealth {
        fn readiness(&self) -> BoxFuture<'_, ReadyzReport> {
            Box::pin(async { ReadyzReport::ready("0.1.0", "c:1") })
        }
    }
    struct LiveTestAuth;
    impl sp_httpapi::AuthBackend for LiveTestAuth {
        fn authenticate_session<'a>(
            &'a self,
            raw: &'a str,
        ) -> BoxFuture<'a, Result<CallerIdentity, sp_httpapi::HttpFault>> {
            Box::pin(async move {
                if raw == "valid-sess" {
                    Ok(CallerIdentity {
                        principal: id_n(1),
                        session_id: Some(id_n(2)),
                        is_instance_admin: false,
                        is_server_token: false,
                        expires_at_ns: u64::MAX,
                    })
                } else {
                    Err(sp_httpapi::HttpFault::from(Cause::Unauthenticated))
                }
            })
        }
        fn verify_csrf<'a>(
            &'a self,
            _: &'a str,
            csrf: &'a str,
        ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
            Box::pin(async move {
                if csrf == "valid-csrf" {
                    Ok(())
                } else {
                    Err(sp_httpapi::HttpFault::from(Cause::Forbidden))
                }
            })
        }
        fn authenticate_server_token<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<CallerIdentity, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unauthenticated)) })
        }
        fn authorize<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: Id,
            _: &'a [Id],
            _: sp_auth::Permission,
        ) -> BoxFuture<'a, Result<sp_auth::Scope, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
        }
        fn revalidate<'a>(
            &'a self,
            _: &'a sp_auth::Scope,
        ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn org_delete_generation(
            &self,
            _: Id,
        ) -> BoxFuture<'_, Result<u64, sp_httpapi::HttpFault>> {
            Box::pin(async { Ok(0) })
        }
        fn resolve_elevated_scope<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: Id,
            _: Id,
            _: &'a [Id],
        ) -> BoxFuture<'a, Result<sp_auth::Scope, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
        }
        fn commit_elevated_read<'a>(
            &'a self,
            _: &'a sp_auth::Scope,
            _: &'a str,
            _: &'a [Id],
            _: Id,
        ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn bootstrap(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::BootstrapRequest,
        ) -> BoxFuture<'_, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn login(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::LoginRequest,
        ) -> BoxFuture<'_, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn get_session<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<sp_httpapi::SessionView, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn logout<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn reauthenticate<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: &'a str,
            _: sp_httpapi::ReauthRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn totp_start<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<sp_httpapi::TotpStartResponse, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn totp_confirm<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: sp_httpapi::TotpConfirmRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::TotpConfirmResponse, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn elevate<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::ElevationRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::ElevationResponse, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn oidc_start<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::OidcStartRequest,
            _: &'a str,
        ) -> BoxFuture<'a, Result<sp_httpapi::OidcStartResponse, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn oidc_callback<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a str,
            _: &'a str,
            _: &'a str,
        ) -> BoxFuture<'a, Result<sp_httpapi::SessionIssueResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn issue_token<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::TokenIssueRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn revoke_token<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::TokenRevokeRequest,
        ) -> BoxFuture<'a, Result<(), sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn list_tokens<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: sp_httpapi::TokenListRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn restore_items<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn restore_reconcile<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::RestoreReconcileRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn control_authorize<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: sp_httpapi::ControlAuthorizeRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::ControlAuthorizeResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn capabilities<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: sp_httpapi::CapabilitiesQuery,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
    }
    struct DummyAdmin;
    impl sp_httpapi::AdminBackend for DummyAdmin {
        fn admin_command<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::AdminCommandRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::AdminCommandResponse, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn admin_read<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: sp_httpapi::AdminReadRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn create_deletion<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::DeletionCreateRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn resume_deletion<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: Id,
            _: sp_httpapi::DeletionResumeRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn create_hold<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::HoldCreateRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn release_hold<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: Id,
            _: sp_httpapi::HoldReleaseRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn scrape_targets<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn upgrade_contract_indexes<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::ContractIndexesRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
    }
    struct DummyIngest;
    impl sp_httpapi::IngestBackend for DummyIngest {
        fn allows_browser_origin<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<bool, sp_httpapi::HttpFault>> {
            Box::pin(async { Ok(false) })
        }
        fn admit_batch(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::IngestAuthHeader,
            _: Option<String>,
            _: bytes::Bytes,
        ) -> BoxFuture<'_, Result<sp_httpapi::IngestBatchResponse, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
        }
        fn lookup_receipt(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::IngestAuthHeader,
            _: bytes::Bytes,
        ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
        }
        fn source_policy(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::IngestAuthHeader,
        ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
        }
        fn onboard_source<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::SourceOnboardRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn change_source_policy<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::SourcePolicyChangeRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn revoke_source<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::SourceRevokeRequest,
        ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn set_quota<'a>(
            &'a self,
            _: sp_httpapi::AuthContext,
            _: &'a CallerIdentity,
            _: sp_httpapi::QuotaChangeRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Unsupported)) })
        }
        fn get_operation<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: Id,
            _: Option<Id>,
        ) -> BoxFuture<'a, Result<sp_httpapi::LifecycleOperationView, sp_httpapi::HttpFault>>
        {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::NotFound)) })
        }
        fn ingest_adapter(
            &self,
            _: sp_httpapi::AuthContext,
            _: sp_httpapi::AdapterKind,
            _: sp_httpapi::IngestAuthHeader,
            _: Option<String>,
            _: Option<String>,
            _: bytes::Bytes,
        ) -> BoxFuture<'_, Result<serde_json::Value, sp_httpapi::HttpFault>> {
            Box::pin(async { Err(sp_httpapi::HttpFault::from(Cause::Forbidden)) })
        }
    }
    struct MockLive {
        ticket: Id,
        seen_session: Mutex<Option<String>>,
    }
    impl LiveBackend for MockLive {
        fn create_ticket<'a>(
            &'a self,
            _: &'a CallerIdentity,
            session_digest: &'a str,
            _: LiveTicketRequest,
        ) -> BoxFuture<'a, Result<LiveTicketResponse, sp_httpapi::HttpFault>> {
            Box::pin(async move {
                *self.seen_session.lock().unwrap() = Some(session_digest.to_owned());
                Ok(LiveTicketResponse {
                    ticket: self.ticket.to_string(),
                    expires_at_ns: "9999999999999999".to_owned(),
                })
            })
        }
        fn open_feed<'a>(
            &'a self,
            _: &'a CallerIdentity,
            session_digest: &'a str,
            ticket: Id,
            _last_event_id: Option<u64>,
        ) -> BoxFuture<'a, Result<Box<dyn LiveFeedStream>, sp_httpapi::HttpFault>> {
            Box::pin(async move {
                if ticket != self.ticket
                    || self.seen_session.lock().unwrap().as_deref() != Some(session_digest)
                {
                    return Err(sp_httpapi::HttpFault::from(Cause::NotFound));
                }
                Ok(Box::new(ScriptedLiveFeed {
                    items: VecDeque::from(vec![
                        Ok(Some(LiveFeedItem::Row {
                            watermark: vec![CursorDto::from(Cursor {
                                group: id_n(5),
                                index: 1,
                            })],
                            row: serde_json::json!({"msg": "hello"}),
                        })),
                        Ok(Some(LiveFeedItem::Row {
                            watermark: vec![CursorDto::from(Cursor {
                                group: id_n(5),
                                index: 2,
                            })],
                            row: serde_json::json!({"msg": "world"}),
                        })),
                    ]),
                    poll_count: Arc::new(AtomicUsize::new(0)),
                    revoked_flag: Arc::new(AtomicBool::new(false)),
                    revalidate_calls: Arc::new(AtomicUsize::new(0)),
                    block_when_empty: false,
                }) as Box<dyn LiveFeedStream>)
            })
        }
    }

    let sim_clock = Arc::new(SimClock::new(Wall::from_nanos(1_000_000_000_000)));
    let mut cfg = ApiRouterConfig::new(CursorKey::from_bytes([1; 32]));
    cfg.clock = sim_clock.clone();

    let backends = Arc::new(ApiBackends::phase3(
        Arc::new(LiveTestHealth),
        Arc::new(LiveTestAuth),
        Arc::new(DummyAdmin),
        Arc::new(DummyIngest),
        Arc::new(MockLive {
            ticket: ticket_id,
            seen_session: Mutex::new(None),
        }),
    ));
    let app = build_router(backends, cfg);

    // 1. HEAD /api/v1/live MUST return 405 Method Not Allowed (never consume ticket).
    let head_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("HEAD")
                .uri(format!("/api/v1/live?ticket={ticket_id}"))
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 2. Sending X-Soundpost-Elevation on /api/v1/live-tickets MUST return 403 Forbidden (O64-1).
    let elev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/live-tickets")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .header(&HEADER_CSRF_PRIMARY, "valid-csrf")
                .header(&HEADER_ELEVATION, id_n(88).to_string())
                .body(Body::from(
                    serde_json::json!({
                        "org": id_n(10).to_string(),
                        "projects": [id_n(11).to_string()],
                        "signal": "log"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(elev_resp.status(), StatusCode::FORBIDDEN);

    // 3. Create ticket via POST /api/v1/live-tickets.
    let ticket_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/live-tickets")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .header(&HEADER_CSRF_PRIMARY, "valid-csrf")
                .body(Body::from(
                    serde_json::json!({
                        "org": id_n(10).to_string(),
                        "projects": [id_n(11).to_string()],
                        "signal": "log"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), StatusCode::OK);

    // 4. First stream emits id 1 and id 2 into the 60s replay buffer.
    let sse1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/live?ticket={ticket_id}"))
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse1.status(), StatusCode::OK);
    let body1 = String::from_utf8(
        sse1.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body1.contains("id: 1\nevent: row\n"));
    assert!(body1.contains("id: 2\nevent: row\n"));

    // 5. Reconnect within 60s with Last-Event-ID: 1 -> replays id 2 before live items.
    sim_clock.advance_to(sim_clock.now_mono().plus(Duration::from_secs(30)));
    let sse2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/live?ticket={ticket_id}"))
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .header("last-event-id", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse2.status(), StatusCode::OK);
    let body2 = String::from_utf8(
        sse2.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body2.contains("id: 2\nevent: row\n"));

    // 6. Advance > 60s and reconnect with Last-Event-ID: 1 -> emits explicit `gap` (`replay_window_expired`).
    sim_clock.advance_to(sim_clock.now_mono().plus(Duration::from_secs(65)));
    let sse3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/live?ticket={ticket_id}"))
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .header("last-event-id", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse3.status(), StatusCode::OK);
    let body3 = String::from_utf8(
        sse3.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body3.contains("event: gap\n") && body3.contains("replay_window_expired"),
        "expected replay_window_expired gap past 60s: {body3}"
    );

    // 7. Reconnecting with a future Last-Event-ID > last_seq produces a valid non-inverted gap
    //    (from <= to) and advances replay_buffer.last_seq monotonically without seq collision.
    let sse4 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/live?ticket={ticket_id}"))
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}=valid-sess"),
                )
                .header("last-event-id", "99999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse4.status(), StatusCode::OK);
    let body4 = String::from_utf8(
        sse4.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let gap_line = body4
        .lines()
        .find(|l| l.starts_with("data: ") && l.contains("replay_window_expired"))
        .expect("future Last-Event-ID emits replay_window_expired gap");
    let gap_json: serde_json::Value =
        serde_json::from_str(gap_line.trim_start_matches("data: ")).unwrap();
    let from_n: u64 = gap_json["from"].as_str().unwrap().parse().unwrap();
    let to_n: u64 = gap_json["to"].as_str().unwrap().parse().unwrap();
    assert!(
        from_n <= to_n,
        "gap range must never invert (from={from_n}, to={to_n}): {body4}"
    );
}

// obligation: C05-10, C06-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_feed_adapter_streams_real_storage_engine_nonblocking_and_stops_midpage_on_revoke()
{
    use std::collections::BTreeSet;

    use sp_auth::Permission;
    use sp_auth::password::PasswordParams;
    use sp_auth::service::{AuthService, AuthStore, InMemoryAuthStore, OrgRecord, ProjectRecord};
    use sp_auth::session::{SessionConfig, ThrottleConfig};
    use sp_auth::token::{BootstrapTokenRecord, TokenHashKey};
    use sp_httpapi::{StorageFeedAdapter, SystemClock};
    use sp_model::{
        NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, Value,
        hash_canonical,
    };
    use sp_sim::{DiskConfig, Seed, SimDisk, SimRng};
    use sp_storage::engine::{Engine, EngineConfig, Limits};
    use sp_storage::erase_guard::NoGuard;
    use sp_storage::live::SubscribeRequest;
    use sp_storage::scan::ReadLimits;
    use sp_storage::store::SharedCrash;

    let clock = Arc::new(SystemClock::new());
    let now_ns = clock.now_wall().as_nanos();
    let org_id = id_n(11);
    let project_id = id_n(12);
    let producer_id = id_n(14);
    let slot = RouteSlot::new(3).expect("valid slot");

    // Issue a real production `sp_auth::Scope` via `AuthService<InMemoryAuthStore>`.
    let mut store = InMemoryAuthStore::new();
    let mut org = OrgRecord::new(org_id);
    org.projects.insert(
        project_id,
        ProjectRecord {
            id: project_id,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    store.put_org(org).unwrap();
    let mut rng = SimRng::new(Seed(0x1234_5678));
    let key = TokenHashKey::generate(&mut rng);
    let (boot_raw, boot_rec) = BootstrapTokenRecord::generate(&key, &mut rng).unwrap();
    store.put_bootstrap(boot_rec).unwrap();
    let mut auth_svc = AuthService::new(
        store,
        key,
        SessionConfig::default(),
        ThrottleConfig::default(),
    )
    .with_password_params(PasswordParams::fast_for_tests());
    let (uid, issued) = auth_svc
        .bootstrap_admin(
            boot_raw.expose(),
            "sse-admin@example.test",
            "Correct-Horse-Battery-99!",
            id_n(15),
            &*clock,
            &mut rng,
        )
        .unwrap();
    let mut org_rec = auth_svc.store().get_org(org_id).unwrap().unwrap();
    org_rec.members.insert(uid);
    org_rec.direct_grants.insert(
        (uid, project_id),
        BTreeSet::from([Permission::TelemetryIngest, Permission::TelemetryRead]),
    );
    auth_svc.store_mut().put_org(org_rec).unwrap();
    let cred = auth_svc
        .authenticate_session(issued.token.expose(), &*clock)
        .unwrap();
    let ingest_scope = auth_svc
        .authorize(
            &cred,
            org_id,
            &[project_id],
            Permission::TelemetryIngest,
            &*clock,
        )
        .unwrap();
    let read_scope = auth_svc
        .authorize(
            &cred,
            org_id,
            &[project_id],
            Permission::TelemetryRead,
            &*clock,
        )
        .unwrap();

    // Open a real `sp_storage::engine::Engine<SimDisk>` for slot 3.
    let engine = Engine::open(EngineConfig::new(
        "data".to_owned(),
        Box::new(|_| SimDisk::standalone(DiskConfig::default(), Seed(77))),
        clock.clone(),
        vec![slot],
        Limits::default(),
        1,
        SharedCrash::none(),
        ReadLimits::default(),
        Arc::new(NoGuard),
    ))
    .expect("open real storage engine");

    // Find an owner key that hashes to `slot`.
    let owner_key = (0u64..)
        .map(|i| format!("sse-metric-{i}").into_bytes())
        .find(|k| RouteSlot::owner(&org_id, &project_id, Signal::Metric, k) == slot)
        .expect("owner key for slot");

    // Subscribe BEFORE appending so the live feed catches the real committed multi-row batch.
    let feed = engine
        .subscribe(
            &Ctx::background(),
            &read_scope,
            SubscribeRequest {
                projects: vec![project_id],
                signal: Signal::Metric,
                selectors: Vec::new(),
                after: Vec::new(),
            },
        )
        .expect("subscribe real storage feed");

    // Configure per-chunk revalidator that revokes immediately after 1 row has been emitted!
    let reval_calls = Arc::new(AtomicUsize::new(0));
    let reval_calls_clone = reval_calls.clone();
    let adapter = StorageFeedAdapter::with_revalidator(
        feed,
        Arc::new(move || {
            let n = reval_calls_clone.fetch_add(1, Ordering::SeqCst);
            if n >= 1 {
                Err(Fault::from(Cause::Forbidden))
            } else {
                Ok(())
            }
        }),
    );

    let cfg = LiveSseConfig {
        poll_interval: Duration::from_millis(200),
        replay_window: MAX_LIVE_REPLAY_WINDOW,
        max_replay_events: 64,
        write_timeout: Duration::from_secs(2),
    };
    let resp = build_sse_response(Box::new(adapter), None, None, clock.clone(), cfg);
    assert_eq!(resp.status(), StatusCode::OK);

    // Append ONE batch containing 3 records to the real storage engine after a short delay so
    // the SSE driver exercises real idle waiting on `spawn_blocking` + multi-row `ChangePage`.
    let engine_bg = engine.clone();
    let owner_key_bg = owner_key.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let retain = now_ns.saturating_add(30 * 24 * 3600 * 1_000_000_000);
        let records: Vec<Record> = (0..3i64)
            .map(|i| Record {
                kind: Signal::Metric,
                owner_key: owner_key_bg.clone(),
                time_ns: (now_ns as i64).saturating_add(i + 1),
                admitted_ns: now_ns,
                retain_until_ns: retain,
                payload: Payload::Sample(Value::Count(100 + i as u64)),
            })
            .collect();
        let consumption = QuotaConsumption::for_records(id_n(90), &records);
        let batch = NormalizedBatch {
            org: org_id,
            project: project_id,
            source: uid,
            producer: producer_id,
            slot,
            batch: id_n(91),
            hash: hash_canonical(br#"{"b":1}"#).unwrap(),
            policy_epoch: 1,
            policy_hash: [0x33; 32],
            source_class: 2,
            consumption,
            admitted_ns: now_ns,
            dedup_until_ns: retain,
            records,
        };
        let outcome = engine_bg.append(&Ctx::background(), &ingest_scope, &batch);
        assert!(
            matches!(outcome, sp_model::Outcome::Applied(_)),
            "real storage append failed: {outcome:?}"
        );
    });

    // Collect stream: MUST emit row 1, then immediately revoke BEFORE emitting rows 2 and 3!
    let raw = tokio::time::timeout(Duration::from_secs(3), async {
        resp.into_body()
            .collect()
            .await
            .expect("collect real storage SSE stream")
            .to_bytes()
    })
    .await
    .expect("real storage SSE stream must not block or hang");

    let text = String::from_utf8(raw.to_vec()).expect("utf8 sse");
    assert!(
        text.contains("id: 1\nevent: row\n"),
        "expected first committed storage row: {text}"
    );
    assert!(
        !text.contains("id: 2\nevent: row\n"),
        "row 2 MUST NOT leak after mid-page revocation: {text}"
    );
    assert!(
        !text.contains("id: 3\nevent: row\n"),
        "row 3 MUST NOT leak after mid-page revocation: {text}"
    );
    assert!(
        text.contains("event: revoke\n"),
        "expected revoke event immediately on mid-page revocation: {text}"
    );
    let _ = engine.close();
}
