// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Authenticated SSE live delivery driver (`C05-10`, `C06-3`, controller ruling `R-25`).
//!
//! - Pulls [`LiveFeedStream::next_item`] at least every **5 seconds** (configurable for faster
//!   testing, strictly clamped to `<= 5 s`) with a bounded [`sp_model::Ctx`] deadline and cancel
//!   token so an unpolled subscription ends within 5 s of revocation (`C05-10`, `R-25`).
//! - Emits monotonic `id: <seq>` and typed `event: row | watermark | gap | revoke | error` frames.
//! - Revalidates scope on every emitted chunk (`C06-3`).
//! - Terminates immediately on `Revoked` and reports `Stale` clearly to the client.
//! - Maintains a bounded 60-second replay buffer supporting `Last-Event-ID` reconnects (`C06-3`).

use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use hyper::body::{Body as HttpBody, Frame};
use serde::Serialize;
use sp_model::{Cause, Code, Ctx, Fault, Id, InvalidReason};
use sp_sim::{Clock, Mono};
use tokio::sync::mpsc;

use crate::backends::{CursorDto, LiveFeedItem, LiveFeedStream};

/// Hard ceiling on the poll/revalidation interval (`C05-10`, `R-25`: 5 seconds).
pub const MAX_LIVE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum replay window for `Last-Event-ID` reconnects (`C06-3`: 60 seconds).
pub const MAX_LIVE_REPLAY_WINDOW: Duration = Duration::from_secs(60);

/// Default per-frame write timeout protecting the server from slow consumers.
pub const DEFAULT_LIVE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for the SSE live stream driver.
#[derive(Clone, Copy, Debug)]
pub struct LiveSseConfig {
    /// Maximum time between `next_item` / scope revalidation checks (strictly clamped to `<= 5 s`).
    pub poll_interval: Duration,
    /// Replay buffer retention window (strictly clamped to `<= 60 s`).
    pub replay_window: Duration,
    /// Maximum number of buffered frames per replay ring.
    pub max_replay_events: usize,
    /// Write timeout before dropping a stalled consumer.
    pub write_timeout: Duration,
}

impl Default for LiveSseConfig {
    fn default() -> Self {
        Self {
            poll_interval: MAX_LIVE_POLL_INTERVAL,
            replay_window: MAX_LIVE_REPLAY_WINDOW,
            max_replay_events: 1024,
            write_timeout: DEFAULT_LIVE_WRITE_TIMEOUT,
        }
    }
}

impl LiveSseConfig {
    /// Returns the effective poll interval strictly clamped to `1 ms..=5 s` (`C05-10`, `R-25`).
    pub fn effective_poll_interval(self) -> Duration {
        let min = Duration::from_millis(1);
        self.poll_interval.clamp(min, MAX_LIVE_POLL_INTERVAL)
    }

    /// Returns the effective replay window strictly clamped to `<= 60 s` (`C06-3`).
    pub fn effective_replay_window(self) -> Duration {
        self.replay_window.min(MAX_LIVE_REPLAY_WINDOW)
    }
}

/// One buffered SSE frame retained for bounded 60-second `Last-Event-ID` replay (`C06-3`).
#[derive(Clone, Debug)]
struct BufferedFrame {
    seq: u64,
    recorded_at: Mono,
    bytes: Bytes,
}

/// Outcome of consulting [`LiveReplayBuffer`] on a `Last-Event-ID` reconnect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayOutcome {
    /// All requested frames since `last_event_id` are within the 60-second replay window.
    Frames(Vec<Bytes>),
    /// `last_event_id` fell outside the 60-second replay window (or was evicted): caller must emit
    /// an explicit `gap` event rather than pretending continuity.
    WindowExpired { earliest_available: Option<u64> },
}

/// Bounded 60-second per-stream SSE replay buffer (`C06-3`).
#[derive(Debug)]
pub struct LiveReplayBuffer {
    window: Duration,
    max_events: usize,
    frames: VecDeque<BufferedFrame>,
    last_seq: u64,
}

impl LiveReplayBuffer {
    /// Creates an empty replay buffer clamped to `<= 60 s`.
    pub fn new(window: Duration, max_events: usize) -> Self {
        Self {
            window: window.min(MAX_LIVE_REPLAY_WINDOW),
            max_events: max_events.max(1),
            frames: VecDeque::new(),
            last_seq: 0,
        }
    }

    /// Prunes any frame older than the configured `<= 60 s` replay window at `now`.
    pub fn prune(&mut self, now: Mono) {
        while let Some(front) = self.frames.front() {
            if now.since(front.recorded_at) > self.window {
                self.frames.pop_front();
            } else {
                break;
            }
        }
    }

    /// Records a newly emitted sequenced frame at monotonic timestamp `now`.
    pub fn push(&mut self, seq: u64, now: Mono, bytes: Bytes) {
        self.prune(now);
        if self.frames.len() >= self.max_events {
            self.frames.pop_front();
        }
        self.last_seq = self.last_seq.max(seq);
        self.frames.push_back(BufferedFrame {
            seq,
            recorded_at: now,
            bytes,
        });
    }

    /// Returns the last sequence number recorded.
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Looks up frames strictly after `last_event_id` within the 60-second window at `now`.
    pub fn replay_after(&mut self, last_event_id: u64, now: Mono) -> ReplayOutcome {
        self.prune(now);
        let Some(first) = self.frames.front() else {
            if last_event_id == 0 {
                return ReplayOutcome::Frames(Vec::new());
            }
            return ReplayOutcome::WindowExpired {
                earliest_available: None,
            };
        };
        // If the requested ID is strictly older than (earliest - 1), at least one event between
        // `last_event_id` and `first.seq` aged out of the 60 s window.
        if last_event_id.saturating_add(1) < first.seq {
            return ReplayOutcome::WindowExpired {
                earliest_available: Some(first.seq),
            };
        }
        if last_event_id > self.last_seq {
            return ReplayOutcome::WindowExpired {
                earliest_available: Some(first.seq),
            };
        }
        let out: Vec<Bytes> = self
            .frames
            .iter()
            .filter(|f| f.seq > last_event_id)
            .map(|f| f.bytes.clone())
            .collect();
        ReplayOutcome::Frames(out)
    }
}

/// Strictly parses `GET /api/v1/live` query parameters and `Last-Event-ID` header (`C06-3`).
///
/// Only `?ticket=<32hex>` is permitted in the query string — no selectors, expressions, or
/// credentials may appear in the URL. `Last-Event-ID`, if present, must be a single canonical
/// unsigned decimal integer.
pub fn parse_live_params(
    raw_query: Option<&str>,
    headers: &HeaderMap,
) -> Result<(Id, Option<u64>), Fault> {
    let query = raw_query.ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let mut ticket: Option<Id> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        };
        if k != "ticket" || ticket.is_some() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let parsed = v
            .parse::<Id>()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Id)))?;
        ticket = Some(parsed);
    }
    let ticket_id = ticket.ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Id)))?;

    let last_event_count = headers.get_all("last-event-id").iter().count();
    if last_event_count == 0 {
        return Ok((ticket_id, None));
    }
    if last_event_count > 1 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let raw_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let parsed_seq = sp_model::parse_canonical_u64(raw_id)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    Ok((ticket_id, Some(parsed_seq)))
}

#[derive(Serialize)]
struct RowEventPayload<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    sequence: String,
    watermarks: &'a [CursorDto],
    row: &'a serde_json::Value,
}

#[derive(Serialize)]
struct WatermarkEventPayload<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    sequence: String,
    watermarks: &'a [CursorDto],
}

#[derive(Serialize)]
struct GapEventPayload<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    sequence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    from: String,
    to: String,
    lag_commits: String,
    lag_age_ms: String,
    reason: &'a str,
}

#[derive(Serialize)]
struct RevokeEventPayload<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    reason: &'a str,
}

#[derive(Serialize)]
struct ErrorEventPayload<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    code: &'a str,
    detail: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stale_shards: Vec<String>,
}

/// Formats one SSE event frame with optional monotonic `id: <seq>`.
pub fn format_sse_frame(seq: Option<u64>, event_name: &str, json_data: &str) -> Bytes {
    let mut out = String::with_capacity(json_data.len() + 48);
    if let Some(id) = seq {
        out.push_str("id: ");
        out.push_str(&id.to_string());
        out.push('\n');
    }
    out.push_str("event: ");
    out.push_str(event_name);
    out.push_str("\ndata: ");
    out.push_str(json_data);
    out.push_str("\n\n");
    Bytes::from(out)
}

/// Streaming HTTP body backed by a bounded `tokio::sync::mpsc` channel.
struct SseChannelBody {
    rx: mpsc::Receiver<Bytes>,
    parent_ctx: Ctx,
}

impl Drop for SseChannelBody {
    fn drop(&mut self) {
        self.parent_ctx.cancel();
    }
}

impl HttpBody for SseChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Spawns the SSE pull driver over `stream` and returns an Axum `text/event-stream` [`Response`].
///
/// Guarantees:
/// - Calls `stream.next_item(ctx)` at least every `config.effective_poll_interval()` (`<= 5 s`).
/// - Revalidates scope before releasing every chunk (`C06-3`).
/// - Replays buffered frames from `replay_buffer` only within the 60-second window (`C06-3`).
/// - Immediately emits `event: revoke` and closes the stream on `Revoked` (`C05-10`, `C06-3`).
/// - Emits `event: error` with `code: "stale"` on `Stale` (`C05-10`).
pub fn build_sse_response(
    mut stream: Box<dyn LiveFeedStream>,
    last_event_id: Option<u64>,
    replay_buffer: Option<Arc<Mutex<LiveReplayBuffer>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    config: LiveSseConfig,
) -> Response {
    let poll_interval = config.effective_poll_interval();
    let write_timeout = config.write_timeout;
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    let parent_ctx = Ctx::background();
    let driver_ctx = parent_ctx.clone();

    tokio::spawn(async move {
        if !send_frame(
            &tx,
            Bytes::from_static(b": soundpost live\n\n"),
            write_timeout,
        )
        .await
        {
            return;
        }

        let owns_replay = stream.manages_own_replay();
        let mut seq: u64 = if owns_replay {
            0
        } else {
            replay_buffer
                .as_ref()
                .map(|b| {
                    b.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .last_seq()
                })
                .unwrap_or(0)
        };

        // If reconnecting with Last-Event-ID and an external replay buffer is attached, replay only within 60 s.
        if !owns_replay
            && let (Some(after_id), Some(buf_arc)) = (last_event_id, replay_buffer.as_ref())
        {
            let outcome = {
                let mut guard = buf_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.replay_after(after_id, clock.now_mono())
            };
            match outcome {
                ReplayOutcome::Frames(frames) => {
                    for frame in frames {
                        if driver_ctx.token().is_cancelled() {
                            return;
                        }
                        if let Err(fault) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                            return;
                        }
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                }
                ReplayOutcome::WindowExpired { earliest_available } => {
                    if let Err(fault) = stream.revalidate().await {
                        let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                        return;
                    }
                    seq = seq.saturating_add(1);
                    let to_val = earliest_available.unwrap_or(seq).max(1);
                    // Ensure `from <= to` even when a client supplies a future `Last-Event-ID`.
                    let from_val = if after_id >= to_val {
                        earliest_available.unwrap_or(1).min(to_val)
                    } else {
                        after_id.saturating_add(1)
                    };
                    let lag_commits = to_val.saturating_sub(from_val).saturating_add(1);
                    let payload = GapEventPayload {
                        event_type: "gap",
                        sequence: seq.to_string(),
                        group: None,
                        from: from_val.to_string(),
                        to: to_val.to_string(),
                        lag_commits: lag_commits.to_string(),
                        lag_age_ms: u64::try_from(config.effective_replay_window().as_millis())
                            .unwrap_or(60_000)
                            .to_string(),
                        reason: "replay_window_expired",
                    };
                    if let Ok(json) = serde_json::to_string(&payload) {
                        let frame = format_sse_frame(Some(seq), "gap", &json);
                        buf_arc
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(seq, clock.now_mono(), frame.clone());
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                }
            }
        }

        loop {
            if driver_ctx.token().is_cancelled() || tx.is_closed() {
                return;
            }
            // Leave a small margin below `poll_interval` when `poll_interval >= 25ms` so blocking
            // storage feeds (which poll every 5ms) exit cleanly via `DeadlineExceeded` before the
            // outer `tokio::time::timeout` fires, keeping the feed open and strictly `<= 5 s`.
            let ctx_budget = if poll_interval >= Duration::from_millis(25) {
                poll_interval.saturating_sub(Duration::from_millis(10))
            } else {
                poll_interval
            };
            let ctx = driver_ctx.child(&*clock, ctx_budget);

            let polled = tokio::time::timeout(poll_interval, stream.next_item(&ctx)).await;
            match polled {
                Err(_elapsed) => {
                    // Poll slice elapsed: enforce <= 5 s revalidation on idle streams (`C05-10`, `R-25`).
                    if let Err(fault) = stream.revalidate().await {
                        let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                        return;
                    }
                    if !send_frame(&tx, Bytes::from_static(b": heartbeat\n\n"), write_timeout).await
                    {
                        return;
                    }
                }
                Ok(Err(fault)) => match fault.code() {
                    Code::Timeout => {
                        if let Err(reval_err) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, reval_err, write_timeout).await;
                            return;
                        }
                        if !send_frame(&tx, Bytes::from_static(b": heartbeat\n\n"), write_timeout)
                            .await
                        {
                            return;
                        }
                    }
                    Code::Cancelled => return,
                    _ => {
                        let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                        return;
                    }
                },
                Ok(Ok(None)) => return,
                Ok(Ok(Some(item))) => match item {
                    LiveFeedItem::Revoked { reason } => {
                        let json = serde_json::to_string(&RevokeEventPayload {
                            event_type: "revoke",
                            reason,
                        })
                        .unwrap_or_else(|_| {
                            "{\"type\":\"revoke\",\"reason\":\"authority_revoked\"}".to_owned()
                        });
                        let frame = format_sse_frame(None, "revoke", &json);
                        let _ = send_frame(&tx, frame, write_timeout).await;
                        return;
                    }
                    LiveFeedItem::Stale { shards, detail } => {
                        let json = serde_json::to_string(&ErrorEventPayload {
                            event_type: "error",
                            code: "stale",
                            detail,
                            stale_shards: shards,
                        })
                        .unwrap_or_else(|_| {
                            "{\"type\":\"error\",\"code\":\"stale\",\"detail\":\"read_behind\"}"
                                .to_owned()
                        });
                        let frame = format_sse_frame(None, "error", &json);
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                    LiveFeedItem::Error { code, detail } => {
                        let json = serde_json::to_string(&ErrorEventPayload {
                            event_type: "error",
                            code,
                            detail,
                            stale_shards: Vec::new(),
                        })
                        .unwrap_or_else(|_| {
                            "{\"type\":\"error\",\"code\":\"unavailable\",\"detail\":\"unavailable\"}"
                                .to_owned()
                        });
                        let frame = format_sse_frame(None, "error", &json);
                        let _ = send_frame(&tx, frame, write_timeout).await;
                        return;
                    }
                    LiveFeedItem::Raw {
                        seq: raw_seq,
                        event,
                        payload,
                        terminal,
                    } => {
                        if !terminal && let Err(fault) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                            return;
                        }
                        if let Ok(json) = serde_json::to_string(&payload) {
                            let frame = format_sse_frame(raw_seq, event, &json);
                            if !send_frame(&tx, frame, write_timeout).await {
                                return;
                            }
                        }
                        if terminal {
                            return;
                        }
                    }
                    LiveFeedItem::Row { watermark, row } => {
                        if let Err(fault) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                            return;
                        }
                        seq = seq.saturating_add(1);
                        let payload = RowEventPayload {
                            event_type: "row",
                            sequence: seq.to_string(),
                            watermarks: &watermark,
                            row: &row,
                        };
                        let Ok(json) = serde_json::to_string(&payload) else {
                            return;
                        };
                        let frame = format_sse_frame(Some(seq), "row", &json);
                        if let Some(buf_arc) = replay_buffer.as_ref() {
                            buf_arc
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(seq, clock.now_mono(), frame.clone());
                        }
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                    LiveFeedItem::Watermark { watermarks } => {
                        if let Err(fault) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                            return;
                        }
                        seq = seq.saturating_add(1);
                        let payload = WatermarkEventPayload {
                            event_type: "watermark",
                            sequence: seq.to_string(),
                            watermarks: &watermarks,
                        };
                        let Ok(json) = serde_json::to_string(&payload) else {
                            return;
                        };
                        let frame = format_sse_frame(Some(seq), "watermark", &json);
                        if let Some(buf_arc) = replay_buffer.as_ref() {
                            buf_arc
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(seq, clock.now_mono(), frame.clone());
                        }
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                    LiveFeedItem::Gap {
                        group,
                        from,
                        to,
                        lag_commits,
                        lag_age_ms,
                    } => {
                        if let Err(fault) = stream.revalidate().await {
                            let _ = emit_terminal_fault(&tx, fault, write_timeout).await;
                            return;
                        }
                        seq = seq.saturating_add(1);
                        let payload = GapEventPayload {
                            event_type: "gap",
                            sequence: seq.to_string(),
                            group: Some(group.to_string()),
                            from: from.to_string(),
                            to: to.to_string(),
                            lag_commits: lag_commits.to_string(),
                            lag_age_ms: lag_age_ms.to_string(),
                            reason: "lag_exceeded",
                        };
                        let Ok(json) = serde_json::to_string(&payload) else {
                            return;
                        };
                        let frame = format_sse_frame(Some(seq), "gap", &json);
                        if let Some(buf_arc) = replay_buffer.as_ref() {
                            buf_arc
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(seq, clock.now_mono(), frame.clone());
                        }
                        if !send_frame(&tx, frame, write_timeout).await {
                            return;
                        }
                    }
                },
            }
        }
    });

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    let body = Body::new(SseChannelBody { rx, parent_ctx });
    (StatusCode::OK, headers, body).into_response()
}

async fn emit_terminal_fault(
    tx: &mpsc::Sender<Bytes>,
    fault: Fault,
    write_timeout: Duration,
) -> bool {
    if matches!(
        fault.code(),
        Code::Forbidden | Code::Unauthenticated | Code::NotFound
    ) {
        let json = serde_json::to_string(&RevokeEventPayload {
            event_type: "revoke",
            reason: "authority_revoked",
        })
        .unwrap_or_else(|_| "{\"type\":\"revoke\",\"reason\":\"authority_revoked\"}".to_owned());
        let frame = format_sse_frame(None, "revoke", &json);
        return send_frame(tx, frame, write_timeout).await;
    }
    let json = serde_json::to_string(&ErrorEventPayload {
        event_type: "error",
        code: fault.code().as_str(),
        detail: fault.detail(),
        stale_shards: Vec::new(),
    })
    .unwrap_or_else(|_| {
        "{\"type\":\"error\",\"code\":\"unavailable\",\"detail\":\"unavailable\"}".to_owned()
    });
    let frame = format_sse_frame(None, "error", &json);
    send_frame(tx, frame, write_timeout).await
}

async fn send_frame(tx: &mpsc::Sender<Bytes>, frame: Bytes, write_timeout: Duration) -> bool {
    tokio::time::timeout(write_timeout, tx.send(frame))
        .await
        .is_ok_and(|res| res.is_ok())
}
