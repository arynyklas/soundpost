//! Host-side tokio mutual-TLS 1.3 two-lane peer transport server and outbound driver
//! (Task 2.12). Exempt from `lint-seams`.
//!
//! Architecture:
//! - Every peer link uses two independent mTLS 1.3 TCP streams: [`ChannelLane::Control`] for
//!   heartbeats, votes, Raft messages, leader calls/replies, and pings, and
//!   [`ChannelLane::Snapshot`] for bulk `SnapshotChunk` frames (`I-rep-4`).
//! - Both lanes share one sans-IO [`PeerScheduler`] (`net/flow.rs`), enforcing combined queued +
//!   in-flight byte and count budgets, per-group isolation, idle heartbeat supersession,
//!   read-fence heartbeat priority, and safe contiguous append merging (`I-rep-6`, `I-rep-7`).
//! - Inbound connections authenticate via `PeerClientVerifier` inside TLS 1.3, then validate the
//!   32-byte `peer-v1` handshake against the verified certificate identity (never trusting sender
//!   claims) before decoding any frame (`D3-3`).
//! - Inbound frames dispatch non-blockingly into [`InboundDispatcher`] per-group mailboxes so a
//!   stalled receiving handler on one group never blocks other groups (`I-rep-6`).
//! - [`PeerTransport::shutdown`] closes the scheduler, wakes all blocked `send_or_wait` waiters,
//!   and shuts down listener and peer lane tasks cleanly (`I-rep-7`).

use core::fmt;
use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use sp_sim::{Mono, Seed};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::client::TlsStream;

use crate::net::conn::{connect_mtls, read_frame_bounded, read_handshake, write_handshake};
use crate::net::flow::{
    AuthenticatedPeer, FlowConfig, InboundDispatcher, InboundFrame, NetNotice, OutboundFrame,
    PeerNet, PeerScheduler, PeerStats, ReconnectBackoff, SendStatus, UnreachableReason,
};
use crate::net::tls::{
    PeerTlsPolicy, TlsConfigError, TlsMaterial, build_client_config, build_server_config,
};
use crate::net::wire::{
    ChannelLane, Handshake, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, PeerRole, encode_frame,
};
use crate::net::x509::extract_peer_identity;

/// Configuration for one node's [`PeerTransport`].
#[derive(Clone, Debug)]
pub struct PeerTransportConfig {
    pub node_id: u64,
    pub incarnation: u64,
    pub role: PeerRole,
    pub format_version: u16,
    pub layout_version: u16,
    pub flow: FlowConfig,
    pub handshake_timeout: Duration,
    pub seed: Seed,
}

impl PeerTransportConfig {
    pub fn new(node_id: u64, incarnation: u64, role: PeerRole, seed: Seed) -> PeerTransportConfig {
        PeerTransportConfig {
            node_id,
            incarnation,
            role,
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
            flow: FlowConfig::default(),
            handshake_timeout: Duration::from_secs(5),
            seed,
        }
    }
}

/// Errors returned when binding a [`PeerTransport`].
#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Tls(TlsConfigError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "transport I/O error: {e}"),
            TransportError::Tls(e) => write!(f, "transport TLS error: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

struct Inner {
    config: PeerTransportConfig,
    tls_material: TlsMaterial,
    tls_policy: PeerTlsPolicy,
    start: Instant,
    scheduler: StdMutex<PeerScheduler>,
    inbound: StdMutex<InboundDispatcher>,
    outbound_notify: Notify,
    inbound_notify: Notify,
    shutdown_notify: Notify,
    shutdown: AtomicBool,
    frames_decoded: AtomicU64,
    rejected_connections: AtomicU64,
    expected_incarnations: StdMutex<BTreeMap<u64, u64>>,
    peer_tasks: StdMutex<BTreeMap<u64, Vec<JoinHandle<()>>>>,
    conn_tasks: StdMutex<Vec<JoinHandle<()>>>,
    accept_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Inner {
    fn now_mono(&self) -> Mono {
        let nanos = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Mono::from_nanos(nanos)
    }

    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

/// Production host-side two-lane mTLS 1.3 peer transport (`I-rep-4`, `I-rep-6`, `I-rep-7`, `D3-3`,
/// `D6-17`).
pub struct PeerTransport {
    addr: SocketAddr,
    inner: Arc<Inner>,
}

impl PeerTransport {
    /// Binds a mutual-TLS 1.3 peer listener on `bind_addr` and starts accepting connections.
    pub async fn bind(
        bind_addr: SocketAddr,
        config: PeerTransportConfig,
        tls_material: TlsMaterial,
        tls_policy: PeerTlsPolicy,
    ) -> Result<PeerTransport, TransportError> {
        let server_cfg =
            build_server_config(&tls_material, tls_policy.clone()).map_err(TransportError::Tls)?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(TransportError::Io)?;
        let addr = listener.local_addr().map_err(TransportError::Io)?;
        let acceptor = TlsAcceptor::from(server_cfg);

        let scheduler = PeerScheduler::new(config.flow.clone());
        let inbound = InboundDispatcher::new(config.flow.inbound_group_capacity);

        let inner = Arc::new(Inner {
            config,
            tls_material,
            tls_policy,
            start: Instant::now(),
            scheduler: StdMutex::new(scheduler),
            inbound: StdMutex::new(inbound),
            outbound_notify: Notify::new(),
            inbound_notify: Notify::new(),
            shutdown_notify: Notify::new(),
            shutdown: AtomicBool::new(false),
            frames_decoded: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            expected_incarnations: StdMutex::new(BTreeMap::new()),
            peer_tasks: StdMutex::new(BTreeMap::new()),
            conn_tasks: StdMutex::new(Vec::new()),
            accept_task: StdMutex::new(None),
        });

        let accept_inner = inner.clone();
        let handle = tokio::spawn(async move {
            accept_loop(accept_inner, listener, acceptor).await;
        });
        *inner.accept_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);

        Ok(PeerTransport { addr, inner })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Registers the control-authorized durable incarnation for `node_id` (`D3-5`, Task 2.14).
    /// Any inbound or outbound peer handshake presenting a different incarnation for `node_id` is
    /// refused before any wire frame is decoded.
    pub fn set_expected_incarnation(&self, node_id: u64, incarnation: u64) {
        self.inner
            .expected_incarnations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node_id, incarnation);
    }

    /// Removes any expected incarnation pin for `node_id`.
    pub fn clear_expected_incarnation(&self, node_id: u64) {
        self.inner
            .expected_incarnations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&node_id);
    }

    /// Registers an outbound peer address and starts its independent Control and Snapshot lane
    /// writer tasks. No-op if the transport has already shut down.
    pub fn add_peer(&self, peer_id: u64, addr: SocketAddr) {
        let mut tasks = self
            .inner
            .peer_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.inner.is_shutdown() {
            return;
        }
        if let Some(old) = tasks.remove(&peer_id) {
            for h in old {
                h.abort();
            }
        }
        let mut handles = Vec::with_capacity(2);
        for lane in [ChannelLane::Control, ChannelLane::Snapshot] {
            let inner = self.inner.clone();
            let h = tokio::spawn(async move {
                peer_lane_loop(inner, peer_id, addr, lane).await;
            });
            handles.push(h);
        }
        tasks.insert(peer_id, handles);
        self.inner.outbound_notify.notify_waiters();
    }

    /// Non-blocking enqueue into the peer's bounded scheduler.
    pub fn send(&self, to: u64, frame: OutboundFrame) -> SendStatus {
        let now = self.inner.now_mono();
        let status = {
            let mut sched = self
                .inner
                .scheduler
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            sched.enqueue(to, frame, now)
        };
        if matches!(
            status,
            SendStatus::Queued | SendStatus::Superseded | SendStatus::Merged
        ) {
            self.inner.outbound_notify.notify_waiters();
        }
        status
    }

    /// Enqueues `frame` for `to`, waiting if the peer's queue is temporarily full until capacity
    /// frees up or [`PeerTransport::shutdown`] releases all blocked waiters (`I-rep-7`).
    pub async fn send_or_wait(&self, to: u64, frame: OutboundFrame) -> SendStatus {
        loop {
            let notified_out = self.inner.outbound_notify.notified();
            let notified_shut = self.inner.shutdown_notify.notified();
            tokio::pin!(notified_out);
            tokio::pin!(notified_shut);
            // Register waiters BEFORE checking `is_shutdown` or `scheduler` to prevent lost wakeups.
            notified_out.as_mut().enable();
            notified_shut.as_mut().enable();
            if self.inner.is_shutdown() {
                return SendStatus::Unreachable(UnreachableReason::Closed);
            }
            let now = self.inner.now_mono();
            let status = {
                let mut sched = self
                    .inner
                    .scheduler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                sched.enqueue(to, frame.clone(), now)
            };
            match status {
                SendStatus::Unreachable(
                    UnreachableReason::QueueFull | UnreachableReason::GroupQueueFull,
                ) => {
                    tokio::select! {
                        _ = &mut notified_shut => return SendStatus::Unreachable(UnreachableReason::Closed),
                        _ = &mut notified_out => continue,
                    }
                }
                other => {
                    if matches!(
                        other,
                        SendStatus::Queued | SendStatus::Superseded | SendStatus::Merged
                    ) {
                        self.inner.outbound_notify.notify_waiters();
                    }
                    return other;
                }
            }
        }
    }

    /// Drains transport-level notifications (e.g. `Unreachable`).
    pub fn poll_notices(&self) -> Vec<NetNotice> {
        self.inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_notices()
    }

    /// Waits for the next inbound frame from any group (fair round-robin) or `None` on shutdown.
    pub async fn recv(&self) -> Option<InboundFrame> {
        loop {
            let notified_in = self.inner.inbound_notify.notified();
            let notified_shut = self.inner.shutdown_notify.notified();
            tokio::pin!(notified_in);
            tokio::pin!(notified_shut);
            notified_in.as_mut().enable();
            notified_shut.as_mut().enable();
            if let Some(frame) = self
                .inner
                .inbound
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_any()
            {
                return Some(frame);
            }
            if self.inner.is_shutdown() {
                return None;
            }
            tokio::select! {
                _ = &mut notified_shut => return None,
                _ = &mut notified_in => continue,
            }
        }
    }

    /// Waits for the next inbound frame addressed to `group`, isolated from stalled sibling groups.
    pub async fn recv_group(&self, group: u128) -> Option<InboundFrame> {
        loop {
            let notified_in = self.inner.inbound_notify.notified();
            let notified_shut = self.inner.shutdown_notify.notified();
            tokio::pin!(notified_in);
            tokio::pin!(notified_shut);
            notified_in.as_mut().enable();
            notified_shut.as_mut().enable();
            if let Some(frame) = self
                .inner
                .inbound
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_group(group)
            {
                return Some(frame);
            }
            if self.inner.is_shutdown() {
                return None;
            }
            tokio::select! {
                _ = &mut notified_shut => return None,
                _ = &mut notified_in => continue,
            }
        }
    }

    /// Waits for the next inbound frame addressed to `group` together with the certificate-bound
    /// [`AuthenticatedPeer`] verified during the mTLS 1.3 handshake (`D3-7`).
    pub async fn recv_group_authenticated(
        &self,
        group: u128,
    ) -> Option<(InboundFrame, AuthenticatedPeer)> {
        loop {
            let notified_in = self.inner.inbound_notify.notified();
            let notified_shut = self.inner.shutdown_notify.notified();
            tokio::pin!(notified_in);
            tokio::pin!(notified_shut);
            notified_in.as_mut().enable();
            notified_shut.as_mut().enable();
            if let Some(pair) = self
                .inner
                .inbound
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_group_authenticated(group)
            {
                return Some(pair);
            }
            if self.inner.is_shutdown() {
                return None;
            }
            tokio::select! {
                _ = &mut notified_shut => return None,
                _ = &mut notified_in => continue,
            }
        }
    }

    /// Waits for the next inbound frame across all groups together with its certificate-bound
    /// [`AuthenticatedPeer`] (`D3-7`).
    pub async fn recv_authenticated(&self) -> Option<(InboundFrame, AuthenticatedPeer)> {
        loop {
            let notified_in = self.inner.inbound_notify.notified();
            let notified_shut = self.inner.shutdown_notify.notified();
            tokio::pin!(notified_in);
            tokio::pin!(notified_shut);
            notified_in.as_mut().enable();
            notified_shut.as_mut().enable();
            if let Some(pair) = self
                .inner
                .inbound
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recv_any_authenticated()
            {
                return Some(pair);
            }
            if self.inner.is_shutdown() {
                return None;
            }
            tokio::select! {
                _ = &mut notified_shut => return None,
                _ = &mut notified_in => continue,
            }
        }
    }

    /// Non-blocking receive across all groups.
    pub fn try_recv(&self) -> Option<InboundFrame> {
        self.inner
            .inbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_any()
    }

    pub fn stats(&self, peer_id: u64) -> PeerStats {
        self.inner
            .scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats(peer_id)
    }

    /// Number of wire frames successfully decoded AFTER mTLS and handshake validation.
    pub fn frames_decoded(&self) -> u64 {
        self.inner.frames_decoded.load(Ordering::Acquire)
    }

    /// Number of inbound connections rejected during mTLS or handshake validation.
    pub fn rejected_connections(&self) -> u64 {
        self.inner.rejected_connections.load(Ordering::Acquire)
    }

    /// Shuts down the transport, releases all blocked waiters, and stops background tasks (`I-rep-7`).
    pub async fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::Release);
        {
            let mut sched = self
                .inner
                .scheduler
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            sched.shutdown();
        }
        self.inner.shutdown_notify.notify_waiters();
        self.inner.outbound_notify.notify_waiters();
        self.inner.inbound_notify.notify_waiters();

        let accept = self
            .inner
            .accept_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = accept {
            h.abort();
            let _ = h.await;
        }
        let peer_handles: Vec<JoinHandle<()>> = {
            let mut map = self
                .inner
                .peer_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            core::mem::take(&mut *map).into_values().flatten().collect()
        };
        for h in peer_handles {
            h.abort();
            let _ = h.await;
        }
        let conn_handles: Vec<JoinHandle<()>> = {
            let mut list = self
                .inner
                .conn_tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            core::mem::take(&mut *list)
        };
        for h in conn_handles {
            h.abort();
            let _ = h.await;
        }
    }
}

impl PeerNet for PeerTransport {
    fn send(&mut self, to: u64, frame: OutboundFrame) -> SendStatus {
        PeerTransport::send(self, to, frame)
    }

    fn poll_notices(&mut self) -> Vec<NetNotice> {
        PeerTransport::poll_notices(self)
    }

    fn try_recv(&mut self) -> Option<InboundFrame> {
        PeerTransport::try_recv(self)
    }
}

async fn accept_loop(inner: Arc<Inner>, listener: TcpListener, acceptor: TlsAcceptor) {
    loop {
        let notified_shut = inner.shutdown_notify.notified();
        tokio::pin!(notified_shut);
        notified_shut.as_mut().enable();
        if inner.is_shutdown() {
            break;
        }
        let accepted = tokio::select! {
            _ = &mut notified_shut => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, _peer_addr)) = accepted else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let conn_inner = inner.clone();
        let conn_acceptor = acceptor.clone();
        let h = tokio::spawn(async move {
            handle_inbound_conn(conn_inner, tcp, conn_acceptor).await;
        });
        let mut list = inner.conn_tasks.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|t| !t.is_finished());
        list.push(h);
    }
}

async fn handle_inbound_conn(inner: Arc<Inner>, tcp: TcpStream, acceptor: TlsAcceptor) {
    let hs_timeout = inner.config.handshake_timeout;

    // 1. Mutual TLS 1.3 handshake (installation CA + expiry + role + membership checked inside TLS!).
    let tls_res = tokio::time::timeout(hs_timeout, acceptor.accept(tcp)).await;
    let Ok(Ok(mut tls)) = tls_res else {
        inner.rejected_connections.fetch_add(1, Ordering::Release);
        return;
    };

    // 2. Extract authenticated peer identity strictly from the verified client certificate.
    let cert_identity = {
        let Some(certs) = tls.get_ref().1.peer_certificates() else {
            inner.rejected_connections.fetch_add(1, Ordering::Release);
            return;
        };
        let Some(leaf) = certs.first() else {
            inner.rejected_connections.fetch_add(1, Ordering::Release);
            return;
        };
        match extract_peer_identity(leaf.as_ref()) {
            Ok(id) => id,
            Err(_) => {
                inner.rejected_connections.fetch_add(1, Ordering::Release);
                return;
            }
        }
    };

    // 3. Read and validate 32-byte `peer-v1` handshake (version + layout + cert identity match).
    let remote_hs = match read_handshake(&mut tls, hs_timeout).await {
        Ok(hs) => hs,
        Err(_) => {
            inner.rejected_connections.fetch_add(1, Ordering::Release);
            return;
        }
    };
    if remote_hs.node_id != cert_identity.node_id || remote_hs.role != cert_identity.role {
        inner.rejected_connections.fetch_add(1, Ordering::Release);
        return;
    }
    let inc_mismatch = inner
        .expected_incarnations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&remote_hs.node_id)
        .is_some_and(|&expected| expected != remote_hs.incarnation);
    if inc_mismatch {
        inner.rejected_connections.fetch_add(1, Ordering::Release);
        return;
    }

    // 4. Reply with our own 32-byte `peer-v1` handshake.
    let local_hs = Handshake {
        format_version: inner.config.format_version,
        layout_version: inner.config.layout_version,
        node_id: inner.config.node_id,
        incarnation: inner.config.incarnation,
        role: inner.config.role,
        lane: remote_hs.lane,
    };
    if write_handshake(&mut tls, &local_hs).await.is_err() {
        inner.rejected_connections.fetch_add(1, Ordering::Release);
        return;
    }

    // 5. Bounded frame read loop: refuses oversized frames BEFORE allocation or decode.
    loop {
        let notified_shut = inner.shutdown_notify.notified();
        tokio::pin!(notified_shut);
        notified_shut.as_mut().enable();
        if inner.is_shutdown() {
            break;
        }
        let frame_res = tokio::select! {
            _ = &mut notified_shut => break,
            res = read_frame_bounded(&mut tls, None) => res,
        };
        let Ok(frame) = frame_res else {
            break;
        };
        inner.frames_decoded.fetch_add(1, Ordering::Release);
        let auth_peer = AuthenticatedPeer {
            installation: cert_identity.installation.clone(),
            node_id: cert_identity.node_id,
            incarnation: remote_hs.incarnation,
            role: cert_identity.role,
        };
        let inbound = InboundFrame {
            from: cert_identity.node_id,
            group: frame.header.group,
            kind: frame.header.kind,
            flags: frame.header.flags,
            payload: frame.payload,
        };
        {
            let mut disp = inner.inbound.lock().unwrap_or_else(|e| e.into_inner());
            let _ = disp.deliver_authenticated(inbound, auth_peer);
        }
        inner.inbound_notify.notify_waiters();
    }
}

async fn peer_lane_loop(inner: Arc<Inner>, peer_id: u64, addr: SocketAddr, lane: ChannelLane) {
    let client_cfg =
        match build_client_config(&inner.tls_material, inner.tls_policy.clone(), Some(peer_id)) {
            Ok(cfg) => cfg,
            Err(_) => return,
        };

    let lane_label = match lane {
        ChannelLane::Control => format!("peer-{peer_id}-control"),
        ChannelLane::Snapshot => format!("peer-{peer_id}-snapshot"),
    };
    let mut backoff = ReconnectBackoff::new(
        inner.config.flow.reconnect_base_ns,
        inner.config.flow.reconnect_max_ns,
        inner.config.seed.fork(&lane_label).rng(),
    );
    let mut conn: Option<TlsStream<TcpStream>> = None;

    loop {
        // Wait until at least one frame is ready for `(peer_id, lane)`.
        // Register waiters BEFORE checking `is_shutdown` and `scheduler` to avoid lost wakeups.
        let notified_out = inner.outbound_notify.notified();
        let notified_shut = inner.shutdown_notify.notified();
        tokio::pin!(notified_out);
        tokio::pin!(notified_shut);
        notified_out.as_mut().enable();
        notified_shut.as_mut().enable();
        if inner.is_shutdown() {
            break;
        }

        let (ready, sleep_dur) = {
            let now = inner.now_mono();
            let sched = inner.scheduler.lock().unwrap_or_else(|e| e.into_inner());
            if sched.has_ready(peer_id, lane, now) {
                (true, None)
            } else {
                let delay = sched
                    .next_delayed_ready_time(peer_id, lane, now)
                    .map(|t| Duration::from_nanos(t.as_nanos().saturating_sub(now.as_nanos())));
                (false, delay)
            }
        };
        if !ready {
            match sleep_dur {
                Some(d) => {
                    tokio::select! {
                        _ = &mut notified_shut => break,
                        _ = &mut notified_out => continue,
                        _ = tokio::time::sleep(d) => continue,
                    }
                }
                None => {
                    tokio::select! {
                        _ = &mut notified_shut => break,
                        _ = &mut notified_out => continue,
                    }
                }
            }
        }

        // Detect peer FIN/RST/CloseNotify on an idle unidirectional outbound stream BEFORE popping
        // the next frame so we never write a fresh frame into a half-closed socket.
        if let Some(stream) = conn.as_ref() {
            let mut probe = [0u8; 1];
            match stream.get_ref().0.try_read(&mut probe) {
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => {
                    conn = None;
                }
            }
        }

        // Ensure an authenticated, handshaked mTLS stream is open on this lane before popping.
        let mut fresh_conn = false;
        if conn.is_none() {
            match connect_and_handshake(&inner, peer_id, addr, lane, client_cfg.clone()).await {
                Ok(stream) => {
                    backoff.reset();
                    conn = Some(stream);
                    fresh_conn = true;
                }
                Err(_) => {
                    let shut = inner.shutdown_notify.notified();
                    tokio::pin!(shut);
                    shut.as_mut().enable();
                    if inner.is_shutdown() {
                        break;
                    }
                    let delay = Duration::from_nanos(backoff.next_delay_ns());
                    tokio::select! {
                        _ = &mut shut => break,
                        _ = tokio::time::sleep(delay) => continue,
                    }
                }
            }
        }

        // Pop the highest-priority ready frame and transmit it.
        let popped = {
            let now = inner.now_mono();
            let mut sched = inner.scheduler.lock().unwrap_or_else(|e| e.into_inner());
            sched.pop_ready(peer_id, lane, now)
        };
        let Some((frame, token)) = popped else {
            continue;
        };

        let encoded = match encode_frame(frame.kind, frame.flags, frame.group, &frame.payload) {
            Ok(b) => b,
            Err(_) => {
                inner
                    .scheduler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_sent(token);
                inner.outbound_notify.notify_waiters();
                continue;
            }
        };

        let mut write_ok = if let Some(stream) = conn.as_mut() {
            let shut = inner.shutdown_notify.notified();
            tokio::pin!(shut);
            shut.as_mut().enable();
            if inner.is_shutdown() {
                false
            } else {
                let res = tokio::select! {
                    _ = &mut shut => Err(()),
                    r = async {
                        stream.write_all(&encoded).await?;
                        stream.flush().await
                    } => r.map_err(|_| ()),
                };
                res.is_ok()
            }
        } else {
            false
        };

        // If a reused stream broke mid-write (raced with peer restart or relay drop), reconnect
        // once and retry this frame before treating the lane as disconnected.
        if !write_ok && !fresh_conn && !inner.is_shutdown() {
            conn = None;
            if let Ok(mut stream) =
                connect_and_handshake(&inner, peer_id, addr, lane, client_cfg.clone()).await
            {
                backoff.reset();
                let shut = inner.shutdown_notify.notified();
                tokio::pin!(shut);
                shut.as_mut().enable();
                if !inner.is_shutdown() {
                    let res = tokio::select! {
                        _ = &mut shut => Err(()),
                        r = async {
                            stream.write_all(&encoded).await?;
                            stream.flush().await
                        } => r.map_err(|_| ()),
                    };
                    if res.is_ok() {
                        write_ok = true;
                        conn = Some(stream);
                    }
                }
            }
        }

        {
            let mut sched = inner.scheduler.lock().unwrap_or_else(|e| e.into_inner());
            sched.on_sent(token);
            if !write_ok {
                // Only clear this lane's in-flight accounting; leave the sibling lane intact!
                sched.on_lane_disconnect(peer_id, lane);
            }
        }
        inner.outbound_notify.notify_waiters();

        if !write_ok {
            conn = None;
            let shut = inner.shutdown_notify.notified();
            tokio::pin!(shut);
            shut.as_mut().enable();
            if inner.is_shutdown() {
                break;
            }
            let delay = Duration::from_nanos(backoff.next_delay_ns());
            tokio::select! {
                _ = &mut shut => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

async fn connect_and_handshake(
    inner: &Inner,
    peer_id: u64,
    addr: SocketAddr,
    lane: ChannelLane,
    client_cfg: Arc<rustls::ClientConfig>,
) -> Result<TlsStream<TcpStream>, ()> {
    let hs_timeout = inner.config.handshake_timeout;
    let (mut stream, remote_id) = connect_mtls(addr, client_cfg, hs_timeout)
        .await
        .map_err(|_| ())?;
    if remote_id.node_id != peer_id {
        return Err(());
    }
    let local_hs = Handshake {
        format_version: inner.config.format_version,
        layout_version: inner.config.layout_version,
        node_id: inner.config.node_id,
        incarnation: inner.config.incarnation,
        role: inner.config.role,
        lane,
    };
    write_handshake(&mut stream, &local_hs)
        .await
        .map_err(|_| ())?;
    let remote_hs = read_handshake(&mut stream, hs_timeout)
        .await
        .map_err(|_| ())?;
    if remote_hs.node_id != remote_id.node_id
        || remote_hs.role != remote_id.role
        || remote_hs.lane != lane
    {
        return Err(());
    }
    let inc_mismatch = inner
        .expected_incarnations
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&remote_hs.node_id)
        .is_some_and(|&expected| expected != remote_hs.incarnation);
    if inc_mismatch {
        inner.rejected_connections.fetch_add(1, Ordering::Release);
        return Err(());
    }
    Ok(stream)
}
