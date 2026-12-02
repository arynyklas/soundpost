//! mTLS authentication, role-bound endpoints, and handshake version refusal tests (Task 2.12).
//!
//! Covers obligations `D3-3` and `I-rep-4` (`production test`).

mod pki_support;

use core::time::Duration;
use std::net::SocketAddr;

use pki_support::TestCa;
use sp_replica::net::conn::RawPeerConn;
use sp_replica::net::tls::build_client_config;
use sp_replica::net::{
    ChannelLane, FrameKind, Handshake, OutboundFrame, PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1,
    PeerRole, PeerTransport, PeerTransportConfig, SendStatus, encode_frame,
};
use sp_sim::Seed;

async fn start_server(
    ca: &TestCa,
    node_id: u64,
    local_role: PeerRole,
    expected_remote_role: PeerRole,
    allowed_nodes: &[u64],
    key_tag: u64,
) -> PeerTransport {
    let mat = ca.issue_peer(node_id, local_role, key_tag);
    let policy = ca.policy(local_role, expected_remote_role, allowed_nodes);
    let cfg = PeerTransportConfig::new(node_id, 1, local_role, Seed(key_tag));
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
    PeerTransport::bind(addr, cfg, mat, policy)
        .await
        .expect("bind server")
}

// obligation: D3-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_a_valid_certificate_of_this_installation_and_role_is_refused_before_any_frame_is_decoded()
 {
    let ca_a = TestCa::new("inst-a", 1000);
    let ca_b = TestCa::new("inst-b", 2000);

    // Server is node 1 (Peer role), allowing only nodes {1, 2}.
    let server = start_server(&ca_a, 1, PeerRole::Peer, PeerRole::Peer, &[1, 2], 1001).await;
    let addr = server.local_addr();
    let timeout = Duration::from_secs(3);

    // Case 1: Certificate signed by ANOTHER installation's CA -> refused during TLS handshake!
    {
        let foreign = ca_b.issue_peer(2, PeerRole::Peer, 2002);
        // Client trusts ca_a (server) so only server rejects the client cert.
        let mut mat = foreign;
        mat.ca_cert_der = ca_a.ca_cert_der.clone();
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let client_cfg = build_client_config(&mat, client_policy, Some(1)).expect("client cfg");
        let res = try_send_after_connect(addr, client_cfg, 2, PeerRole::Peer, timeout).await;
        assert!(res.is_err(), "foreign CA cert must be refused");
    }

    // Case 2: Certificate signed by our CA, but EXPIRED -> refused during TLS handshake!
    {
        let expired = ca_a.issue_expired(2, PeerRole::Peer, 1003);
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let client_cfg = build_client_config(&expired, client_policy, Some(1)).expect("client cfg");
        let res = try_send_after_connect(addr, client_cfg, 2, PeerRole::Peer, timeout).await;
        assert!(res.is_err(), "expired cert must be refused");
    }

    // Case 2b: Certificate signed by our CA, but NOT YET VALID (future notBefore) -> refused!
    {
        let future_cert = ca_a.issue_custom(
            2,
            "inst-a",
            PeerRole::Peer,
            "340101000000Z",
            "350101000000Z",
            1012,
        );
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let client_cfg =
            build_client_config(&future_cert, client_policy, Some(1)).expect("client cfg");
        let res = try_send_after_connect(addr, client_cfg, 2, PeerRole::Peer, timeout).await;
        assert!(res.is_err(), "not-yet-valid cert must be refused");
    }

    // Case 3: Valid CA + valid role, but node_id (99) is NOT in membership {1, 2} -> refused!
    {
        let unknown_node = ca_a.issue_peer(99, PeerRole::Peer, 1004);
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2, 99]);
        let client_cfg =
            build_client_config(&unknown_node, client_policy, Some(1)).expect("client cfg");
        let res = try_send_after_connect(addr, client_cfg, 99, PeerRole::Peer, timeout).await;
        assert!(res.is_err(), "unknown node_id must be refused");
    }

    // Case 4: Valid CA + valid node_id, but WRONG installation claim in SAN -> refused!
    {
        let wrong_inst = ca_a.issue_custom(
            2,
            "inst-other",
            PeerRole::Peer,
            "200101000000Z",
            "350101000000Z",
            1005,
        );
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let client_cfg =
            build_client_config(&wrong_inst, client_policy, Some(1)).expect("client cfg");
        let res = try_send_after_connect(addr, client_cfg, 2, PeerRole::Peer, timeout).await;
        assert!(res.is_err(), "wrong installation claim must be refused");
    }

    // Case 5: Valid cert for node 2, but handshake tries to spoof node_id = 1 -> refused before any frame!
    {
        let valid_n2 = ca_a.issue_peer(2, PeerRole::Peer, 1006);
        let client_policy = ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
        let client_cfg =
            build_client_config(&valid_n2, client_policy, Some(1)).expect("client cfg");
        let mut conn = RawPeerConn::connect_tls(addr, client_cfg, timeout)
            .await
            .expect("tls passes for valid cert");
        let spoof_hs = Handshake {
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: PEER_LAYOUT_VERSION_V1,
            node_id: 1, // spoofed: cert says 2!
            incarnation: 1,
            role: PeerRole::Peer,
            lane: ChannelLane::Control,
        };
        let hs_res = conn.exchange_handshake(&spoof_hs, timeout).await;
        assert!(
            hs_res.is_err(),
            "spoofed node_id in handshake must be refused"
        );
    }

    // Give server tasks a brief moment to tally rejections.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        server.frames_decoded(),
        0,
        "no frame may ever be decoded from any unauthorized or spoofed peer"
    );
    assert!(
        server.rejected_connections() >= 6,
        "all 6 invalid attempts must be counted as rejected"
    );

    // Control check: an authorized peer (node 2, valid cert & matching handshake) succeeds!
    let client = start_server(&ca_a, 2, PeerRole::Peer, PeerRole::Peer, &[1, 2], 1007).await;
    client.add_peer(1, addr);
    assert_eq!(
        client.send(1, OutboundFrame::ping(1, b"ok".to_vec()).expect("ping")),
        SendStatus::Queued
    );
    let got = tokio::time::timeout(timeout, server.recv())
        .await
        .expect("timeout")
        .expect("frame");
    assert_eq!(got.from, 2);
    assert_eq!(got.payload, b"ok");
    assert_eq!(server.frames_decoded(), 1);

    // Control check 2: SPIFFE-only peer certs (NO `dNSName = localhost`, or non-localhost DNS name)
    // MUST authenticate cleanly under installation CA + SPIFFE identity policy (`peer-v1.md` §4.1)!
    let uri_s = sp_replica::net::format_identity_uri("inst-a", PeerRole::Peer, 1);
    let uri_c = sp_replica::net::format_identity_uri("inst-a", PeerRole::Peer, 2);
    let spiffe_only_server_mat = ca_a.issue_with_uris(
        "node-1",
        "200101000000Z",
        "350101000000Z",
        &[uri_s.as_str()],
        &[], // no DNS SAN at all!
        1010,
    );
    let prod_dns_client_mat = ca_a.issue_with_uris(
        "node-2",
        "200101000000Z",
        "350101000000Z",
        &[uri_c.as_str()],
        &["node-2.cluster.internal"],
        1011,
    );
    let spiffe_server = PeerTransport::bind(
        "127.0.0.1:0".parse().expect("loopback"),
        PeerTransportConfig::new(1, 1, PeerRole::Peer, Seed(1010)),
        spiffe_only_server_mat,
        ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind spiffe-only server");
    let spiffe_client = PeerTransport::bind(
        "127.0.0.1:0".parse().expect("loopback"),
        PeerTransportConfig::new(2, 1, PeerRole::Peer, Seed(1011)),
        prod_dns_client_mat,
        ca_a.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]),
    )
    .await
    .expect("bind prod-dns client");
    spiffe_client.add_peer(1, spiffe_server.local_addr());
    assert_eq!(
        spiffe_client.send(
            1,
            OutboundFrame::ping(9, b"spiffe-ok".to_vec()).expect("ping")
        ),
        SendStatus::Queued
    );
    let got_spiffe = tokio::time::timeout(timeout, spiffe_server.recv_group(9))
        .await
        .expect("SPIFFE-only cert peer must connect without hardcoded localhost DNS SAN")
        .expect("spiffe frame");
    assert_eq!(got_spiffe.from, 2);
    assert_eq!(got_spiffe.payload, b"spiffe-ok");
    spiffe_client.shutdown().await;
    spiffe_server.shutdown().await;

    client.shutdown().await;
    server.shutdown().await;
}

// obligation: D3-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_role_endpoint_is_refused() {
    let ca = TestCa::new("inst-roles", 3000);
    let timeout = Duration::from_secs(3);

    // 1. Peer endpoint (expects remote PeerRole::Peer) refuses an Ingest certificate.
    let peer_ep = start_server(&ca, 1, PeerRole::Peer, PeerRole::Peer, &[1, 2], 3001).await;
    let ingest_cert = ca.issue_peer(2, PeerRole::Ingest, 3002);
    let client_policy = ca.policy(PeerRole::Ingest, PeerRole::Peer, &[1, 2]);
    let client_cfg = build_client_config(&ingest_cert, client_policy, Some(1)).expect("cfg");
    assert!(
        try_send_after_connect(
            peer_ep.local_addr(),
            client_cfg,
            2,
            PeerRole::Ingest,
            timeout
        )
        .await
        .is_err(),
        "ingest cert must be refused on peer endpoint"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(peer_ep.frames_decoded(), 0);

    // 2. Reverse direction: Ingest endpoint (expects remote PeerRole::Ingest) refuses a Peer certificate!
    let ingest_ep = start_server(&ca, 1, PeerRole::Ingest, PeerRole::Ingest, &[1, 2], 3003).await;
    let peer_cert = ca.issue_peer(2, PeerRole::Peer, 3004);
    let rev_policy = ca.policy(PeerRole::Peer, PeerRole::Ingest, &[1, 2]);
    let rev_cfg = build_client_config(&peer_cert, rev_policy, Some(1)).expect("cfg");
    assert!(
        try_send_after_connect(ingest_ep.local_addr(), rev_cfg, 2, PeerRole::Peer, timeout)
            .await
            .is_err(),
        "peer cert must be refused on non-peer (ingest) endpoint"
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(ingest_ep.frames_decoded(), 0);

    // 3. Client side also refuses a server presenting the wrong role (peer client connecting to ingest server).
    let client_expecting_peer = ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
    let strict_client_cfg =
        build_client_config(&peer_cert, client_expecting_peer, Some(1)).expect("cfg");
    assert!(
        RawPeerConn::connect_tls(ingest_ep.local_addr(), strict_client_cfg, timeout)
            .await
            .is_err(),
        "peer client must refuse a server whose cert has role Ingest"
    );

    peer_ep.shutdown().await;
    ingest_ep.shutdown().await;
}

// obligation: I-rep-4, D3-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handshake_with_an_unknown_format_or_layout_version_is_refused() {
    let ca = TestCa::new("inst-ver", 4000);
    let server = start_server(&ca, 1, PeerRole::Peer, PeerRole::Peer, &[1, 2], 4001).await;
    let addr = server.local_addr();
    let timeout = Duration::from_secs(3);

    let peer2 = ca.issue_peer(2, PeerRole::Peer, 4002);
    let policy = ca.policy(PeerRole::Peer, PeerRole::Peer, &[1, 2]);
    let client_cfg = build_client_config(&peer2, policy, Some(1)).expect("cfg");

    // 1. Unknown format_version (99) is refused immediately before any frame.
    {
        let mut conn = RawPeerConn::connect_tls(addr, client_cfg.clone(), timeout)
            .await
            .expect("tls succeeds");
        let bad_format = Handshake {
            format_version: 99,
            layout_version: PEER_LAYOUT_VERSION_V1,
            node_id: 2,
            incarnation: 1,
            role: PeerRole::Peer,
            lane: ChannelLane::Control,
        };
        assert!(
            conn.exchange_handshake(&bad_format, timeout).await.is_err(),
            "unknown format version must be refused"
        );
    }

    // 2. Unknown layout_version (7) is refused immediately before any frame.
    {
        let mut conn = RawPeerConn::connect_tls(addr, client_cfg, timeout)
            .await
            .expect("tls succeeds");
        let bad_layout = Handshake {
            format_version: PEER_WIRE_VERSION_V1,
            layout_version: 7,
            node_id: 2,
            incarnation: 1,
            role: PeerRole::Peer,
            lane: ChannelLane::Control,
        };
        assert!(
            conn.exchange_handshake(&bad_layout, timeout).await.is_err(),
            "unknown layout version must be refused"
        );
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.frames_decoded(), 0);
    assert!(server.rejected_connections() >= 2);

    server.shutdown().await;
}

async fn try_send_after_connect(
    addr: SocketAddr,
    client_cfg: std::sync::Arc<rustls::ClientConfig>,
    node_id: u64,
    role: PeerRole,
    timeout: Duration,
) -> Result<(), String> {
    let mut conn = RawPeerConn::connect_tls(addr, client_cfg, timeout)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    let hs = Handshake {
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        node_id,
        incarnation: 1,
        role,
        lane: ChannelLane::Control,
    };
    conn.exchange_handshake(&hs, timeout)
        .await
        .map_err(|e| format!("hs: {e}"))?;
    let frame = encode_frame(FrameKind::Ping, 0, 1, b"probe").map_err(|e| format!("enc: {e}"))?;
    conn.write_raw_bytes(&frame)
        .await
        .map_err(|e| format!("write: {e}"))?;
    // Attempt to read back or confirm the peer hasn't closed with an alert.
    match conn.read_frame(Duration::from_millis(200)).await {
        Err(sp_replica::net::conn::ConnError::Timeout) => Ok(()),
        Err(e) => Err(format!("closed: {e}")),
        Ok(_) => Ok(()),
    }
}
