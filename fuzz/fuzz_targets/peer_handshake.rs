//! Peer transport handshake, durable member identity, frame header, forwarded leader-call wire,
//! and X.509 SPIFFE role-binding validation without blocking I/O (Task 2.23 Step 4, `I-g2-4`).
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use sp_replica::call::{
    AuthenticatedPeer, AuthorityContext, decode_leader_call, decode_leader_reply,
    encode_leader_call, encode_leader_reply, validate_forwarded_caller,
};
use sp_replica::identity::MemberIdentity;
use sp_replica::net::{
    HANDSHAKE_LEN, PEER_FRAME_HEADER_LEN, PeerRole, crc32c, decode_frame, decode_frame_header,
    decode_handshake, encode_handshake, extract_peer_identity, format_identity_uri,
    parse_identity_uri,
};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };

    // 1. Peer handshake (`SPPH` v1) + role/lane/incarnation binding.
    let mut hs_bytes = rest.to_vec();
    if flags & 1 != 0 && hs_bytes.len() == HANDSHAKE_LEN {
        let c = crc32c(&hs_bytes[..28]);
        hs_bytes[28..32].copy_from_slice(&c.to_le_bytes());
    }
    let hs_opt = decode_handshake(&hs_bytes).ok();
    if let Some(hs) = hs_opt {
        let again = encode_handshake(&hs).expect("decoded handshake re-encodes");
        assert_eq!(again.as_slice(), hs_bytes.as_slice());
    }

    // 2. Durable MemberIdentity (`SPID` v1).
    let mut id_bytes = rest.to_vec();
    if flags & 2 != 0 && id_bytes.len() >= 48 {
        let body_len = id_bytes.len() - 4;
        let c = crc32c(&id_bytes[..body_len]);
        id_bytes[body_len..].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(mid) = MemberIdentity::decode(&id_bytes) {
        let again = mid.encode().expect("decoded MemberIdentity re-encodes");
        assert_eq!(again, id_bytes);
    }

    // 3. Frame header + full frame bounds.
    if rest.len() >= PEER_FRAME_HEADER_LEN {
        let _ = decode_frame_header(rest);
        let _ = decode_frame(rest);
    }

    // 4. X.509 SPIFFE identity & role-binding extraction (zero blocking I/O).
    let cert_id = extract_peer_identity(rest).ok().or_else(|| {
        core::str::from_utf8(rest)
            .ok()
            .and_then(|s| parse_identity_uri(s).ok())
    });
    if let Some(ref pid) = cert_id {
        let uri = format_identity_uri(&pid.installation, pid.role, pid.node_id);
        let reparsed = parse_identity_uri(&uri).expect("formatted URI reparses");
        assert_eq!(&reparsed, pid);
    }

    // 5. Leader-call (`SPLC`) & reply (`SPLR`) decoders + certificate-bound caller validation.
    let mut call_bytes = rest.to_vec();
    if flags & 4 != 0 && call_bytes.len() >= 4 {
        let body_len = call_bytes.len() - 4;
        let c = crc32c(&call_bytes[..body_len]);
        call_bytes[body_len..].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(req) = decode_leader_call(&call_bytes) {
        let again = encode_leader_call(&req).expect("decoded LeaderCallRequest re-encodes");
        assert_eq!(again, call_bytes);
        let peer = AuthenticatedPeer {
            installation: cert_id
                .as_ref()
                .map_or_else(|| "inst-fuzz".to_owned(), |p| p.installation.clone()),
            role: cert_id.as_ref().map_or(PeerRole::Peer, |p| p.role),
            node_id: hs_opt.map_or(1, |h| h.node_id),
            incarnation: hs_opt.map_or(1, |h| h.incarnation),
        };
        let mut members = BTreeMap::new();
        members.insert(peer.node_id, peer.incarnation);
        let mut orgs = BTreeMap::new();
        orgs.insert(req.authority.org, 1);
        let ctx = AuthorityContext {
            local_installation: peer.installation.clone(),
            required_caller_role: PeerRole::Peer,
            authorized_members: members,
            org_policy_epochs: orgs,
            member_allowed_orgs: None,
        };
        let _ = validate_forwarded_caller(&peer, &req, &ctx);
    }
    if let Ok(reply) = decode_leader_reply(&call_bytes) {
        let again = encode_leader_reply(&reply).expect("decoded LeaderCallReply re-encodes");
        assert_eq!(again, call_bytes);
    }
});
