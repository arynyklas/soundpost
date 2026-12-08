//! Peer X.509 DER SAN / SPIFFE identity reader: arbitrary bytes never panic, and any valid
//! extracted identity re-formats cleanly and parses back identically (Task 2.12).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_replica::net::{
    extract_peer_identity, extract_san_uris_and_dns, format_identity_uri, parse_identity_uri,
};

fuzz_target!(|data: &[u8]| {
    let _ = extract_san_uris_and_dns(data);
    if let Ok(id) = extract_peer_identity(data) {
        let uri = format_identity_uri(&id.installation, id.role, id.node_id);
        let reparsed = parse_identity_uri(&uri).expect("formatted identity URI must parse");
        assert_eq!(reparsed, id);
    }
    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(id) = parse_identity_uri(text)
    {
        let uri = format_identity_uri(&id.installation, id.role, id.node_id);
        assert_eq!(uri, text);
    }
});
