//! Zero-unsafe, strict sans-IO DER X.509 v3 SubjectAltName & peer identity extractor (Task 2.12).
//!
//! Cryptographic chain, signature, validity window, key usage, and EKU verification are performed
//! by `rustls` + `rustls-webpki` + `ring` during the TLS 1.3 handshake (`net/tls.rs`). This
//! module strictly parses the verified leaf certificate's DER structure to extract its
//! Soundpost SPIFFE identity URI:
//!
//! `spiffe://soundpost.internal/inst/<installation>/role/<role>/node/<node_id>`
//!
//! Every length field must be canonical DER (no indefinite lengths, no leading zeros, no
//! non-minimal multi-byte lengths) and no trailing bytes are permitted. Never panics on any input.

use core::fmt;

use crate::net::wire::PeerRole;

const SPIFFE_SCHEME_PREFIX: &str = "spiffe://";
const SPIFFE_INST_PREFIX: &str = "spiffe://soundpost.internal/inst/";

/// OID 2.5.29.17 (`id-ce-subjectAltName`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_CONSTRUCTED_0: u8 = 0xa0;
const TAG_CTX_CONSTRUCTED_3: u8 = 0xa3;
const TAG_CTX_CONSTRUCTED_4: u8 = 0xa4;
const TAG_CTX_CONSTRUCTED_5: u8 = 0xa5;
const TAG_CTX_IMPLICIT_1: u8 = 0x81;
const TAG_CTX_IMPLICIT_2: u8 = 0x82;
const TAG_CTX_IMPLICIT_6: u8 = 0x86;
const TAG_CTX_IMPLICIT_7: u8 = 0x87;
const TAG_CTX_IMPLICIT_8: u8 = 0x88;

/// Verified peer identity extracted from the leaf certificate's SAN URI.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerIdentity {
    pub installation: String,
    pub role: PeerRole,
    pub node_id: u64,
}

/// Errors returned by the DER X.509 SAN reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum X509Error {
    Truncated,
    NonCanonicalLength,
    TrailingBytes,
    UnexpectedTag { expected: u8, got: u8 },
    InvalidStructure(&'static str),
    MissingIdentitySan,
    AmbiguousIdentitySan,
    InvalidIdentityUri(String),
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            X509Error::Truncated => write!(f, "truncated DER X.509 input"),
            X509Error::NonCanonicalLength => write!(f, "non-canonical DER length encoding"),
            X509Error::TrailingBytes => write!(f, "trailing bytes after DER structure"),
            X509Error::UnexpectedTag { expected, got } => {
                write!(
                    f,
                    "unexpected DER tag: expected 0x{expected:02x}, got 0x{got:02x}"
                )
            }
            X509Error::InvalidStructure(msg) => write!(f, "invalid X.509 structure: {msg}"),
            X509Error::MissingIdentitySan => {
                write!(f, "certificate lacks a Soundpost SPIFFE identity SAN URI")
            }
            X509Error::AmbiguousIdentitySan => {
                write!(
                    f,
                    "certificate carries multiple Soundpost SPIFFE identity SAN URIs"
                )
            }
            X509Error::InvalidIdentityUri(uri) => {
                write!(f, "malformed Soundpost SPIFFE identity URI: {uri}")
            }
        }
    }
}

impl std::error::Error for X509Error {}

/// Canonical SPIFFE URI encoding `(installation, role, node_id)`.
pub fn format_identity_uri(installation: &str, role: PeerRole, node_id: u64) -> String {
    format!(
        "{SPIFFE_INST_PREFIX}{installation}/role/{}/node/{node_id}",
        role.as_str()
    )
}

fn is_valid_installation_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Parses and validates a Soundpost SPIFFE peer identity URI.
pub fn parse_identity_uri(uri: &str) -> Result<PeerIdentity, X509Error> {
    let Some(rest) = uri.strip_prefix(SPIFFE_INST_PREFIX) else {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 5 || parts[1] != "role" || parts[3] != "node" {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    }
    let installation = parts[0];
    if !is_valid_installation_id(installation) {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    }
    let Some(role) = PeerRole::from_str_role(parts[2]) else {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    };
    let node_str = parts[4];
    if node_str.is_empty()
        || !node_str.bytes().all(|b| b.is_ascii_digit())
        || (node_str.len() > 1 && node_str.starts_with('0'))
    {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    }
    let node_id: u64 = node_str
        .parse()
        .map_err(|_| X509Error::InvalidIdentityUri(uri.to_owned()))?;
    if node_id == 0 {
        return Err(X509Error::InvalidIdentityUri(uri.to_owned()));
    }
    Ok(PeerIdentity {
        installation: installation.to_owned(),
        role,
        node_id,
    })
}

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> DerReader<'a> {
        DerReader { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn read_byte(&mut self) -> Result<u8, X509Error> {
        let b = *self.buf.get(self.pos).ok_or(X509Error::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_length(&mut self) -> Result<usize, X509Error> {
        let first = self.read_byte()?;
        if first < 0x80 {
            return Ok(usize::from(first));
        }
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return Err(X509Error::NonCanonicalLength);
        }
        let mut len = 0usize;
        for i in 0..n {
            let b = self.read_byte()?;
            if i == 0 && b == 0 {
                // Non-minimal leading zero byte in long-form DER length.
                return Err(X509Error::NonCanonicalLength);
            }
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            // Must have used short form for lengths < 128.
            return Err(X509Error::NonCanonicalLength);
        }
        Ok(len)
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        let tag = self.read_byte()?;
        // High-tag-number form (low 5 bits == 0x1f) is unused in X.509 v3 structures here.
        if (tag & 0x1f) == 0x1f {
            return Err(X509Error::InvalidStructure("high-tag-number unsupported"));
        }
        let len = self.read_length()?;
        let end = self.pos.checked_add(len).ok_or(X509Error::Truncated)?;
        if end > self.buf.len() {
            return Err(X509Error::Truncated);
        }
        let val = &self.buf[self.pos..end];
        self.pos = end;
        Ok((tag, val))
    }

    fn expect(&mut self, expected: u8) -> Result<&'a [u8], X509Error> {
        let (tag, val) = self.read_tlv()?;
        if tag != expected {
            return Err(X509Error::UnexpectedTag { expected, got: tag });
        }
        Ok(val)
    }

    fn finish(self) -> Result<(), X509Error> {
        if self.pos != self.buf.len() {
            return Err(X509Error::TrailingBytes);
        }
        Ok(())
    }
}

/// Strictly parses an X.509 v3 DER certificate and extracts all SAN `uniformResourceIdentifier`
/// and `dNSName` strings.
pub fn extract_san_uris_and_dns(cert_der: &[u8]) -> Result<(Vec<String>, Vec<String>), X509Error> {
    let mut top = DerReader::new(cert_der);
    let cert_body = top.expect(TAG_SEQUENCE)?;
    top.finish()?;

    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.expect(TAG_SEQUENCE)?;
    let _sig_alg = cert.expect(TAG_SEQUENCE)?;
    let _sig_val = cert.expect(TAG_BIT_STRING)?;
    cert.finish()?;

    let mut tbs = DerReader::new(tbs_body);
    // Optional explicit [0] version (INTEGER 0=v1, 1=v2, 2=v3; omitted means v1).
    let mut is_v3 = false;
    if tbs.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
        let ver_wrap = tbs.expect(TAG_CTX_CONSTRUCTED_0)?;
        let mut vr = DerReader::new(ver_wrap);
        let ver_int = vr.expect(TAG_INTEGER)?;
        vr.finish()?;
        match ver_int {
            [0x00] | [0x01] => is_v3 = false,
            [0x02] => is_v3 = true,
            _ => return Err(X509Error::InvalidStructure("unsupported X.509 version")),
        }
    }
    let _serial = tbs.expect(TAG_INTEGER)?;
    let _sig = tbs.expect(TAG_SEQUENCE)?;
    let _issuer = tbs.expect(TAG_SEQUENCE)?;
    let _validity = tbs.expect(TAG_SEQUENCE)?;
    let _subject = tbs.expect(TAG_SEQUENCE)?;
    let _spki = tbs.expect(TAG_SEQUENCE)?;

    // Optional issuerUniqueID [1] IMPLICIT BIT STRING
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_1) {
        let _ = tbs.expect(TAG_CTX_IMPLICIT_1)?;
    }
    // Optional subjectUniqueID [2] IMPLICIT BIT STRING
    if tbs.peek_tag() == Some(TAG_CTX_IMPLICIT_2) {
        let _ = tbs.expect(TAG_CTX_IMPLICIT_2)?;
    }

    let mut uris = Vec::new();
    let mut dns = Vec::new();

    if tbs.peek_tag() == Some(TAG_CTX_CONSTRUCTED_3) {
        if !is_v3 {
            return Err(X509Error::InvalidStructure(
                "X.509 extensions are only permitted in v3 certificates",
            ));
        }
        let ext_wrap = tbs.expect(TAG_CTX_CONSTRUCTED_3)?;
        let mut ew = DerReader::new(ext_wrap);
        let ext_seq = ew.expect(TAG_SEQUENCE)?;
        ew.finish()?;

        let mut exts = DerReader::new(ext_seq);
        let mut saw_san = false;
        while !exts.is_empty() {
            let ext_body = exts.expect(TAG_SEQUENCE)?;
            let mut ext = DerReader::new(ext_body);
            let oid = ext.expect(TAG_OID)?;
            if ext.peek_tag() == Some(TAG_BOOLEAN) {
                let crit = ext.expect(TAG_BOOLEAN)?;
                if crit.len() != 1 || (crit[0] != 0x00 && crit[0] != 0xff) {
                    return Err(X509Error::InvalidStructure("non-canonical DER boolean"));
                }
            }
            let ext_val = ext.expect(TAG_OCTET_STRING)?;
            ext.finish()?;

            if oid == OID_SUBJECT_ALT_NAME {
                if saw_san {
                    return Err(X509Error::InvalidStructure(
                        "duplicate subjectAltName extension",
                    ));
                }
                saw_san = true;
                parse_general_names(ext_val, &mut uris, &mut dns)?;
            }
        }
    }
    tbs.finish()?;

    Ok((uris, dns))
}

fn parse_general_names(
    san_der: &[u8],
    uris: &mut Vec<String>,
    dns: &mut Vec<String>,
) -> Result<(), X509Error> {
    let mut outer = DerReader::new(san_der);
    let seq = outer.expect(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut gn = DerReader::new(seq);
    if gn.is_empty() {
        return Err(X509Error::InvalidStructure(
            "empty subjectAltName GeneralNames",
        ));
    }
    while !gn.is_empty() {
        let (tag, val) = gn.read_tlv()?;
        match tag {
            TAG_CTX_IMPLICIT_2 => {
                // dNSName (IA5String: printable ASCII, no NUL or control characters)
                if !val.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                    return Err(X509Error::InvalidStructure(
                        "non-printable or non-ASCII dNSName in SAN",
                    ));
                }
                let s = core::str::from_utf8(val)
                    .map_err(|_| X509Error::InvalidStructure("invalid UTF-8 dNSName"))?;
                dns.push(s.to_owned());
            }
            TAG_CTX_IMPLICIT_6 => {
                // uniformResourceIdentifier (IA5String: printable ASCII, no NUL or control chars)
                if !val.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                    return Err(X509Error::InvalidStructure(
                        "non-printable or non-ASCII URI in SAN",
                    ));
                }
                let s = core::str::from_utf8(val)
                    .map_err(|_| X509Error::InvalidStructure("invalid UTF-8 URI"))?;
                uris.push(s.to_owned());
            }
            TAG_CTX_CONSTRUCTED_0
            | TAG_CTX_IMPLICIT_1
            | TAG_CTX_CONSTRUCTED_3
            | TAG_CTX_CONSTRUCTED_4
            | TAG_CTX_CONSTRUCTED_5
            | TAG_CTX_IMPLICIT_7
            | TAG_CTX_IMPLICIT_8 => {
                // Other RFC 5280 GeneralName variants (otherName, rfc822Name, x400Address,
                // directoryName, ediPartyName, iPAddress, registeredID).
            }
            _ => {
                return Err(X509Error::InvalidStructure(
                    "invalid GeneralName tag in SAN",
                ));
            }
        }
    }
    Ok(())
}

/// Extracts the single canonical Soundpost [`PeerIdentity`] from a DER-encoded leaf X.509 v3
/// certificate. Refuses certificates with zero, malformed, or multiple SPIFFE SAN URIs.
pub fn extract_peer_identity(cert_der: &[u8]) -> Result<PeerIdentity, X509Error> {
    let (uris, _dns) = extract_san_uris_and_dns(cert_der)?;
    let mut found: Option<PeerIdentity> = None;
    for uri in &uris {
        let is_spiffe = uri
            .get(..SPIFFE_SCHEME_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SPIFFE_SCHEME_PREFIX));
        if is_spiffe {
            let parsed = parse_identity_uri(uri)?;
            if found.is_some() {
                return Err(X509Error::AmbiguousIdentitySan);
            }
            found = Some(parsed);
        }
    }
    found.ok_or(X509Error::MissingIdentitySan)
}
