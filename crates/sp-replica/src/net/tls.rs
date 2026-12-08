//! Host-side mutual-TLS 1.3 (`rustls` + `ring`, D111) configuration and identity verifiers
//! (Task 2.12, obligation `D3-3`).
//!
//! Exempt from `lint-seams` (host shell). Peer authentication happens strictly inside the TLS 1.3
//! handshake BEFORE a single application byte or wire frame is read or decoded:
//! 1. `rustls-webpki` + `ring` verifies the X.509 chain against the installation CA, signature,
//!    validity window (rejecting expired or not-yet-valid certificates), key usage, and EKU.
//! 2. [`crate::net::x509::extract_peer_identity`] extracts `(installation, role, node_id)` directly
//!    from the verified leaf certificate's SPIFFE SAN URI.
//! 3. Installation ID, expected endpoint role (role-bound endpoints), and authorized membership
//!    `node_id` are verified before the handshake completes.

use core::fmt;
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    RootCertStore, ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

use crate::net::wire::PeerRole;
use crate::net::x509::{PeerIdentity, extract_peer_identity};

/// DER-encoded installation CA root certificate, leaf certificate, and PKCS#8 private key.
#[derive(Clone, Debug)]
pub struct TlsMaterial {
    pub ca_cert_der: Vec<u8>,
    pub node_cert_der: Vec<u8>,
    pub node_key_der: Vec<u8>,
}

/// Role-bound and installation-bound mTLS authentication policy (`D3-3`).
#[derive(Clone, Debug)]
pub struct PeerTlsPolicy {
    pub installation: String,
    pub local_role: PeerRole,
    pub expected_remote_role: PeerRole,
    pub allowed_nodes: Arc<RwLock<BTreeSet<u64>>>,
}

impl PeerTlsPolicy {
    fn check_identity(
        &self,
        cert_der: &[u8],
        expected_node_id: Option<u64>,
    ) -> Result<PeerIdentity, RustlsError> {
        let identity = extract_peer_identity(cert_der).map_err(|_| {
            RustlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        if identity.installation != self.installation {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if identity.role != self.expected_remote_role {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        if let Some(want) = expected_node_id
            && identity.node_id != want
        {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        let allowed = self.allowed_nodes.read().unwrap_or_else(|e| e.into_inner());
        if !allowed.contains(&identity.node_id) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(identity)
    }
}

/// Errors returned while constructing TLS server or client configurations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsConfigError {
    InvalidCertificate(String),
    InvalidPrivateKey(String),
    Builder(String),
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsConfigError::InvalidCertificate(m) => write!(f, "invalid TLS certificate: {m}"),
            TlsConfigError::InvalidPrivateKey(m) => write!(f, "invalid TLS private key: {m}"),
            TlsConfigError::Builder(m) => write!(f, "TLS config builder failed: {m}"),
        }
    }
}

impl std::error::Error for TlsConfigError {}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_root_store(ca_cert_der: &[u8]) -> Result<Arc<RootCertStore>, TlsConfigError> {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(ca_cert_der.to_vec()))
        .map_err(|e| TlsConfigError::InvalidCertificate(e.to_string()))?;
    Ok(Arc::new(store))
}

#[derive(Debug)]
struct PeerClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    policy: PeerTlsPolicy,
}

impl ClientCertVerifier for PeerClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let _identity = self.policy.check_identity(end_entity.as_ref(), None)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct PeerServerVerifier {
    roots: Arc<RootCertStore>,
    supported: WebPkiSupportedAlgorithms,
    policy: PeerTlsPolicy,
    expected_node_id: Option<u64>,
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let cert = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.supported.all,
        )?;
        let _identity = self
            .policy
            .check_identity(end_entity.as_ref(), self.expected_node_id)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Builds a TLS 1.3 mutual-TLS `ServerConfig` enforcing installation CA, validity, role-bound
/// endpoint policy, and membership allowlist inside the TLS handshake (`D3-3`).
pub fn build_server_config(
    material: &TlsMaterial,
    policy: PeerTlsPolicy,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let provider = ring_provider();
    let roots = build_root_store(&material.ca_cert_der)?;
    let inner_verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| TlsConfigError::Builder(e.to_string()))?;
    let verifier = Arc::new(PeerClientVerifier {
        inner: inner_verifier,
        policy,
    });
    let cert = CertificateDer::from(material.node_cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(material.node_key_der.clone()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsConfigError::Builder(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .map_err(|e| TlsConfigError::InvalidPrivateKey(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3 mutual-TLS `ClientConfig` verifying the remote server's installation CA,
/// validity, expected endpoint role, membership, and optional pinned `expected_node_id` (`D3-3`).
pub fn build_client_config(
    material: &TlsMaterial,
    policy: PeerTlsPolicy,
    expected_node_id: Option<u64>,
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let provider = ring_provider();
    let roots = build_root_store(&material.ca_cert_der)?;
    if roots.is_empty() {
        return Err(TlsConfigError::InvalidCertificate(
            "installation CA root store is empty".to_owned(),
        ));
    }
    let verifier = Arc::new(PeerServerVerifier {
        roots,
        supported: provider.signature_verification_algorithms,
        policy,
        expected_node_id,
    });
    let cert = CertificateDer::from(material.node_cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(material.node_key_der.clone()));
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsConfigError::Builder(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)
        .map_err(|e| TlsConfigError::InvalidPrivateKey(e.to_string()))?;
    Ok(Arc::new(cfg))
}
