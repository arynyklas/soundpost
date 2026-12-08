//! Host-side mTLS stream helpers, bounded frame I/O, and raw client connection for protocol tests
//! (Task 2.12). Exempt from `lint-seams`.

use core::fmt;
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::net::wire::{
    Frame, HANDSHAKE_LEN, Handshake, PEER_FRAME_HEADER_LEN, WireError, decode_frame_header,
    decode_handshake, encode_handshake, frame_checksum,
};
use crate::net::x509::{PeerIdentity, extract_peer_identity};

/// Errors on an individual mTLS peer connection.
#[derive(Debug)]
pub enum ConnError {
    Io(std::io::Error),
    Tls(String),
    Wire(WireError),
    Timeout,
    Closed,
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnError::Io(e) => write!(f, "peer I/O error: {e}"),
            ConnError::Tls(m) => write!(f, "peer TLS error: {m}"),
            ConnError::Wire(e) => write!(f, "peer wire error: {e}"),
            ConnError::Timeout => write!(f, "peer connection timed out"),
            ConnError::Closed => write!(f, "peer connection closed"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> ConnError {
        ConnError::Io(e)
    }
}

impl From<WireError> for ConnError {
    fn from(e: WireError) -> ConnError {
        ConnError::Wire(e)
    }
}

/// Writes an encoded 32-byte `peer-v1` handshake and flushes.
pub(crate) async fn write_handshake<W: AsyncWrite + Unpin>(
    stream: &mut W,
    hs: &Handshake,
) -> Result<(), ConnError> {
    let raw = encode_handshake(hs)?;
    stream.write_all(&raw).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads and strictly validates a 32-byte `peer-v1` handshake within `timeout`.
pub(crate) async fn read_handshake<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Duration,
) -> Result<Handshake, ConnError> {
    let mut buf = [0u8; HANDSHAKE_LEN];
    tokio::time::timeout(timeout, stream.read_exact(&mut buf))
        .await
        .map_err(|_| ConnError::Timeout)?
        .map_err(ConnError::Io)?;
    Ok(decode_handshake(&buf)?)
}

/// Reads one `peer-v1` frame with strict pre-allocation header bound checking (`D6-17`).
///
/// The 32-byte header is read and validated via [`decode_frame_header`] **before** any payload
/// buffer is allocated: any `length > MAX_PEER_MESSAGE_LEN`, unknown version/kind/flags, or
/// nonzero reserved field is rejected immediately without allocating or reading a payload.
pub(crate) async fn read_frame_bounded<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Option<Duration>,
) -> Result<Frame, ConnError> {
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    let mut hdr_buf = [0u8; PEER_FRAME_HEADER_LEN];
    match deadline {
        Some(at) => {
            tokio::time::timeout_at(at, stream.read_exact(&mut hdr_buf))
                .await
                .map_err(|_| ConnError::Timeout)?
                .map_err(ConnError::Io)?;
        }
        None => {
            stream.read_exact(&mut hdr_buf).await?;
        }
    }
    let header = decode_frame_header(&hdr_buf)?;
    let len = header.length as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        match deadline {
            Some(at) => {
                tokio::time::timeout_at(at, stream.read_exact(&mut payload))
                    .await
                    .map_err(|_| ConnError::Timeout)?
                    .map_err(ConnError::Io)?;
            }
            None => {
                stream.read_exact(&mut payload).await?;
            }
        }
    }
    let actual_crc = frame_checksum(&hdr_buf, &payload);
    if actual_crc != header.crc32c {
        return Err(ConnError::Wire(WireError::ChecksumMismatch));
    }
    Ok(Frame { header, payload })
}

/// Opens a TLS 1.3 mTLS client connection and returns `(TlsStream, verified PeerIdentity)`.
pub(crate) async fn connect_mtls(
    addr: SocketAddr,
    client_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<(TlsStream<TcpStream>, PeerIdentity), ConnError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| ConnError::Timeout)?
        .map_err(ConnError::Io)?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(client_config);
    // Peer identity is bound cryptographically to the verified installation CA + SPIFFE SAN URI
    // in `PeerServerVerifier`; SNI carries the canonical Soundpost trust domain.
    let server_name = ServerName::try_from("soundpost.internal")
        .map_err(|e| ConnError::Tls(format!("invalid server name: {e}")))?;
    let tls = tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
        .await
        .map_err(|_| ConnError::Timeout)?
        .map_err(|e| ConnError::Tls(e.to_string()))?;
    let peer_certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| ConnError::Tls("server presented no certificate".to_owned()))?;
    let leaf = peer_certs
        .first()
        .ok_or_else(|| ConnError::Tls("server certificate chain empty".to_owned()))?;
    let identity = extract_peer_identity(leaf.as_ref())
        .map_err(|e| ConnError::Tls(format!("invalid server identity SAN: {e}")))?;
    Ok((tls, identity))
}

/// Low-level raw mTLS peer client connection for integration and negative protocol testing
/// (e.g., sending invalid format/layout handshakes or oversized frame headers before decode).
pub struct RawPeerConn {
    stream: TlsStream<TcpStream>,
    remote_identity: PeerIdentity,
}

impl RawPeerConn {
    pub async fn connect_tls(
        addr: SocketAddr,
        client_config: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Result<RawPeerConn, ConnError> {
        let (stream, remote_identity) = connect_mtls(addr, client_config, timeout).await?;
        Ok(RawPeerConn {
            stream,
            remote_identity,
        })
    }

    pub fn remote_identity(&self) -> &PeerIdentity {
        &self.remote_identity
    }

    pub async fn exchange_handshake(
        &mut self,
        local: &Handshake,
        timeout: Duration,
    ) -> Result<Handshake, ConnError> {
        write_handshake(&mut self.stream, local).await?;
        read_handshake(&mut self.stream, timeout).await
    }

    pub async fn write_raw_bytes(&mut self, bytes: &[u8]) -> Result<(), ConnError> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn read_frame(&mut self, timeout: Duration) -> Result<Frame, ConnError> {
        read_frame_bounded(&mut self.stream, Some(timeout)).await
    }
}
