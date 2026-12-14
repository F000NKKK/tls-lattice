//! Rustls protocol engine over Async Lattice's typed I/O contracts.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod duplex;
mod session;

use std::{io, sync::Arc};

use async_lattice::io::{AsyncRead, AsyncWrite};
use rustls::{ClientConnection, ServerConnection};
use tls_lattice_platform::{ClientHandshake, ServerHandshake};

pub use duplex::{DuplexReader, DuplexWriter};
pub use rustls::{ClientConfig, RootCertStore, ServerConfig, crypto, pki_types};
pub use session::RustlsSession;

/// Rustls-specific QUIC handshake types. QUIC owns packet protection,
/// transport parameters, encryption-level routing and retransmission.
pub mod quic {
    pub use rustls::Error;
    pub use rustls::quic::{Connection, KeyChange, Space};
}

/// Client engine with explicit certificate verification and peer identity.
pub struct RustlsClient {
    config: Arc<ClientConfig>,
    peer: pki_types::ServerName<'static>,
}

impl RustlsClient {
    /// Uses the supplied rustls trust, crypto and ALPN policy.
    pub fn new(config: Arc<ClientConfig>, peer: pki_types::ServerName<'static>) -> Self {
        Self { config, peer }
    }

    /// Starts a QUIC v1 TLS handshake using the same peer name, trust and ALPN
    /// configuration as the stream backend. Supply encoded QUIC parameters.
    /// The caller feeds packet-verified, ordered CRYPTO bytes from each space
    /// using `read_hs_in_space`; this opens no stream or datagram socket.
    pub fn start_quic_v1(&self, parameters: Vec<u8>) -> Result<quic::Connection, quic::Error> {
        rustls::quic::ClientConnection::new(
            Arc::clone(&self.config),
            rustls::quic::Version::V1,
            self.peer.clone(),
            parameters,
        )
        .map(Into::into)
    }
}

impl<R: AsyncRead, W: AsyncWrite> ClientHandshake<R, W> for RustlsClient {
    type Session = RustlsSession<R, W>;

    async fn connect(&self, reader: R, writer: W) -> io::Result<Self::Session> {
        let connection = ClientConnection::new(Arc::clone(&self.config), self.peer.clone())
            .map_err(io::Error::other)?;
        RustlsSession::handshake(connection.into(), reader, writer).await
    }
}

/// Server engine with explicit credentials and client authentication policy.
pub struct RustlsServer {
    config: Arc<ServerConfig>,
}

impl RustlsServer {
    /// Uses the caller's certificate, crypto and client authentication policy.
    pub fn new(config: Arc<ServerConfig>) -> Self {
        Self { config }
    }

    /// Starts a QUIC v1 TLS handshake with the configured server credentials,
    /// ALPN and client-authentication policy. The caller handles packet I/O
    /// and must validate the peer's QUIC transport parameters separately.
    pub fn start_quic_v1(&self, parameters: Vec<u8>) -> Result<quic::Connection, quic::Error> {
        rustls::quic::ServerConnection::new(
            Arc::clone(&self.config),
            rustls::quic::Version::V1,
            parameters,
        )
        .map(Into::into)
    }
}

impl<R: AsyncRead, W: AsyncWrite> ServerHandshake<R, W> for RustlsServer {
    type Session = RustlsSession<R, W>;

    async fn accept(&self, reader: R, writer: W) -> io::Result<Self::Session> {
        let connection =
            ServerConnection::new(Arc::clone(&self.config)).map_err(io::Error::other)?;
        RustlsSession::handshake(connection.into(), reader, writer).await
    }
}
