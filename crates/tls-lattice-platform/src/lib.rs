//! Secure stream provider contracts, independent of OS and TLS engine.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{future::Future, io};

use async_lattice::io::{AsyncRead, AsyncWrite};
use tls_lattice_model::TlsVersion;

/// Established, exclusively owned secure byte stream.
///
/// An interrupted or failed I/O operation may invalidate the session.
/// Callers must discard the session after cancellation or error. Dropping
/// the session does not perform I/O. Use close for an orderly TLS shutdown.
/// Concurrent read/write halves are a separate contract, not implied here.
pub trait TlsSession: AsyncRead + AsyncWrite + Sized {
    /// Negotiated protocol version.
    fn version(&self) -> TlsVersion;

    /// Negotiated ALPN identifier, when present.
    fn alpn(&self) -> Option<&[u8]>;

    /// Sends the TLS close notification and consumes the session.
    fn close(self) -> impl Future<Output = io::Result<()>> + Send;
}

/// Client handshake over caller-owned transport halves. The provider owns
/// trust policy and peer identity; it must not bypass authentication by
/// default. Callers apply a shared Async Lattice deadline over TCP and TLS.
pub trait ClientHandshake<R: AsyncRead, W: AsyncWrite>: Send + Sync {
    /// Concrete authenticated session.
    type Session: TlsSession;

    /// Completes the client handshake or drops the transport on failure.
    fn connect(
        &self,
        reader: R,
        writer: W,
    ) -> impl Future<Output = io::Result<Self::Session>> + Send;
}

/// Server handshake over caller-owned transport halves.
pub trait ServerHandshake<R: AsyncRead, W: AsyncWrite>: Send + Sync {
    /// Concrete established session.
    type Session: TlsSession;

    /// Completes the server handshake or drops the transport on failure.
    fn accept(
        &self,
        reader: R,
        writer: W,
    ) -> impl Future<Output = io::Result<Self::Session>> + Send;
}
