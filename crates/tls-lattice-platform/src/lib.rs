//! Secure stream provider contracts, independent of OS and TLS engine.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{future::Future, io};

use async_lattice::io::{AsyncRead, AsyncWrite};
use tls_lattice_model::TlsVersion;

/// TLS engine error carried inside the existing I/O result.
#[derive(Debug)]
pub struct TlsProtocolError(Box<dyn std::error::Error + Send + Sync>);

impl TlsProtocolError {
    /// Preserves a TLS engine error; do not wrap failures of the underlying I/O.
    pub fn into_io(
        kind: io::ErrorKind,
        cause: impl std::error::Error + Send + Sync + 'static,
    ) -> io::Error {
        io::Error::new(kind, Self(Box::new(cause)))
    }

    /// Checks the origin without depending on the TLS engine or error text.
    #[must_use]
    pub fn is_io(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|cause| cause.is::<Self>())
    }
}

impl std::fmt::Display for TlsProtocolError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, out)
    }
}

impl std::error::Error for TlsProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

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

/// An opt-in full-duplex session capability.
///
/// Unlike an exclusive session, read and write may both make progress
/// independently. An implementation must not hold a session lock across
/// transport I/O. The returned driver owns protocol state and transport
/// lifetime, and must be polled concurrently with the two halves.
///
/// Dropping the driver terminates both halves and wakes pending operations.
/// A terminal driver error must become observable through both halves.
/// Partial I/O cancellation must either preserve the stream or terminate
/// the session; it must never replay partially transmitted plaintext.
/// Implementations must bound buffered data and apply backpressure.
/// No task or thread is implicitly started by the conversion.
pub trait DuplexTlsSession: TlsSession {
    /// Independently usable secure read half.
    type Reader: AsyncRead + 'static;
    /// Independently usable secure write half.
    type Writer: AsyncWrite + 'static;
    /// Explicit driver future, owned by the application or its task scheduler.
    type Driver: Future<Output = io::Result<()>> + Send + 'static;

    /// Transfers the established session into its halves and driver.
    fn into_duplex(self) -> io::Result<(Self::Reader, Self::Writer, Self::Driver)>;
}
