# TLS Lattice

Typed secure stream contracts and replaceable TLS engines over Async Lattice.

The first backend uses rustls for TLS 1.2/1.3, authentication and encryption.
The application supplies the transport halves and deadline. No Tokio,
async-io, futures-rustls or implicit runtime is used. Select the facade's
`rustls-ring` or `rustls-aws-lc` feature and explicitly configure trust roots.

Current scope: exclusive sequential sessions, handshake, ALPN, encrypted
read/write, orderly close and fail-closed cancellation. Concurrent split TLS
sessions, DTLS and DNS integration remain to be implemented. Cancellation
or incomplete I/O requires discarding the session.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)

The rustls backend implements `DuplexTlsSession` with an explicitly polled
protocol driver and independent encrypted transport pumps. Each direction
has bounded in-flight storage; cancellation of a pending plaintext operation
or dropping either half aborts the connection. The driver must run alongside
both halves. This path does not yet expose an orderly duplex close operation.
