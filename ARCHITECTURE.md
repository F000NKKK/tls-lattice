# TLS Lattice architecture

Following Net Lattice, the model and platform crates are independent of
native providers and crypto engines. The rustls backend implements typed
client/server handshakes and secure streams over Async Lattice I/O. OS
sockets belong to Transport Lattice. The facade selects a cryptographic
backend via features. No custom cryptography or runtime is implemented here.

The initial exclusive-session API deliberately avoids a lock across I/O or
an implicit background pump. Independent read/write halves require a
separate, cancellation-safe session driver. Deadlines are applied by the
caller using Async Lattice Clock. The TLS engine must be discarded after
cancelled or failed I/O. Test certificate verification, clean close and
transport truncation explicitly. TLS state and encryption require bounded
engine and ciphertext buffers; this is not a zero-copy encryption claim.

At the platform boundary an engine protocol/authentication error retains its
cause as `TlsProtocolError` within `std::io::Error`. Consumers can distinguish
it from ordinary transport failures without relying on a particular engine
or diagnostic text. The existing I/O result and error kind are unchanged;
raw socket errors are not relabeled.

## Explicit duplex driver

The rustls backend now implements the opt-in duplex capability using one
protocol-state owner and two independently polled transport pumps. Each pump
owns its raw half. Ciphertext buffers move between the owner and pumps;
plaintext requests/replies require bounded owned storage because application
buffers are borrowed across tasks. The driver never holds a mutex across I/O
or cryptography. Each write completes after encrypted delivery and flush.
Dropping either application half, cancelling an in-flight operation, or
abandoning the driver aborts the session and wakes the remaining operations.
The exclusive-session close API remains the orderly shutdown path.

## QUIC v1 handshake engine

The rustls backend can also start a detached TLS 1.3 handshake with the
existing client or server configuration. It exposes rustls's QUIC-specific
handshake connection and key changes, not TLS records or an Async I/O session.
QUIC must supply ordered, authenticated CRYPTO data by packet number space,
validate transport parameters, and apply key changes only to the appropriate
packet space. These entry points do not supply a QUIC connection, packet I/O,
or HTTP/3; those layers are independent of this TLS backend.

QUIC v1 Initial keys come from the configured backend's QUIC-compatible
AES-128-GCM/SHA-256 suite and the appropriate Client Initial DCID. They
are distinct from the secret Handshake and 1-RTT keys. Initial packet
protection alone does not authenticate the peer.
