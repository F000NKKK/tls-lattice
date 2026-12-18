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
buffers are borrowed across tasks. Each application half retains one reusable
plaintext allocation, transfers it to the engine during an operation and
recovers it with the reply. A pending read retains its allocation across
WouldBlock; a write returns its allocation only after ciphertext delivery.
The driver never holds a mutex across I/O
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

## Executable TLS workspace boundaries

The four-crate workspace is checked by [scripts/check_architecture.py](scripts/check_architecture.py).
Model has no dependencies; Platform uses Model and Async contracts without
an engine. The rustls backend alone uses rustls, with its upstream defaults
disabled. Native Async, Transport and rcgen are target-specific development
edges for backend tests; Transport is not a production dependency here.
The facade keeps its default empty and disables backend defaults, selecting
Ring or AWS-LC explicitly. The existing direct backend default Ring remains
an intentional compatibility contract; it does not select Ring through the
facade. Platform selectors weakly forward to the optional engine.

The independent architecture job uses the Rust 1.100 workspace MSRV and
checks required declarations, target predicates, dependency kinds, internal
package identities and exact requested/default feature contracts. Run from
the root with Python 3 and Cargo:

```sh
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py
```

This check complements the existing resolved runtime check and native
handshake tests. It is not a cryptographic audit, a proof of provider selection
at runtime or a complete transitive feature-resolution test.

The Async contracts and native Transport development dependency use the same
published Async and Materia 0.5.0 foundation. CI checks the exact declared Async
registry release and rejects duplicate or older resolved foundation identities.
