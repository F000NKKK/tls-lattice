<div align="center">

<a id="top"></a>

# 🔐 TLS Lattice

### Explicit secure stream contracts and cryptographic backends

[![CI](https://github.com/F000NKKK/tls-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/tls-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 **English** | 🇷🇺 [Русский](README.ru.md)

[Architecture](ARCHITECTURE.md) • [Source](crates/) • [Development](#-development)

</div>

---

## 📖 Overview

Typed secure stream contracts and replaceable TLS engines over Async Lattice
0.5.0, using the same published foundation as Transport Lattice.

The first backend uses rustls for TLS 1.2/1.3, authentication and encryption.
The application supplies the transport halves and deadline. No Tokio,
async-io, futures-rustls or implicit runtime is used. Select the facade's
`rustls-ring` or `rustls-aws-lc` feature and explicitly configure trust roots.

Current scope: exclusive and explicitly driven duplex sessions, handshake,
ALPN, encrypted read/write, and fail-closed cancellation. DTLS and DNS
pipelining integration remain to be implemented. Cancellation or incomplete
I/O requires discarding the session.

The rustls backend implements `DuplexTlsSession` with an explicitly polled
protocol driver and independent encrypted transport pumps. Each direction
has bounded in-flight storage; cancellation of a pending plaintext operation
or dropping either half aborts the connection. The driver must run alongside
both halves. This path does not yet expose an orderly duplex close operation.

## 🛠️ Development

```sh
cargo check --workspace
cargo test --workspace
```

See the architecture and repository CI for the supported feature matrix.
