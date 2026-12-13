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
