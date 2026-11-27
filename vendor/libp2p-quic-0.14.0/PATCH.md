# Tenrai patch to libp2p-quic 0.14.0

Upstream: https://crates.io/crates/libp2p-quic/0.14.0

Three additive functions, nothing else:

`Connection::quinn_connection()` in `src/connection.rs` borrows the underlying
`quinn::Connection` so callers can reach
`quinn::Connection::export_keying_material`, which quinn already exposes.

`Config::with_tls_configs()` in `src/config.rs` replaces the TLS configurations
that `Config::new` builds privately, so a deployment can pin the key-exchange
groups instead of inheriting the rustls defaults.

`Config::with_congestion_controller()` in `src/config.rs` hands quinn a
congestion controller for every connection, such as its BBR instead of the
default Cubic. Without the call nothing changes.

The reasoning is in `vendor/upstream-patches/README.md`, next to the diff.
Tenrai uses all three from `crates/node/src/p2p/transport.rs`.
