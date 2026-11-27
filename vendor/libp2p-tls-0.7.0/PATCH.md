# Tenrai patch to libp2p-tls 0.7.0

Upstream: https://crates.io/crates/libp2p-tls/0.7.0

One additive change in `src/lib.rs`: `make_client_config_with_provider` and
`make_server_config_with_provider` take the `rustls::crypto::CryptoProvider`
instead of building it internally. The existing `make_client_config` and
`make_server_config` delegate to them with the provider they used before, so
behaviour is unchanged for callers that do not opt in.

The patch also removes the two `rustls::KeyLogFile` assignments, so an inherited
`SSLKEYLOGFILE` writes nothing.

Tenrai needs this to require X25519MLKEM768 rather than merely prefer it. The
rustls default list keeps the classical groups, and the verifier this crate
installs is private, so the configuration cannot be rebuilt from outside.

The reasoning is in `vendor/upstream-patches/README.md`, next to the diff.
