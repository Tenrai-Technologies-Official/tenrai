# Upstream patches

Two libp2p crates are vendored under `vendor/` so Tenrai can bind its ML-DSA-65
node authentication to the TLS session that carries it. All but one of the
changes are additive: a caller that ignores the new entry points sees the
upstream crate. The exception is the key-log removal described below.

The `.patch` files here apply to an upstream checkout:

```
git apply --directory=protocols/tls   libp2p-tls-0.7.0.patch
git apply --directory=transports/quic libp2p-quic-0.14.0.patch
```

Once equivalent APIs exist upstream, drop the `[patch.crates-io]` entries from
the workspace manifest and delete the vendored directories.

## Why

A relay that terminates two TLS sessions and forwards an application-level
handshake between them defeats any authentication not bound to the session.
RFC 9266 solves that with the TLS exporter. Three things stand in the way.

`quinn::Connection::export_keying_material` is already public, but
`libp2p_quic::Connection` keeps the `quinn::Connection` in a private field and
`Connecting` consumes it while handing back only `(PeerId, Connection)`. An
accessor makes the exporter reachable without touching ownership or lifetimes.

`libp2p_quic::Config` builds its `QuicClientConfig` and `QuicServerConfig` in
`Config::new` and keeps them private, so the key-exchange list cannot be
restricted from outside. QUIC exposes no negotiated group after the handshake,
which means the restriction has to happen at configuration time rather than as a
check afterwards.

Upstream installs `rustls::KeyLogFile` on every client and server
configuration. It writes nothing unless `SSLKEYLOGFILE` is set, but when that
variable is inherited a node writes the session secrets that decrypt its own
traffic to disk. The vendored crate drops both assignments and rustls falls back
to `NoKeyLog`; a key log for a packet capture needs a build with the assignment
restored.

`libp2p_tls::make_client_config` and `make_server_config` call
`rustls::crypto::aws_lc_rs::default_provider()` internally and override only
`cipher_suites`. The default key-exchange list merely prefers X25519MLKEM768, so
a peer offering X25519 alone still negotiates a classical group. Supplying the
provider is the smallest change, because `verifier::Libp2pCertificateVerifier`
is private and cannot be reused to rebuild the configuration from outside.

`libp2p_tls::Config::new` has the same problem one level up: it builds both
configurations through those two constructors, so the TCP upgrade could only
reject a wrong group after the handshake. `Config::new_with_provider` lets the
TCP path pin the group like the QUIC path, and the post-handshake check stays as
a second line.

`libp2p_quic::Config` builds its `quinn::TransportConfig` privately, so the
congestion controller stays quinn's default, Cubic. Cubic cuts its window by
30 % on every loss, which is the right answer to a full queue but the wrong one
to the random loss of long routes: measured through a delay proxy with the node's
windows, one stream carried 0.25 MB/s at 266 ms and 0.5 % loss, where BBR kept
3.1 MB/s. `Config::with_congestion_controller` passes a factory through to
`TransportConfig::congestion_controller_factory`; the TLS configurations and
everything else stay as they are.

## Carrying them forward

Reapply both patches on every libp2p upgrade. They are written to be
upstreamable: the existing constructors delegate to the new ones with the
current provider, so nothing changes for callers that do not opt in.

`p2p::congestion_tests` in the node crate checks that both ends of a QUIC
connection take the configured controller, and
`an_empty_node_catches_up_over_quic_with_bbr` syncs a node over QUIC with BBR
on both sides.
