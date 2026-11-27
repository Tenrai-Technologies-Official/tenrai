# Security model

## Trust boundaries

- P2P peers, peer advertisements, headers, blocks, and synchronization data.
- RPC callers, miners, pool clients, transaction bytes, and wallet files.
- RocksDB storage, operating-system clocks, browsers, and external services.
- Archive indexes, REST services, explorers, and wallet front ends.

Archive and browser services expose reads and submissions. Consensus nodes
decide validity, chainwork, finality and supply.

## Consensus invariants

- Canonical binary encoding and one committed chain ID per transaction.
- Ordered, unique inputs with a witness bound to the exact spent output.
- Checked value arithmetic, exact fee equality, and output bounds before
  deterministic execution.
- Work headers anchored to a finalized cut, proof-of-work validation, and
  canonical transaction and state roots.
- Certified-cut finality with deterministic registration and execution order.
- Atomic RocksDB persistence before canonical block and event publication.
- Transparent UTXOs, private notes, bonded and unbonding principal, reserves and burns sum to issued supply.
- Height-based emission and split accounting with integer-only rounding.
- Block byte and mass limits that bound parsing, signature work, and UTXO churn.

## Network and service controls

The public swarm authenticates peers to their transport sessions. Limits
apply to frames, connections, requests and validation work. Nodes verify
chain data from bootstrap peers, relays and every other source.

HTTP, WebSocket, archive, explorer, and wallet deployments require separate
ingress controls: TLS, strict request and response bounds, origin policy,
authentication where applicable, rate limits, audit logs, and isolated
administrative endpoints.

The Stratum bridge binds to loopback by default. Remote miners use TLS
and an explicit access policy. The browser WebSocket listener stays local
behind the TLS proxy.

## Cryptography and finality

ML-DSA-65 (FIPS 204) protects the active spend-lock profiles, consensus votes,
cut certificates, and node authentication. `AuthProfile` has direct and
threshold ML-DSA-65 variants; neither admits a classical signature. Spend-lock
commitments use SHAKE256 over the public key or canonical threshold descriptor.
Transaction, work, state, and certified-cut
commitments use length-framed SHA-384 domains.

Each signature binds a purpose-specific FIPS 204 context. All nodes use the
portable ML-DSA-65 verifier. See
[commitments and signing contexts](../../protocol/traidag-commitments-v1.md)
for the framing, contexts and backend conformance rules.

Wallets derive keys under `TENRAI-HD-v1`, specified in
[wallet-derivation-v1.md](../../protocol/wallet-derivation-v1.md): a 24-word BIP-39
phrase supplies exactly 256 bits of entropy, bound to an optional recovery
passphrase through Argon2id. 12-word phrases are rejected on every interface.

Node-to-node authentication is ML-DSA-65 bound to the transport session. Both the
TCP and QUIC paths export RFC 5705 keying material from their TLS 1.3 session and
commit it to the node-authentication transcript, so an attacker who terminates two
separate sessions cannot forward a signed exchange between them. Both paths pin
their rustls key-exchange list to X25519MLKEM768, so a classical group is never
offered. TCP also rejects an unexpected negotiated group after the handshake;
QUIC has no equivalent introspection, so its pinned configuration is the check.
The libp2p host key is Ed25519 and does not carry the anti-relay property. Before a peer completes ML-DSA authentication, failures are charged only
to its transport address, not to its peer-book record.

The vendored TLS crate also drops upstream's `rustls::KeyLogFile`, so a node that
inherits `SSLKEYLOGFILE` cannot write the secrets that decrypt its own traffic to
disk.

Reaching the QUIC exporter and pinning the TCP group need three additive functions
that upstream libp2p does not expose. They are vendored under `vendor/`, with the
patches and their rationale in `vendor/upstream-patches/`.

Responses to nonce-bearing requests carry an ML-DSA-65 signature over a canonical envelope
that binds the chain identifier, request method and target, request and response
digests, status, service identity, a client-supplied nonce and the tip height. The
client-chosen nonce is what makes a captured response unusable for a later request,
without a server-side replay table or a clock.

The signature authenticates the service and its response. For settlement,
verify payments through an operator-controlled node or check the applicable
state proof and certificate chain against a trusted anchor.

Native wallet and mining clients configure TLS 1.3 with X25519MLKEM768 as their
only key exchange. This protects connection confidentiality when the remote
endpoint offers the same group. Browser TLS is selected by the browser, so the web
wallet relies on the signed response envelope for authenticity and does not claim
post-quantum transport confidentiality.

Clients can configure how they establish the service's signing identity.

- `off` relies on the public web PKI alone.
- `tofu` is the remote default. The first contact learns the identity and stores
  it; every later response must match, and a change fails closed. It does not
  protect that first contact against an active attacker.
- `strict` requires the identity in advance and protects the first contact too.

Loopback clients default to `off`, because a local channel gains nothing from
pinning. The web PKI therefore remains the sole trust anchor only where an
operator has chosen `off` for a remote service.

TenQ revision 9 derives work from an anchor-bound header, dependent dataset
reads and attempt-local integer state. The work predicate and the stake
quorum protect separate protocol stages.

An exit first becomes `ExitRequested`. Its principal remains bonded and
non-withdrawable until the snapshot covering the candidate cut was sourced at or
after the request. An extension keeps the source height unchanged, so it cannot
release principal whose weight still belongs to the sitting committee. Its
withdrawal deadline remains the request height plus the fixed unbonding delay;
the release transition may only delay availability further.

The native `Evidence` operation carries one bounded, canonical equivocation
proof. It is checked against the historical committee during admission and
execution; an effective proof removes the affected bonded principal and records
the burn in finalized accounting.

A prospective committee that misses its coverage floor or quorum extends the
sitting committee for one epoch. Only those two conditions extend; every other
snapshot failure remains invalid. Once a viable successor snapshot is frozen,
the activation transition selects that committed successor, removes the outgoing
snapshot, and cannot fall back to an extension. The boundary also requires a
context-bound incoming handoff certificate.

Public profiles cap the active committee at 64 members and the validator
registry at 256 records. See [committee and stake](committee-and-stake.md).

The authenticated key registry is consensus state. A reference witness must
resolve its key against the applicable finalized registry. An inline witness
carries the key explicitly and verifies against the same spend lock.

The 50/50 PoW/PoS accounting split is separate from validator finality. Stake
income, including the stake share of execution fees, is collected in a daily
pool bound to one committed snapshot source. Pool closure and payout use that
same source; later state cannot rewrite a frozen pool.

A position exiting after an accounting pool's source keeps its entitlement
to that pool. Payout uses the frozen snapshot.

## Release controls

Published artifacts carry two independent post-quantum signatures over one
canonical manifest: ML-DSA-65 and SLH-DSA-SHA2-192s, so a break of either the
lattice or the hash-based family alone cannot forge a release. The procedure and
its key custody rules are in
[release-signing.md](../runbooks/release-signing.md).

Use the [qualification suites](../runbooks/mainnet-production-ci.md) to
verify a candidate's consensus and recovery behavior.
