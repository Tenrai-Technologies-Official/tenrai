# Networking, events and client interfaces

## P2P transport

`tenraid run` starts the Libp2p swarm. Deployments normally publish QUIC and
TCP multiaddrs. Both transports require the X25519MLKEM768 hybrid group; QUIC
pins it in the rustls key-exchange list and TCP rejects any other negotiated
group after the handshake. Protocol names include the Tenrai chain ID and wire
version.

Validators use QUIC for the public swarm and the validator overlay.
They reject TCP listen and peer addresses at startup. On a validator,
`HOST:PORT` selects QUIC. Non-validator nodes support both transports.

Libp2p persists an Ed25519 host key. Peers authenticate with ML-DSA-65 over a
transcript bound to the session's TLS exporter. Wallets pin the identity
printed as `node_identity=` at startup.

A peer enters chain synchronization only when transport identity, ML-DSA node
authentication, Identify data, protocol namespace, and chain status agree.

## Peer admission and discovery

The swarm applies bounded request frames, pending and established connection
limits, outbound capacity, direct-IP admission caps, timeouts, pings, and
bounded validation work. Peer advertisements are dial hints only. Before a
target serves chain data, the node verifies its peer ID, Identify information,
and chain status.

Public discovery rejects private, loopback, link-local, multicast and
peer-supplied DNS addresses. Use bootstrap and relay peers operated
independently across regions and networks.

AutoNAT, DCUtR and optional UPnP help establish inbound routes. Configure
relay capacity limits and monitor relay health.

## Synchronization and mining

A node validates certified ranges, work bodies and private items before
installing a cut. It can fetch missing items from authenticated peers.
See [history serving](../../protocol/traidag-history-serving-v1.md) for
retention and snapshot recovery.

The mempool is local and bounded. `GET /v1/mempool` reports its limits.
Transactions affect balances when a certified cut executes them.

Mining uses loopback node templates or the Stratum bridge. The
[direct and Stratum V1 interface](../../protocol/tenrai-mining-v1.md) and
[Stratum V2 interface](../../protocol/tenrai-mining-v2.md) specify jobs,
submission and connection behavior.

## Node API and the external API

The HTTP and WebSocket API listens on loopback by default. Expose public chain
data through `tenrai-api` or a TLS gateway. API responses use `nosniff` and
the `default-src 'none'` content security policy.

Reads that need the engine lock return 503 with a retry hint when it is busy.
Storage reads use a blocking pool with separate budgets. The API signs up to
sixteen responses concurrently.

`tenrai-api` serves the same HTTP and WebSocket interfaces. It adds per-client
limits, input caps, caching and an optional SQLite archive for history a
pruned node has discarded. The gateway shares one socket to the private node.

A request carrying `x-tenrai-request-nonce` receives an ML-DSA-65 signature
over the chain ID, method, path, body digests, status, nonce and finalized
height. Clients verify signed responses using the service identity from
`/v1/node/identity`. The gateway has its own signing key.
`/v1/node/info` describes the backend node. Use signed HTTP reads for
state or payment decisions prompted by socket events.

## Client events

`GET /v1/ws` speaks `tenrai.node-api.v1`. Clients send request, subscribe,
unsubscribe and ping frames and receive responses and notifications:

| Topic | Events | Meaning |
| --- | --- | --- |
| `cuts` | `cut_finalized` | A certified cut, with its registered and executed work and rewards |
| `blocks` | `block_accepted` | A work block the node admitted, with its parents |
| `mempool`, `rates`, `sync` | `mempool`, `rates`, `sync` | Pool usage, block and cut rates, catch-up state |
| `transaction` | `transaction_status` | One transaction from processing to finalized or failed |
| `addresses` | `address_changed` | What a finalized cut received and spent for up to 64 watched addresses |
| `addresses` | `mempool_tx_seen`, `mempool_tx_removed` | A pending payment to a watched address, and its end |
| `mempool_transactions` | `mempool_transaction`, `mempool_transaction_removed` | Every pooled transaction, for gateways and explorers |

Finalized and pending events never mix. `address_changed` reflects executed
state and is the only event that changes a balance. `mempool_tx_seen` marks a
payment as unconfirmed; `mempool_tx_removed` ends it with a reason
(`finalized`, `expired`, `evicted`, `conflict`, `rejected` or `unknown`), and a
finalized one is followed by its `address_changed`. Wallets show pending
payments separately and never spend them. After a reconnect, `POST
/v1/mempool/pending` returns what the pool still holds for a set of addresses,
signed like any other answer.

`GET /v1/events` speaks `tenrai.node-events.v1`. It opens with a `checkpoint`
naming the finalized cut, then sends one `cut_finalized` per height.
`?after_height=<h>` first replays the stored cuts above `h`, up to one hour
back. `GET /v1/transactions/{id}/status/stream` follows one transaction with a
snapshot and updates until it is final.

`resync_required` means events were missed. On `/v1/ws` the subscription stays
open and the client reads current state over HTTP. The other two streams close
after it: the client reconnects, on `/v1/events` with `after_height` set to the
last cut it handled. `history_unavailable` means that cut is older than the
replay reaches, so the client reads current state over HTTP first.
