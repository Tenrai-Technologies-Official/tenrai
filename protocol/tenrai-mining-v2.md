# tenrai-mining-v2

Tenrai Mining V2 carries the login, job and share semantics of
[V1](tenrai-mining-v1.md) in typed TLS frames. It has a Tenrai-specific
handshake and wire format. `tenrai-miner`, `tenrai-stratum-bridge`, the Tenrai
pool and the reference pool implement it. The miner defaults to V1 when the
URL omits the scheme.

## Transport

| Item | Value |
| --- | --- |
| Connection | TCP with TLS 1.3, X25519MLKEM768 key exchange only, ALPN `tenrai-mining/2`; there is no unencrypted V2 |
| URL scheme | `stratum2+tls://host:port` |
| Frame | extension type `u16`, message type `u8`, payload length `u24`, payload |
| Extension type | `0`; the top bit is set on channel messages, whose payload starts with the channel ID |
| Payload | at most 16 KiB |
| Numbers | little-endian `u16`, `u32`, `u64` |
| `bool` | one byte, `0` or `1` |
| `str` | `u8` length and UTF-8, at most 255 bytes |
| `bytes` | `u8` length and bytes; `bytes64k` has a `u16` length |
| `[n]` | exactly `n` bytes; targets are big-endian numbers as in V1 |

A server closes the connection on a malformed or unknown message, a message out of order, or a
frame over the limit. A miner ignores message types it does not know.

`X25519MLKEM768` is the required hybrid key exchange. TLS certificate authentication follows the
configured certificate chain; the bridge's generated self-signed certificate is conventional TLS
authentication, not a PQ certificate.

Both peers require a supported algorithm and specification revision in setup before work. Every job
must match the chain ID in the setup reply; Mainnet miners also enforce the compiled chain anchor.

## Messages

| Type | Name | Direction | Fields |
| --- | --- | --- | --- |
| `0x00` | SetupConnection | miner → server | `agent str`, `tag str`, `pow_algorithm_id u8`, `spec_revision u32` |
| `0x01` | SetupConnection.Success | server → miner | `nonce_prefix bytes` (at most 8), `pool_address str` (empty unless a pool), `pow_algorithm_id u8`, `spec_revision u32`, `chain_id [48]` |
| `0x02` | SetupConnection.Error | server → miner | `code u16`, `message str` |
| `0x04` | Reconnect | server → miner | `host str` (empty: same host), `port u16` (`0`: same port) |
| `0x10` | OpenChannel | miner → server | `request_id u32`, `login str`, `password str` |
| `0x11` | OpenChannel.Success | server → miner | `request_id u32`, `channel_id u32` |
| `0x12` | OpenChannel.Error | server → miner | `request_id u32`, `code u16`, `message str` |
| `0x15` | NewJob | server → miner, channel | `channel_id u32`, `job_id [48]`, `header bytes64k`, `share_target [32]`, `target [32]`, `registration_height u64`, `network str`, `clean bool` |
| `0x16` | SingleBlockJob | server to miner, channel | `channel_id u32`, `job_id [48]`. Precedes the single-block NewJob. |
| `0x1a` | SubmitShare | miner → server, channel | `channel_id u32`, `sequence_number u32`, `job_id [48]`, `nonce [32]` |
| `0x1c` | SubmitShares.Success | server → miner, channel | `channel_id u32`, `last_sequence_number u32`, `accepted u32` |
| `0x1d` | SubmitShares.Error | server → miner, channel | `channel_id u32`, `sequence_number u32`, `code u16`, `message str` |
| `0x21` | SetTarget | server → miner, channel | `channel_id u32`, `share_target [32]` |
| `0x30` | StandbyOffer | server to miner | `window u8`, `batch bool` |
| `0x31` | EnableStandby | miner to server, channel | `channel_id u32`, `request_id u32`, `window u8`, `batch bool` |
| `0x32` | EnableStandbyResult | server to miner, channel | `channel_id u32`, `request_id u32`, `accepted bool` |
| `0x33` | StandbyJob | server to miner, channel | NewJob fields, then `predecessor_job_id [48]` and `batchable bool` |
| `0x34` | SubmitBlockBatch | miner to server, channel | `channel_id u32`, `count u8`, then `count` entries of `sequence_number u32`, `job_id [48]`, `nonce [32]` |

## Session

| Step | V1 equivalent |
| --- | --- |
| SetupConnection first, once; the answer carries the nonce prefix and a pool's address | `mining.subscribe` |
| OpenChannel; one channel per connection | `mining.authorize` |
| SetTarget and NewJob | `mining.set_target`, `mining.notify` |
| SubmitShare for a nonce meeting either job target, with an increasing sequence number | `mining.submit` |
| SubmitShares.Success with `accepted = 1` acknowledges `last_sequence_number` alone. A value greater than 1 acknowledges the unanswered shares up to that number. A value of 0 acknowledges nothing. SubmitShares.Error rejects one. | `true` or an error |
| Reconnect before the server stops; a miner follows it to the same host only | |

Fields, hashing, targets and codes are those of [tenrai-mining-v1](tenrai-mining-v1.md#errors).

## Standby jobs

The Tenrai pool and reference pool offer standby jobs to compatible miners.
The bridge sends replacement work as an ordinary NewJob.

A server that supports standby jobs sends StandbyOffer immediately before its successful setup
reply. After the channel opens, a miner can request a window from 1 through the offered maximum
of 6. Batching requires an offer that enables it and a window of at least 2. A miner starts
using standby jobs only after EnableStandbyResult accepts the request. Older miners skip the
offer and continue with ordinary jobs.

StandbyJob names the job it replaces and always describes a single-block job. The same chain,
height, target, predecessor and age checks apply as in V1. A batch carries 2 to 6 block proofs
within the enabled window, in predecessor order with increasing sequence numbers. A standby job
can appear in a batch only when marked `batchable`. Each proof has its own share acknowledgement.
The miner can start hashing the standby job after finding its predecessor. It tracks which proofs
the pool accepted and discards obsolete work.
