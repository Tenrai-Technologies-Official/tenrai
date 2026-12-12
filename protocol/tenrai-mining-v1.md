# tenrai-mining-v1

The stratum protocol between miners and bridges, and the node endpoints a bridge builds its work
from. `tenrai-miner` and `tenrai-stratum-bridge` implement it; other software that follows this
document works with either. [tenrai-mining-v2](tenrai-mining-v2.md) carries the same core session
in binary frames over TLS and defines optional V2 messages for pool standby jobs.

## Transport

| Item | Value |
| --- | --- |
| Framing | TCP, one JSON message per line, `\n` or `\r\n`, at most 16 KiB a line |
| TLS | Required outside loopback; TLS 1.3 with the X25519MLKEM768 key exchange only, ALPN `tenrai-mining/1` |
| URL schemes | `stratum+tls://host:port`; `stratum+tcp://` only for local development on loopback |
| Request | `{"id": <number or string>, "method": "...", "params": [...]}` |
| Response | `{"id": ..., "result": <value>, "error": null}` or `{"id": ..., "result": null, "error": [code, "message", null]}` |
| Notification | `{"id": null, "method": "...", "params": ...}` |

A miner ignores notifications it does not know and extra fields in known ones. A bridge answers
unknown methods with code 20 and keeps the connection.

`X25519MLKEM768` is the required hybrid key exchange. TLS certificate authentication follows the
configured certificate chain; the bridge's generated self-signed certificate is conventional TLS
authentication, not a PQ certificate.

## Session

| Direction | Message | Answer |
| --- | --- | --- |
| miner → bridge | `mining.subscribe [agent, tag, pow_algorithm_id, spec_revision]` | `{"protocol": "tenrai-mining-v1", "pow_algorithm_id": 3, "spec_revision": 9, "chain_id": "<96 hex>", "nonce_prefix": "<hex, at most 8 bytes>", "pool_address": "<address>"}`, `pool_address` only from pools |
| miner → bridge | `mining.authorize [login, password]` | `true` |
| bridge → miner | `mining.set_target [share target]` | |
| bridge → miner | `mining.notify {job_id, header, target, share_target, registration_height, network, clean}` | |
| miner → bridge | `mining.submit [worker, job_id, nonce]` | `true` or an error |

| Field | Meaning |
| --- | --- |
| `pow_algorithm_id`, `spec_revision` | Required in request and reply; both peers compare against the work function they implement (currently 3 and 9). Missing, mistyped or unsupported identities are refused before work. |
| `chain_id` | Required in the reply, 48 bytes in hex; every job header must match. Mainnet miners enforce the compiled genesis chain; `--chain-id` adds a pin for other networks. |
| `tag` | Up to 20 characters shown in the explorer: letters, digits, spaces and `. _ - / : + @ # ( ) !`, no space at either end; empty for none |
| `login` | `<address>` or `<address>.<worker>`; every block pays the address, except on a pool |
| `pool_address` | A pool's blocks pay this address and the pool credits the login address; a miner takes such work only when its user allows pool mining (`tenrai-miner --pool`) |
| `password` | The bridge password; `d=<n>` or `<password>,d=<n>` asks for a fixed share difficulty |
| `header` | The 312-byte work header in hex, nonce all zero |
| `target`, `share_target` | Independent block and share targets, both 32-byte big-endian values in hex |
| `registration_height` | Finalized height of the work's anchor plus one |
| `network` | `mainnet`, `testnet`, `testnet100` or `development` |

## Hashing

| Offset in the header | Bytes | Field |
| --- | --- | --- |
| 0 | 48 | Chain ID |
| 48 | 2 | Header version, big-endian |
| 50 | 1 | Algorithm, `0x03` for TenQ |
| 51 | 48 | Work reference (anchor) |
| 99 | 48 | Parents root |
| 147 | 48 | Payload root |
| 195 | 4 | Payload length, big-endian |
| 199 | 8 | Payload mass, big-endian |
| 207 | 41 | Reward lock of the payout address |
| 248 | 32 | Nonce |
| 280 | 32 | Extranonce: tag length, tag, then bytes the bridge chose |

| Item | Value |
| --- | --- |
| Preimage | ASCII `TRAI_POW_V1` followed by the header, 323 bytes; the nonce sits at bytes 259..291 |
| Nonce | The last `len(nonce_prefix)` bytes are the prefix from `mining.subscribe`; every other byte is the miner's |
| Epoch | `(registration_height - 1) / 34560` |
| Profile | `0x54454E10` (2 GiB dataset) on mainnet and the testnets, `0x54454E01` on development |
| Hash | TenQ as in `crates/tenq` (`evaluate`, `evaluate_light`), seeded with the header's chain ID; vectors in `crates/tenq/vectors/tenq_vectors.json`, GPU kernels in `crates/tenq/kernels` |
| Share | Value ≤ `share_target`, compared as unsigned 256-bit big-endian numbers |
| Block | Value ≤ `target`; the bridge submits it to the node |
| Difficulty | `D` stands for the target `floor(2^256 / D) - 1`; difficulty 1 accepts every hash |

A miner submits a nonce if its value meets either of the job's targets. The
server can accept it as a block even when it misses the share target. A bridge
may issue a stricter share target when configured for miners that check both.

## Errors

| Code | Meaning | Miner reaction |
| --- | --- | --- |
| 20 | Unsupported request | |
| 21 | Stale job | Count as stale |
| 22 | Duplicate share | |
| 23 | Above both targets | |
| 24 | Unauthorized; a wrong password also closes the connection | Session ends |
| 25 | Rate limited | |
| 26 | Malformed | |
| 27 | No address of the bridge's network in the login | Session ends |
| 28 | Tag not allowed | Session ends |
| 29 | Banned; the bridge refuses the address for a while | Session ends, next bridge |

## Node endpoints for bridges

The node's mining listener, loopback only, default `http://127.0.0.1:28702`:

| Request | Answer |
| --- | --- |
| `GET /v1/node/info` | Network, chain ID, finalized height |
| `GET /v1/node/sync` | `synced`, `finalized_height`, `behind_by`, `peers` |
| `GET /v1/chain/rates` | `network_hashes_per_second` and more |
| `GET /v1/events`, WebSocket subprotocol `tenrai.node-events.v1` | A checkpoint, then one event per finalized cut |
| `POST /v1/mining/templates` `{"payout": "<address>", "max_transactions": 10}` | `{job_id, chain_id, pow_algorithm_id, spec_revision, work_ref, target, registration_height, registration_window_end, parents_root, payload_root, payload_length, payload_mass, reward_lock, body_hex}` |
| `POST /v1/mining/candidates` `{"header_hex": "...", "body_hex": "..."}` | `{"block_id": "...", "status": "accepted"}` or `"known"`; 409 too late, 400 invalid, 503 busy with `retry_after_millis` |

A template holds its transactions for 5 seconds and stays valid until `registration_window_end`.
Miners and bridges refuse a template whose `pow_algorithm_id` and `spec_revision` are not the
TenQ they hash.
The body does not depend on the reward lock, so one template may be paid to several miners, each
with its own header; a body must not be used for a second block.
