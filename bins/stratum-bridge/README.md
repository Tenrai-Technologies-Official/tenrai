# Tenrai Stratum Bridge

`tenrai-stratum-bridge` serves node work over Stratum V1 or V2. Miners log in
as `<address>` or `<address>.<worker>` and receive block payouts directly.

## Quick start

```sh
tenrai-stratum-bridge
tenrai-stratum-bridge --listen-tls 0.0.0.0:28721 --tls-cert bridge.crt --tls-key bridge.key --public --autoban
tenrai-stratum-bridge --listen-v2-tls 0.0.0.0:28722 --tls-cert bridge.crt --tls-key bridge.key --public
tenrai-stratum-bridge --no-v1 --listen-v2-tls 0.0.0.0:28722 --tls-cert bridge.crt --tls-key bridge.key --public
tenrai-stratum-bridge --listen-ws 127.0.0.1:28723 --ws-origin https://miner.example --public
tenrai-stratum-bridge --config bridge.json
```

By default, the bridge connects to the node at `127.0.0.1:28702`, accepts
local miners at `127.0.0.1:28720` and serves its dashboard at
`http://127.0.0.1:28771/`. Remote miners use TLS. Set `--password-file`,
`--allow` or `--public` on a remote listener.

## Docker

Set `TENRAI_STRATUM_DIR` to a directory with `bridge.crt`, `bridge.key` and
`miners.pass`. Give the container user (`10001:10001`) read access. Compose
mounts the files read-only. Use a TLS certificate for the name or IP miners use.

Run from the repository root.

```sh
docker compose -f compose.yaml -f compose.stratum.yaml up --build -d
docker compose -f compose.yaml -f compose.stratum.yaml logs -f stratum-bridge
```

The bridge shares the node's network namespace and uses its loopback mining
endpoint. V1 TLS listens on `28721/tcp` and V2 TLS on `28722/tcp`. Compose
publishes them on host loopback by default. Set `TENRAI_STRATUM_BIND` to the host
IP that should accept miner connections. Miners use the password in `miners.pass`.
When running with a validator, insert `-f compose.validator.yaml` before
`-f compose.stratum.yaml`.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--config <FILE>` | `tenrai-stratum-bridge.json` next to the program | JSON file with the same options; the default one is created on the first start |
| `--network mainnet\|testnet\|development` | mainnet | Sets the default ports: the node's mining control, the listeners and the dashboard |
| `-s, --node <HOST[:PORT]>` | `127.0.0.1:28702`, testnet 28707, development 28712 | Node mining-control endpoint; a URL works too |
| `--chain-id <HEX>` | | Refuse a node on another chain |
| `-l, --listen <IP[:PORT],...>` | `127.0.0.1:28720`, testnet 28724, development 28728 | Plain V1 listeners for this machine; the default stays on beside V2 listeners |
| `--listen-tls <ADDR,...>` | | V1 TLS listeners |
| `--listen-v2-tls <ADDR,...>` | | V2 listeners, always TLS |
| `--no-v1` | off | No V1 listener at all; needs `--listen-v2-tls` |
| `--listen-ws <ADDR,...>` | off | V1 over WebSocket on loopback for a TLS proxy, see [Web pages](#web-pages) |
| `--ws-origin <ORIGIN,...>` | any page | Pages that may mine over WebSocket, e.g. `https://miner.example` |
| `--tls-cert <FILE>`, `--tls-key <FILE>` | `tenrai-stratum-bridge.crt` and `.key` next to the program | Certificate and key for TLS 1.3 with X25519MLKEM768 key exchange. The bridge can generate a self-signed pair at startup for conventional TLS authentication. Miners pass the generated `.crt` to `--tls-ca`. |
| `--tls-name <NAME,...>` | | Host names or IPs miners connect to, for the created certificate; `localhost` and the listeners' own addresses are always in it |
| `--password-file <FILE>` | | Password every miner must send |
| `--allow <RANGE,...>` | everyone | Accept miners only from these addresses, e.g. `192.168.1.0/24` |
| `--public` | off | Accept miners from anywhere without a password |
| `--max-clients <N>` | 512 | Connections in total, at most 65536 |
| `--max-clients-per-ip <N>` | 64 | Connections from one IPv4 address or IPv6 /64 |
| `--tag <TEXT>` | the miner's own tag | Write this tag, e.g. a pool name, into every block |
| `--tenq-mode full\|light` | `full` | `light` keeps only the public-network 256 MiB cache instead of the 2 GiB dataset and checks shares much slower. `full` runs light while memory has no room for the dataset |
| `--no-tenq-prefetch` | off | Builds the next epoch's dataset only when the epoch starts, and share checks wait for it. By default it is built 1024 cuts ahead when 2 GiB and 512 MiB are free |
| `--start-difficulty <D>` | 1048576 | First share difficulty of a connection |
| `--min-difficulty <D>` | 50 | Lowest share difficulty |
| `--max-difficulty <D>` | | Maximum share difficulty before applying the network cap |
| `--allow-share-difficulty-above-network` | off | Let share difficulty exceed block difficulty on this bridge |
| `--share-interval <S>` | 20 | Time between two shares of one worker that vardiff aims for |
| `--verify-concurrency <N>` | CPU count | Concurrent TenQ share checks, `0` for automatic |
| `--candidate-concurrency <N>` | CPU count | Concurrent block submissions to the node, `0` for automatic |
| `--candidate-queue <N>` | 512 | Found blocks waiting for the node |
| `--autoban` | off | Ban addresses that send invalid shares or bad requests |
| `--ban-time <S>` | 600 | Length of a ban |
| `--ban-invalid-percent <P>` | 50 | Share of invalid shares in a batch that bans |
| `--ban-check-shares <N>` | 20 | Shares in one batch |
| `--api-bind <IP[:PORT]>` | `127.0.0.1:28771`, testnet 28774, development 28777 | Dashboard and JSON statistics |
| `--no-api` | | Serve neither |
| `--no-dashboard` | | Serve the JSON statistics only |
| `--explorer-url <URL>` | `https://explorer.tenrai-technologies.org/` | Block explorer the dashboard links blocks and heights to; empty turns the links off |
| `--metrics-bind <ADDR>` | off | Prometheus metrics at `/metrics` on a listener of their own, see [Metrics](#metrics) |
| `--stats-interval <S>` | 30 | Seconds between the worker reports in the log |
| `-d, --debug`, `--log-file <FILE>`, `--no-color` | | Logging |

The config file uses long option names. Command-line values override single
settings and append to lists.

```json
{
  "listen-tls": ["0.0.0.0:28721"],
  "tls-cert": "bridge.crt",
  "tls-key": "bridge.key",
  "public": true,
  "autoban": true,
  "start-difficulty": "131072",
  "api-bind": "0.0.0.0:28771"
}
```

## Mining

| Login | Password | Share difficulty |
| --- | --- | --- |
| `<address>.<worker>` | bridge password, or anything without one | vardiff |
| `<address>` | as above | vardiff, worker `default` |
| `<address>.<worker>` | `d=131072` or `<password>,d=131072` | fixed within the configured bounds |

```
tenrai-miner -a '<address>' --stratum stratum+tcp://127.0.0.1:28720 -w rig1
tenrai-miner -a '<address>' --stratum stratum+tls://bridge:28721 -w rig1 -p '<password>,d=131072'
tenrai-miner -a '<address>' --stratum stratum2+tls://bridge:28722 -w rig1
```

Worker names keep letters, digits, `.`, `_` and `-`, at most 32; anything else becomes `_`.

The bridge caps share difficulty at the network difficulty by default. Enable
`--allow-share-difficulty-above-network` for miners that submit hits matching
either target. Valid block candidates are relayed even when they miss the
share target. Those candidates are excluded from share-rate statistics and
VarDiff samples.

Miners briefly retain their current jobs while the node is catching up or unreachable.
The bridge issues new jobs when the node is ready. For a lone development node, use
`tenraid run --network development --mine-when-not-synced`.

## Protection

| Request | Result |
| --- | --- |
| Line or V2 frame over 16 KiB, malformed JSON or V2 message, over 100 requests a second | Connection closed |
| V2 message out of order, e.g. a share before the channel is open | Connection closed |
| Wrong password | Rejected (24), connection closed |
| Login without an address of the bridge's network | Rejected (27) |
| Tag over 20 characters or outside letters, digits, spaces and `. _ - / : + @ # ( ) !` | Rejected (28) |
| Nonce without the connection's prefix, duplicate, or hash above both targets | Invalid share |
| More than 8 unchecked shares at once | Rejected (25); time and valid shares refill the budget |
| More than `--max-clients-per-ip` connects a minute | Refused before TLS |
| WebSocket message over 16 KiB or binary, handshake over 10 s | Connection closed |
| WebSocket from a page outside `--ws-origin` | Refused (403) |

The bridge builds block candidates from its own template and checks the
network target before submitting them to the node. Miners supply the nonce.

With `--autoban` an address is banned for `--ban-time` when `--ban-invalid-percent` of a batch of
`--ban-check-shares` shares are invalid, or after 10 bad requests: wrong password, invalid address
or tag, malformed or oversized lines, request floods. Loopback is never banned. A ban answers the
request with 29 and refuses later connections before TLS.

## Web pages

Browser miners use `tenrai-tenq-wasm` over `--listen-ws` with one V1 line per
WebSocket text message. Terminate TLS at a proxy on the same host. The bridge
accepts `X-Real-IP` from loopback.

```nginx
location /stratum/ {
    proxy_pass http://127.0.0.1:28723;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 300s;
}
```

## Statistics

`--api-bind` serves the dashboard at `/` and read-only JSON.

| Path | Content |
| --- | --- |
| `/v1/stats` | Bridge summary, with `explorer`, the explorer address the dashboard links to, or `null` |
| `/v1/workers` | Every worker of the last hour, fastest first |
| `/v1/miners/<address>` | One address: its workers and recent blocks, 404 when unknown |
| `/v1/miners/<address>/history` | Hashrate of one address, one point a minute for the last day |
| `/v1/address/<address>/words` | Verification words of an address |
| `/v1/blocks?limit=N` | Recent blocks, newest first, at most 100 |
| `/v1/history` | Bridge and network hashrate, one point a minute for the last day |

## Metrics

Set `--metrics-bind 127.0.0.1:28792` to serve unauthenticated `GET /metrics`.
Per-worker series cover the fastest 1,000 workers. Totals include every worker.

| Metric | Type | Labels |
| --- | --- | --- |
| `tenrai_bridge_info` | gauge, always 1 | `version`, `network` |
| `tenrai_bridge_uptime_seconds`, `tenrai_bridge_height`, `tenrai_bridge_network_difficulty`, `tenrai_bridge_network_hashrate_hashes_per_second` | gauge | |
| `tenrai_bridge_hashrate_hashes_per_second` | gauge | `window`: `5m`, `1h` |
| `tenrai_bridge_workers`, `tenrai_bridge_miners`, `tenrai_bridge_banned`, `tenrai_bridge_last_block_age_seconds` | gauge | |
| `tenrai_bridge_connections` | gauge | `protocol`: `v1`, `v2` |
| `tenrai_bridge_shares_total` | counter | `protocol`, `result`: `valid`, `invalid`, `stale`, `limited` |
| `tenrai_bridge_blocks_total` | counter | `result`: `accepted`, `stale`, `rejected` |
| `tenrai_bridge_refused_total` | counter | |
| `tenrai_bridge_worker_hashrate_hashes_per_second` | gauge | `address`, `worker`, `window` |
| `tenrai_bridge_worker_online`, `tenrai_bridge_worker_difficulty` | gauge | `address`, `worker` |
| `tenrai_bridge_worker_shares_total`, `tenrai_bridge_worker_blocks_total` | counter | `address`, `worker`, `result` |

## Protocol

[Tenrai Mining V1](../../protocol/tenrai-mining-v1.md) uses newline-delimited
JSON-RPC. [Tenrai Mining V2](../../protocol/tenrai-mining-v2.md) uses binary
frames over TLS. The specifications define jobs, targets, nonces,
submissions and rejection codes.

The bridge can prepare replacement work internally for either protocol. It
sends the replacement as a new active job after a block find. The V2 pool
standby extension sends jobs ahead of the block find.
