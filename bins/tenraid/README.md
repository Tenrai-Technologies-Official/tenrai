# Tenrai Node

`tenraid` validates the Tenrai chain, synchronizes with peers and serves
the HTTP API for wallets, miners and explorers.

## Quick start

```sh
tenraid run --network mainnet --storage-mode full
tenraid run --network mainnet --storage-mode pruned
tenraid run --network development --dev-validator --p2p-role bootstrap --listen 127.0.0.1 --mine-when-not-synced
tenraid run --manifest '<manifest-file>' --peer 198.51.100.7
tenraid genesis --network mainnet
tenraid inspect --network mainnet
```

Running `tenraid` starts mainnet. A fresh node connects to the built-in seeds
and starts from a verified snapshot when available. Command-line options
override the settings file. The [Linux installation guide](../../docs/operations/linux-servers.md)
covers systemd setup.

## Docker

With Docker and Compose, run these commands from the repository root.

```sh
docker compose up --build -d
docker compose logs -f tenraid
docker compose exec tenraid curl -fsS http://127.0.0.1:28701/health
docker compose stop
```

The first build compiles `tenraid` using the locked Rust dependencies. The container
runs as an unprivileged user and publishes P2P on `28700/tcp` and `28700/udp`.
The HTTP and mining APIs bind to the container's loopback address by default.

Set these values in the shell or in a `.env` file next to `compose.yaml`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TENRAI_STORAGE_MODE` | `full` | `full`, `pruned` or `archive` |
| `TENRAI_TENQ_THREADS` | `4` | Threads for building the 2 GiB TenQ dataset |

The `node-data` volume holds the chain database, node identity and `node.json`.
To update, stop the node, check out the release and run `docker compose up --build -d`
again with the same Compose project. `docker compose down --volumes` deletes the volume.
`docker compose run --rm --no-deps tenraid genesis --network mainnet` prints the
image's chain and genesis IDs.

### Docker validator

Use Compose 2.24.4 or later with `compose.validator.yaml`. Set
`TENRAI_VALIDATOR_DIR` to the directory with the validator's `node.json` and key
files. Give the container user (`10001:10001`) access to the directory and keep the
key files private. Compose mounts the directory read-only. Use container paths
in `node.json` for the keys and any configured heartbeat key files.

```json
{
  "validator": {
    "consensus_key_file": "/run/tenrai-validator/validator.key",
    "password_file": "/run/tenrai-validator/validator.pass"
  }
}
```

Set `TENRAI_VALIDATOR_DATA_ROOT` to a directory with the validator's writable
`mainnet/` data directory. Keep the overlay identity under
`mainnet/network/validator-overlay/` and the signer journal in the same data
directory. For an existing validator, use the
[validator handoff procedure](../../docs/operations/node-configuration.md#validator-handoff).
A genesis validator needs its signer journal prepared once, before the first
finalized cut, on the host that will run it.

```sh
docker compose -f compose.yaml -f compose.validator.yaml build
docker compose -f compose.yaml -f compose.validator.yaml run --rm --no-deps tenraid \
  prepare-genesis-validator-signer --network mainnet --data-dir /var/lib/tenrai/mainnet \
  --consensus-public-key '<GENESIS_VALIDATOR_PUBLIC_KEY>' --confirm
```

Start the validator with its configuration. The P2P and overlay ports are
`28700/udp` and `28704/udp`.

```sh
docker compose -f compose.yaml -f compose.validator.yaml up --build -d
```

## Commands

| Command | What it does |
| --- | --- |
| `run` | Starts the node |
| `genesis` | Prints the selected network's identity and rule schedule |
| `init` | Creates the chain database from genesis and prints the head |
| `inspect` | Reads the finalized head from the existing database while the node is stopped |
| `verify-store` | Opens the existing database read-only, checks it against the manifest and prints the finalized head |
| `reset-db --yes` | Deletes the chain database. The node identity and the peer book stay |
| `reset-peers --yes` | Forgets every learned peer. Peers from `--peer` and the settings file stay |
| `reset-identity --yes` | Deletes the node identity; the next start creates a new one. Others need the new `--peer` value, wallets have to trust the new signing identity. Validator overlay keys stay |
| `validator-endpoint [--route <HOST[:PORT]>]` | Prints the endpoint for validator registration. Repeat `--route` for multiple reachable addresses |
| `prepare-genesis-validator-signer --consensus-public-key <HEX> --confirm` | Prepares the local signer journal for an active genesis validator before the first finalized cut. Stop the previous validator process before running it |

Every command takes the network, data and logging options. Use `tenraid --version` to show
the version and `tenraid <command> --help` for the options of a specific command.

## Network and data

| Option | Default | Meaning |
| --- | --- | --- |
| `--network mainnet\|testnet\|testnet100\|development` | mainnet | Network to run. Mainnet and development have a built-in manifest |
| `--manifest <FILE>` | built in | Genesis manifest to use; it also sets the network |
| `--data-dir <DIR>` | `%LOCALAPPDATA%\Tenrai\<network>`, `~/.tenrai/<network>` elsewhere | Chain database, node identity, peer book and `node.json` |
| `-c, --config <FILE>` | `node.json` in the data directory | Settings file, see below |
| `--reset-db` | | Deletes the chain database before starting |

## API

| Option | Default | Meaning |
| --- | --- | --- |
| `--rpc-bind <IP[:PORT]>` | `127.0.0.1:28701`, testnet 28706, development 28711 | HTTP API and WebSocket events; another address logs a warning, publish it through tenrai-api |
| `--mining-bind <IP[:PORT]>` | `127.0.0.1:28702`, testnet 28707, development 28712 | Mining control for the miner and the stratum bridge, loopback only |
| `--mine-when-not-synced` | off | Hand out mining work while the node is not synchronized, as on a new chain or a lone test node; same as `"mine_when_not_synced": true` |
| `--browser-origin <ORIGIN>` | no web pages | Admits this web page to the API and its sockets, e.g. `https://explorer.example`; other pages get 403. Repeatable, replaces `browser_origins` from the settings file |
| `--no-api-landing-page` | page on | No overview page of routes and limits at `/`; same as `"api_landing_page": false` |
| `--metrics-bind <IP[:PORT]>` | off | Prometheus metrics at `/metrics` on a listener of their own, port 28790 unless given; same as `"metrics_bind"` |

## Metrics

Set `--metrics-bind 127.0.0.1:28790` or `"metrics_bind": "127.0.0.1:28790"` to
serve unauthenticated `GET /metrics`. This is the listener's only route. Keep it
on loopback or behind a firewall. Scrapes read the finalized head from storage
and include pool sizes when the engine lock is available.

| Metric | Type | Meaning |
| --- | --- | --- |
| `tenrai_node_info{version,network}` | gauge | Always 1 |
| `tenrai_node_uptime_seconds` | gauge | Since the start |
| `tenrai_node_finalized_height` | gauge | Newest finalized cut |
| `tenrai_node_synced`, `tenrai_node_peers`, `tenrai_node_best_peer_height` | gauge | Sync with the authenticated peers |
| `tenrai_node_cuts_total`, `tenrai_node_registered_blocks_total`, `tenrai_node_executed_blocks_total`, `tenrai_node_paid_rewards_total` | counter | Finalized since the start |
| `tenrai_node_submissions_total{kind,result}` | counter | Transactions and blocks handed to the API: accepted, known, rejected (busy included) |
| `tenrai_node_mempool_transactions`, `tenrai_node_work_pool_blocks` | gauge | Left out while the engine is busy |
| `tenrai_node_p2p_received_bytes_total`, `tenrai_node_p2p_sent_bytes_total` | counter | Peer traffic |
| `tenrai_node_p2p_class_received_bytes_total`, `tenrai_node_p2p_class_sent_bytes_total` | counter | Peer traffic by message class (`class`), for example `compact_work` for blocks sent as transaction IDs and `work_transactions` for the transactions a receiver had to fetch |
| `tenrai_node_p2p_queued_cuts`, `tenrai_node_p2p_queued_blocks` | gauge | Peer work not applied yet |
| `tenrai_node_cut_step_seconds{step}` | histogram | `lock_wait`, `copy`, `build`, `certify`, `prepare`, `install` for the development validator, `replay` and `install` for a following node |
| `tenrai_node_proposal_graces_total{end}` | counter | A validator's proposal waits that went on for their grace while the height's availability was certified (`given`), and those that still ended without the proposal (`in_vain`); a proposer's own build time is in `tenrai_node_cut_step_seconds` |

With the metrics listener enabled, the node samples memory once a minute,
huge pages every 15 minutes and RocksDB table-reader memory every five minutes.
Scrapes reuse the latest samples. The sample age and collection duration are
exposed in seconds.

| Metric | Meaning |
| --- | --- |
| `tenrai_node_process_rss_bytes`, `tenrai_node_process_anonymous_rss_bytes` | Linux resident memory from `/proc/self/status` |
| `tenrai_node_process_anonymous_huge_pages_bytes`, `tenrai_node_process_huge_pages_sample_age_seconds` | Resident transparent huge pages from `smaps_rollup`, which the kernel builds by walking every mapping |
| `tenrai_node_glibc_allocated_bytes`, `tenrai_node_glibc_arena_used_bytes`, `tenrai_node_glibc_mapped_bytes`, `tenrai_node_glibc_arena_free_bytes`, `tenrai_node_glibc_sample_age_seconds` | Allocator accounting from `mallinfo2`, read only for a trim decision |
| `tenrai_node_heap_trims_total`, `tenrai_node_heap_trim_seconds_total` | Heap trims (`heap_trim_above_mib`, 1024 by default) and the time they took |
| `tenrai_node_heap_look_interval_seconds` | Current wait between periodic looks at the heap, 30 minutes to 4 hours |
| `tenrai_node_rocksdb_memtable_bytes{column_family}`, `tenrai_node_rocksdb_table_reader_bytes{column_family}` | Memtables and estimated table-reader memory per column family |
| `tenrai_node_rocksdb_block_cache_bytes`, `tenrai_node_decoded_state_cache_bytes` | Shared block-cache usage and the size charged to the decoded state cache |
| `tenrai_node_decoded_state_cache_hits_total`, `tenrai_node_decoded_state_cache_misses_total`, `tenrai_node_decoded_state_store_reads_total`, `tenrai_node_decoded_state_store_read_seconds_total` | Trie node reads the decoded state cache answered or missed, and the missed ones read from the database with their time |
| `tenrai_node_shallow_trie_cache_bytes`, `tenrai_node_shallow_trie_cache_limit_bytes`, `tenrai_node_shallow_trie_cache_entries`, `tenrai_node_shallow_trie_depth`, `tenrai_node_shallow_trie_cache_resets_total` | Fill, size and depth of the cache for the upper trie levels, and how often it started over when full |
| `tenrai_node_decoded_state_cache_general_bytes`, `tenrai_node_decoded_state_cache_general_limit_bytes`, `tenrai_node_decoded_state_cache_general_entries` | Fill and size of the decoded state cache below the upper levels |
| `tenrai_node_state_history_floor`, `tenrai_node_state_release_cursor`, `tenrai_node_state_release_deferred_writes_total` | State retention and background expiry progress |

Use the `column_family` label to identify growing memtables. Active and unflushed
memtables are included in the total; pinned block-cache bytes are included in
shared cache usage. Process and allocator metrics overlap with RocksDB memory.
Values are omitted when their source is unavailable.

## P2P

Public networks start the P2P listener by default. Mainnet also dials its
built-in peers. Development starts its swarm when `--listen`, `--peer`,
`--sync-peer` or `public_p2p` is configured. Use an IP or multiaddr for a
listener. Peer addresses also accept hostnames.

| Option | Default | Meaning |
| --- | --- | --- |
| `--listen <IP[:PORT]>` | `0.0.0.0:28700`, testnet 28705, development 28710 | Listens on QUIC and TCP, a validator on QUIC only; a multiaddr listens on exactly that, and a validator refuses a TCP one. Repeatable |
| `--peer <HOST[:PORT]>` | built-in peers on mainnet | Peer to connect to, e.g. `198.51.100.7` or `node.example.org:28700`. The node at that address is bound to the identity it shows until the restart. `IDENTITY@MULTIADDR`, e.g. `3fa2…@/ip4/198.51.100.7/udp/28700/quic-v1/p2p/12D3Koo…`, accepts only that node. Repeatable |
| `--sync-peer <HOST[:PORT] \| IDENTITY@MULTIADDR>` | | Prefer this peer for sync. An identity pin verifies the peer against a known key. Automatic snapshot recovery can use a peer named by address after authenticating it. Busy, offline, or unsuitable peers fall back to other sources |
| `--relay-peer <IDENTITY@MULTIADDR>` | | Peer that relays for nodes behind NAT. Repeatable |
| `--max-inbound <N>` | 24, bootstrap 64 | Inbound peers, at most the default |
| `--max-outbound <N>` | 8, bootstrap 16 | Outbound peers, at most the default |
| `--connections-per-ip <N>` | 8 | Connections from one IP |
| `--relay-fanout <N>` | 6 | Peers each new block and transaction is pushed to |
| `--quic-congestion-control cubic\|bbr` | bbr | Congestion control on QUIC connections, the validator overlay's included. `bbr` keeps its rate on long links that lose packets now and then |
| `--p2p-role standard\|bootstrap` | standard | A bootstrap node accepts more connections and needs no peer of its own |
| `--upnp` | off | Asks the router to forward the P2P port, and on a validator the overlay port |
| `--no-relay-service` | | Relays for no validator, even when other nodes reach this node |

On Linux, public QUIC listeners request a receive buffer of `524288` bytes, which
the kernel doubles to 1 MiB. The request stays within `net.core.rmem_max`, and a
larger `net.core.rmem_default` is kept. Allow at least `524288` in
`net.core.rmem_max` for the full 1 MiB. Set `public_p2p.quic_receive_buffer_bytes`
in the node configuration to request another size, from `16384` to `1048576`.

## Storage

| Option | Default | Meaning |
| --- | --- | --- |
| `--storage-mode full\|archive\|pruned` | from `node.json` | What the node keeps, see below |
| `--prune-days <1-999>` | 7 (full), 2 (pruned) | Requested days of query history; full nodes target one day of canonical bodies |
| `--no-snapshot-packages` | off | Disables creating and serving snapshot packages. Available with full and archive storage |
| `--peer-snapshot-bootstrap` | off | Recovers a fresh store from the compiled checkpoint and identity-pinned peers |
| `--peer-snapshot-replace-existing` | off | Activates a verified snapshot in place of an existing store and retains the old data. Requires `--peer-snapshot-bootstrap` |
| `--direct-io auto\|on\|off` | from `node.json`, else `auto` | Writes database flushes and compactions past the file cache; `auto` does so on Linux, see [direct IO](../../docs/operations/node-configuration.md#direct-io) |

| Kind | Keeps |
| --- | --- |
| `archive` | Canonical and state history from the store's starting point |
| `full` | One day of canonical bodies and seven days of compact query history by default |
| `pruned` | Two days of canonical bodies and query history by default |

All modes keep current state, private recovery data and certified snapshot
bridges. Validators can run in any mode. Read `/v1/storage` for the actual
history floors, including after snapshot bootstrap.

A node that writes snapshot packages reads each epoch end from its own store
while it writes the package. A hold kept in the store keeps the states the
package reads until the package is done, also across a restart, after which the
export goes on from the segments it noted. The hold goes once the package is
checked and served, when a newer epoch end is exported, or when the disk runs
short of room; the store then releases those states at its normal pace. A
folder `traidag.rocks.export-<height>` that an earlier version left beside the
store is removed at a limited rate.

`storage.cache` in `node.json` sets the memory for the RocksDB block cache, the
decoded state cache and its shallow part for the upper trie levels. Without it the
node sizes them from the memory free at the start; see
[memory caches](../../docs/operations/node-configuration.md#memory-caches).

A node that fell behind every peer's history looks for a verified snapshot by itself: it exits with
code `75` after writing a local recovery handoff. If the recovery fails, the node keeps its store and
a start more than five minutes later tries again. An archive store is never replaced automatically.
For a direct production launch, use the supplied supervisor:
it waits three seconds before restarting only for exit `75`; every other exit is returned.

```powershell
& .\scripts\tenraid-recovery-supervisor.ps1 .\target\release\tenraid.exe run --network mainnet --storage-mode pruned --sync-peer "IDENTITY@MULTIADDR"
```

```sh
sh scripts/tenraid-recovery-supervisor.sh ./target/release/tenraid run --network mainnet --storage-mode pruned --sync-peer 'IDENTITY@MULTIADDR'
```

The wrappers forward the node arguments unchanged and reject `--reset-db`; run a database reset as
a separate one-shot command before supervision.

Keep the node data directory separate from wallets and downloads. It contains RocksDB files
with the original transaction payload bytes.

## TenQ

| Option | Default | Meaning |
| --- | --- | --- |
| `--tenq-threads <N>` | | Builds the 2 GiB TenQ dataset with N threads. Public networks need it or `--tenq-light`. An epoch whose dataset has no room in memory is checked from the cache until it fits |
| `--tenq-prefetch <HEIGHTS>` | 1024 | Cuts before an epoch at which its dataset is built in the background when 2 GiB and 512 MiB are free; 0 turns it off |
| `--no-tenq-prefetch` | off | Builds each dataset only when its epoch starts; block checks wait for the build |
| `--tenq-light` | off | On public networks, checks blocks from the 256 MiB cache instead of the dataset. Several times slower: with few CPU threads the node may fall behind. Not for validators |

## Validator

| Option | Meaning |
| --- | --- |
| `--validator-key-file <FILE>`, `--validator-key-password-file <FILE>` | Signs cuts with this key. The validator overlay listens on port 28704 (testnet 28709, development 28714) unless `validator_overlay` in the settings file says otherwise |
| `--dev-validator` | Development only: finalizes a cut every 2.5 s with the built-in key |

A production validator can also configure `validator.heartbeat` once in `node.json`. The node then
watches finalized cuts and submits its heartbeat when due; no CLI wallet or daily scheduled job is
needed. The setting uses a separate encrypted fee key, a funded fee-reserve outpoint and a fee cap.
The node keeps a durable pending intent across restarts. `tenrai-wallet validator-heartbeat` remains
available only for recovery or diagnosis. A validator can run on any storage kind. The heartbeat uses
the node's outbound P2P swarm and relay path; it
does not require router port forwarding or an inbound connection.

## Logging

| Option | Meaning |
| --- | --- |
| `-d, --debug` | Developer detail |
| `--log-file <FILE>` | Also appends the log to FILE |
| `--no-color` | Plain console output |

| Level | Shows |
| --- | --- |
| info | Startup summary and settings file, listen addresses with the node's `--peer` value, peers connecting and leaving, TenQ dataset builds, new epochs, warnings. Every 10 s: height, new cuts and blocks, waiting transactions, peers; while syncing also progress in %, time left, download rate and queued cuts and blocks. Every 5 s, when there were any: transactions and blocks submitted to the API, accepted or rejected with the reason |
| debug | Resolved settings, every installed cut with its blocks, transactions and install time, every accepted or rejected block and transaction with the reason, P2P requests and rejected messages |

`RUST_LOG` replaces both, for example `RUST_LOG=warn,tenrai_node::p2p=debug`.

## Settings file

The node creates `node.json` in the data directory on first start. Use
`--config <FILE>` to select a different file. Start with the
[example configuration](../../config/node.example.json) and consult the
[settings reference](../../docs/operations/node-configuration.md) for
RPC limits, peer addresses, validator handoff and storage.
