# Node runtime configuration

[The example configuration](../../config/node.example.json) lists host-local
settings. The genesis manifest defines the chain and its consensus rules.

```sh
tenraid run --manifest '<genesis-manifest>' --data-dir '<data-dir>' --config '<node-config>'
```

By default the node reads `node.json` from its data directory and creates
it on first start. Command-line options override file settings. See
[node commands](../../bins/tenraid/README.md).

## RPC budgets

The optional `rpc` object bounds independent read, storage, submission, mining,
socket, proof-generation, and staking-enumeration lanes. `proof_query_slots`
and `stake_query_slots` both default to 2, keeping expensive proofs and large
position scans out of ordinary state reads. Keep mining and submission small
enough that public traffic leaves capacity for consensus work. Lane values must
be positive and no greater than 256.

| Field | Default | Meaning |
| --- | --- | --- |
| `worker_threads` | 2 | Threads of the API's own runtime; consensus, P2P and mining control keep theirs |
| `blocking_threads` | 32 | Storage reads and the address index on that runtime |
| `per_ip_private_submissions_per_second` | 4 | Private POSTs per direct peer when per-IP limits are on. A reverse proxy shares one budget. Burst is twice the rate, capped by the HTTP limits. |
| `per_ip_requests_per_second`, `per_ip_request_burst` | 1000, 2000 | Per-address limit, 0 is off |
| `per_ip_stream_slots` | 32 | Sockets per address, 0 is off |
| `max_connections`, `per_ip_connections` | 2048, 256 | Open connections in total and per address |

For public access, configure client quotas at the gateway. The node also
applies per-address limits and closes connections that take more than
10 seconds to send a request head.

At most 32 requests that carry a body run at once, 4 from one address; a body must arrive within 30
seconds. A peer on loopback, such as tenrai-api or a pool on the same host, counts toward the 32
only, and the mining control listener has 32 of its own. A gateway on another host is one address.

## Browser access

Set `browser_origins` to permit specific web origins on the API and
WebSockets. The default is an empty list. Requests from other origins
receive 403, and requests without an `Origin` use normal handling.
Repeat `--browser-origin` to replace the configured list. The mining
listener denies browser origins.

## API landing page

The API serves routes, examples and current limits at `/`. Set
`"api_landing_page": false` or use `--no-api-landing-page` to disable the page
and its assets.

## Address index

The node keeps an index of unspent outputs and history by address. Wallets,
explorers and address notifications read it. It is on by default. Set
`"address_index": false` or use `--no-address-index` to run without it, for
example on a validator that serves no wallets. Then every address route and
address subscription answers 503 with "the address index is turned off on this
node". The node never answers from an index an earlier run left behind. When
you turn the index on again, the node continues it from where it stopped, or
builds it again at the head when the states it needs are gone.

## Public P2P settings

```json
{
  "public_p2p": {
    "listen_addrs": ["0.0.0.0:28700"],
    "bootstrap_peers": ["198.51.100.7", "node.example.org:28700"],
    "sync_peer": null,
    "relay_peers": [],
    "enable_upnp": true,
    "allow_private_discovery": false
  }
}
```

| Field | Written as | Meaning |
| --- | --- | --- |
| `listen_addrs` | IP, `IP:PORT` or a multiaddr | An IP listens on QUIC and TCP on the network's P2P port unless one is given; a validator listens on QUIC only and refuses a TCP multiaddr. Missing means `0.0.0.0` |
| `bootstrap_peers` | host, `HOST:PORT`, a multiaddr or `IDENTITY@MULTIADDR` | Peers to connect to. Mainnet adds its built-in peers |
| `sync_peer` | like one bootstrap peer | Tried first for dialing and sync; the other peers stay available |
| `relay_peers` | `IDENTITY@MULTIADDR` | Relays for nodes behind NAT |

A peer named by address is bound to the ML-DSA identity it proves at first contact.
Automatic snapshot recovery can use an authenticated seed. With
`IDENTITY@MULTIADDR`, the address ends in `/p2p/<peer id>` and the node also checks
the configured ML-DSA identity. The explicit `--peer-snapshot-bootstrap` option
requires a peer in this form. The `bootstrap` role raises connection capacity and
allows startup with no configured peers. Use it for a standalone development validator.
On mainnet, the same role serves a bounded peer directory on UDP 28760.
Mainnet nodes find it at the built-in seed names and authenticate each peer
they connect to. Open the port on public seeds.

Bootstrap, sync, and relay entries are connectivity hints, never consensus authorities. UPnP is
optional and maps only a locally supported IGD. Private discovery is restricted to an explicitly
isolated LAN configuration.

## Moving and readdressing a node

An ordinary node may move to another host or receive a new IP address. The address is not part of
its chain state. Stop the old instance before starting a copy. To preserve its public P2P and API
identity, transfer these private files with their ownership and permissions intact:

```
<data-dir>/network/host.key
<data-dir>/network/mldsa65.seed
```

Starting without them creates a new node identity. That is valid for an ordinary node, but peers,
wallets, and identity-pinned configuration must then learn the new identity. Do not run two copies
of either identity at once.

A bootstrap node is an ordinary node with more connection capacity. Its configured
`bootstrap_peers`, `sync_peer`, and `relay_peers` are local connectivity settings, not genesis or
consensus data. Mainnet defaults compiled into a release are likewise bootstrap hints, not chain
rules. Keep a seed's identity when changing its host or IP so identity-pinned peers continue to
recognize it; update its DNS record or the published bootstrap configuration when its address
changes. The chain continues from the authenticated peer book when every seed is unavailable.

### Validator handoff

A validator move is a handoff, never a live clone. Stop the source cleanly and confirm that its
process is no longer running before the replacement can sign. Never run two machines with the same consensus key,
heartbeat fee key, or validator-overlay identity. A validator move keeps its encrypted consensus
key and password, any configured heartbeat fee key and password, and these overlay identity files:

```
<data-dir>/network/validator-overlay/host.key
<data-dir>/network/validator-overlay/mldsa65.seed
```

The local signer-safety journal belongs with the validator data directory. Do not copy a live
RocksDB directory. Move it only after a clean stop by using a crash-consistent volume or backup
procedure; starting the consensus key against a fresh data directory is not an approved hot
migration procedure.

The overlay publishes fresh, ML-DSA-authenticated reachable addresses under the registered overlay
identity. A routine IP change therefore does not require an on-chain transaction: retain the
overlay identity, bring the replacement online, and keep another committee member or relay
reachable during the handoff. A stable DNS route is the simplest way to change an underlying IP.
Do not move an entire committee simultaneously.

Use `validator-endpoint` to change the registered static endpoint after
genesis. The change takes effect after its activation delay and uses the
existing consensus key. Live IP updates use the overlay identity described
above.

## API, mining and metrics

Keep the HTTP RPC listener separate from the P2P listener. A public RPC
deployment needs dedicated TLS, authentication, origin, rate-limit, timeout,
and logging policy.

`mining_bind` is a separate loopback-only listener for templates, candidates,
and the miner cut stream. Local miners and the Stratum bridge use it instead of
the public RPC listener.

To follow work blocks through a node, stream its block trace from the same
listener, for example
`curl -sN 'http://127.0.0.1:28702/v1/trace/blocks?seconds=900' > blocks.txt`.
Each line is `<unix millis> <block> <stage> <detail>`, with the first 24 hex
digits of the block ID. The stages are `submitted` (a miner or pool handed the
block to this node, with the answer), `announced` and `queued` (a peer offered
it), `deferred` (the admission queue was full; it is fetched again later),
`admitted` (accepted, or the reason it was not), `relayed`, `held_by` (a
committee member reported holding it), `skipped` and `named` (a local
availability proposal left it out, with the reason, or named it), `certified`,
`registered`, `executed` and `dropped` (it left the pool unregistered, with the
reason). Lines with the block `-` report the trace itself, such as lines that
did not fit the backlog. Tracing runs only while one client streams, for at most
two hours, and costs nothing otherwise; a second client gets 409.

Mining requires synchronization within two cuts of the reported peer height.
The node corroborates that height with two authenticated peers when available.
A node that was synchronized within the last 30 seconds can still serve work
while at most 20 cuts behind. Otherwise template requests return 503 and clients
retry. Use `"mine_when_not_synced": true` or `--mine-when-not-synced` for a
new chain or a standalone development node.

Enable the optional Prometheus listener with `metrics_bind` or
`--metrics-bind`. It serves unauthenticated requests to `/metrics`. Bind it
to loopback or restrict access to the Prometheus host with a firewall. See
the [node metrics](../../bins/tenraid/README.md#metrics) for the series and
scrape behavior.

On Linux with glibc, the node checks its anonymous RSS once a minute. When it
has grown by more than `heap_trim_above_mib` past the highest RSS of an
earlier decision, or every 30 minutes, the node reads the allocator accounting
and calls `malloc_trim` if the resident free heap exceeds the threshold. Both
calls lock every glibc arena while they walk the free memory, which can take
seconds on a large heap, so they run only then. When the node allocates most
of the trimmed memory again before the next periodic look, that look waits
twice as long, up to 4 hours. Growth past the peak brings it back to 30
minutes, so the RSS never passes that peak by more than the threshold without
a decision. `heap_trim_above_mib` defaults to 1024 when missing or `null`. Set
it to `0` to disable trimming or to at least 64 to set a custom threshold.
`tenrai_node_heap_trims_total` and `tenrai_node_heap_trim_seconds_total`
record trim activity and duration, `tenrai_node_heap_look_interval_seconds`
the current wait between periodic looks.

At startup the node caps glibc arenas at twice the available CPU count,
with a minimum of 8 and a maximum of 64.

## Storage roles

| Role | Retention |
| --- | --- |
| `full` | One day of canonical bodies and seven days of compact query history by default |
| `archive` | All canonical history and permanent history indexes from the store's starting point |
| `pruned` | Canonical bodies and query history for one to 999 days, two by default |

Every storage role fully validates incoming transactions, signatures and blocks.
The roles retain authenticated state, private note recovery rows and certified
bridges. A node can bootstrap from a verified snapshot and replay the certified
tail when its peers have already pruned the intervening history.

Recovery requirements and active transfers can keep data beyond the requested
horizons. Compact transaction facts carry no original signatures and cannot be
used for block replay. Read `/v1/storage` for the actual history floors and
archive coverage. A storage mode change applies to future retention. Backfill
missing history separately from a verified source. A validator and its automatic
heartbeat can run in any storage mode.

See the [history serving specification](../../protocol/traidag-history-serving-v1.md)
for range validation and snapshot recovery.

## Disk pressure

`storage.disk_pressure` is a local guard. At soft pressure it rejects new
transactions and work and pauses the derived address index. At hard pressure
the node also stops writing cuts until space is free again. At both levels it
keeps serving its history to peers, since that only reads.

```json
{
  "storage": {
    "disk_pressure": {
      "mode": "enforce",
      "hard_free_bytes": 1073741824,
      "soft_free_bytes": 2684354560,
      "recovery_free_bytes": 5368709120,
      "poll_seconds": 10
    }
  }
}
```

Use thresholds measured for the deployment volume, including RocksDB write
amplification and operating-system reserve. They must satisfy `hard < soft <
recovery`; the poll interval is 1 to 300 seconds. `observe` records the local
state without rejecting work.

## Memory caches

Every cut reads the paths of the outputs it spends and creates through the state
tries. What memory does not hold comes from the disk, one random read after the
other, and on a slow disk those reads decide how long a cut takes. The optional
`storage.cache` object sets how much memory the node gives them:

```json
{
  "storage": {
    "cache": {
      "block_cache_mib": 1536,
      "decoded_state_cache_mib": 1280,
      "shallow_trie_cache_mib": 2816,
      "shallow_trie_depth": 20,
      "shallow_trie_preload": true
    }
  }
}
```

| Setting | Range | Holds |
| --- | --- | --- |
| `block_cache_mib` | 16 to 262144 | RocksDB table blocks: keys, indexes and filters of every column family |
| `decoded_state_cache_mib` | 16 to 262144 | Decoded trie nodes below the shallow levels, the ones cuts and checks read last |
| `shallow_trie_cache_mib` | 0 to 262144 | Decoded trie nodes of the upper levels, which every cut walks through |
| `shallow_trie_depth` | 0 to 30 | The deepest trie level the shallow cache keeps |
| `shallow_trie_preload` | `true` or `false` | Read the upper levels into memory right after the start |

Each value is optional. What is not set follows the memory that is free when the
node starts. Up to 8 GiB free the node keeps 512 MiB of block cache, 64 MiB of
decoded state cache and 384 MiB of shallow cache at depth 18, about 1 GiB in
all. Of the memory free above 8 GiB, a third goes to the caches, at most 7 GiB
more: half to the shallow cache, a quarter each to the other two. A shallow
cache set without a depth reaches one level deeper for each doubling over
384 MiB, down to level 22 at most. Each level holds about twice the nodes of the
one above it.

The node refuses to start when a size is outside its range or not a whole number
of MiB, or when the sizes set in the file take more than 80 % of the memory free
at the start. Leave the remaining memory to the node's other work, the
operating system's file cache and the other programs on the machine, and do not
size the caches into swap. A new value takes effect at the next start.

The shallow cache only works when it holds every node down to its depth. A full
shallow cache starts over and reads its nodes again, which
`tenrai_node_shallow_trie_cache_resets_total` counts; give it more room or a
smaller depth when that counter grows. The preload walks the state tries down to
the shallow depth in the background after a start, gives way to the cuts and
stops on shutdown. It reads one node for each branch it keeps, which takes
minutes on a slow disk; `false` leaves the levels to the cuts, which read them
over hours. The [node metrics](../../bins/tenraid/README.md#metrics) show the
hit rate of the decoded state cache and its fill.

## Direct IO

RocksDB flushes memtables and compacts tables in the background, hundreds of
megabytes at a time. Through the operating system's file cache these writes
push out what the node reads and leave large amounts of dirty pages, whose
writeback then delays the node's own synced writes: cut installs, signer state
and the write-ahead log. Written past the cache (direct IO), each flush and
compaction reaches the disk in its own steps under the node's write rate limit,
and the cache keeps serving reads. Reads always use the cache.

```json
{
  "storage": {
    "direct_io": "auto"
  }
}
```

| Value | Flushes and compactions |
| --- | --- |
| `auto` (default) | Past the cache on Linux when the file system takes it; through the cache on Windows and macOS |
| `on` | Past the cache wherever the file system takes it |
| `off` | Through the cache |

`--direct-io auto|on|off` overrides the file. The node probes direct writes on
the active database's file system and logs the result. A file system
that refuses it, such as tmpfs or an older ZFS, makes the node fall back to the
cache: with `auto` it says so at info level, with `on` as a warning. The setting
changes neither what the node writes nor when its writes are durable; it takes
effect at the next start.

## Disks for validators

Validators use durable writes for cuts and signer state. Use SSD storage
with power-loss protection and keep free space available for compaction and
snapshot work.

## TenQ dataset

Public networks require `tenq.full_dataset` or `"light": true`. With the dataset
the node builds the current deterministic 2 GiB epoch dataset before it accepts
work, then prefetches the next epoch. `build_threads` is a local CPU limit;
`prefetch_heights` controls how many finalized cuts before an epoch boundary the
next dataset is built. Neither value changes consensus.

`"tenq": { "light": true }` (or `--tenq-light`) checks every block from the
256 MiB cache instead. It saves the 2 GiB dataset but each check costs many
times more CPU, so a node with few threads may fall behind the network.
Validators on public networks cannot use it.
