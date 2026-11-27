# Tenrai TenQ WASM

`tenrai-tenq-wasm` lets a web page mine through the stratum bridge or the reference pool. It checks
the stratum work as `tenrai-miner` does, searches nonces on the CPU and gives the WebGPU backend in
`web/` its tables.

## Build

```
pwsh scripts/package-wasm.ps1 -Package tenq -Revision '<reviewed-git-revision>'
```

PowerShell 7 (`pwsh`) runs the script on Linux, macOS and Windows. The package lands in
`crates/tenq-wasm/pkg/`: the module for any page, the threads build `tenrai_tenq_wasm_threads.*`
whose workers share one memory, `tenq-webgpu.js`, `tenq-shader.js` and a `release.json` holding the
SHA-256 of every file. The threads build rebuilds std with atomics from the toolchain's `rust-src`.

See the [WASM build guide](../wasm/README.md#build) for tool versions, cache
settings and offline verification.

## Servers

Stratum V1 (`tenrai-mining-v1`) over WebSocket, one JSON-RPC line per text message. Off unless
started with:

| Server | Options |
| --- | --- |
| `tenrai-stratum-bridge` | `--listen-ws <addr>`, `--ws-origin <origin>` |
| `tenrai-reference-pool` | `--pplns-listen-ws <addr>`, `--solo-listen-ws <addr>`, `--ws-origin <origin>` |

## Bindings

| Call | Use |
| --- | --- |
| `new Miner(address, allowPool)` | Checks the login address; `allowPool` accepts work paying the pool address from the subscribe result |
| `subscribed(result)`, `notify(params)` | The `mining.subscribe` result and `mining.notify` params as JSON; `notify` returns `true` when the epoch's tables are new |
| `search(unit, counter, count)` | First share among `count` counters (at most 1,048,576), or `undefined`; one `unit` per thread or GPU |
| `check(unit, counter)` | The share of a counter another backend found, or `undefined` |
| `setFull(full)`, `full` | Full (the default) hashes from the dataset once it is built, light from the cache; `full` tells which is in use |
| `buildDataset()`, `datasetProgress` | Builds one part of a large dataset, `false` when none is left; workers of a threads build share the parts |
| `setPrefetch(on)`, `aheadDue`, `prepareAhead()` | `aheadDue` names the next epoch once it starts within 1,024 cuts; each `prepareAhead()` does one step, the cache and then in full mode a dataset part, `false` when done. It throws after the cache where two datasets do not fit, as 2 GiB ones in a page's 4 GiB. On by default |
| `aheadEpoch`, `aheadCache()`, `aheadEpochSeed()`, `aheadTemplates()`, `aheadProgress` | The next epoch's tables, for the WebGPU backend |
| `sharedMemory()` | The threads build's memory; other workers pass it to `initSync({ module, memory })` |
| `nonce(unit, counter)`, `value(unit, counter)` | Hex nonce for `mining.submit`, hex TenQ value |
| `preimage(unit)`, `target()`, `blockTarget()` | The preimage with counter zero and the targets as bytes |
| `jobWords(unit)`, `epochSeed()`, `cache()`, `templates()`, `cshakePrefix()` | What the WebGPU backend uploads and builds its shader with |
| `jobId`, `height`, `epoch`, `shareDifficulty`, `networkDifficulty`, `poolAddress`, `profile`, `rounds`, `nodeReads`, `datasetBytes` | Current work |

A `Share` has `jobId`, `counter`, `nonce`, `value` and `block`; submit `[worker, jobId, nonce]`.

`web/tenq-webgpu.js` exports `TenqGpu` (`open()`, `prepare(miner, progress, { light })`,
`setJob(miner, unit)`, `search(start, attempts)` for at most `maxAttempts` counters, `destroy()`) and
`selfTest(gpu, miner, unit)`. The shader is built for every epoch, since its round templates are
compiled in; full mode builds the dataset on the GPU from the cache. Run `Miner.check` on every GPU
find before submitting it.

| Call | Use |
| --- | --- |
| `prepareAhead(miner, { light })` | One step of the next epoch's tables in spare buffers, between searches: shader and cache first, then a batch of the dataset; `false` when done, throws without room |
| `adoptAhead(miner, progress, { light })` | After `notify` returned `true`: takes them over and frees the old ones; `false` when there are none, then call `prepare` |
| `dropAhead()` | Frees them |

## Refused input

Messages over 16 KiB, another protocol, a pool address without `allowPool`, work paying any other
address, malformed headers and targets, and an epoch that does not belong to the work's height.

The subscribe request is `[agent, tag, powAlgorithmId(), specRevision()]`. The WASM exports these
identity values after initialization. Its subscribe result requires matching `pow_algorithm_id`,
`spec_revision` and a 48-byte hex `chain_id`; jobs must match that chain. Mainnet uses the compiled
chain anchor. Unsupported or incomplete identities are refused before epoch tables are built.
