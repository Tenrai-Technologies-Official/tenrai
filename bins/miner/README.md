# Tenrai Miner

`tenrai-miner` mines TenQ on CPUs and CUDA or OpenCL GPUs. It connects to a
node for solo mining or to a bridge or pool using Stratum V1 or V2.

## Quick start

```
tenrai-miner -a '<address>'
```

The payout address selects the network and default ports.

| What | Default | Change it with |
| --- | --- | --- |
| Endpoint | Local node on the network's mining port | `--node`, or `--stratum` for a bridge or pool |
| Devices | All supported GPUs and two CPU threads | `--threads`, `--cpu-only`, `--gpu-only`, `--devices`, `--backend` |
| Dashboard and statistics | `http://127.0.0.1:28770/` (testnet 28773, development 28776) | `--api-bind`, `--no-dashboard`, `--no-api` |
| Settings | `tenrai-miner.json` next to the program, written on the first start | edit the file; the command line wins |

The miner prompts for a missing payout address in an interactive terminal and
offers to save it in `tenrai-miner.json`. Set the address in the config or
pass `-a` for unattended starts. Run `tenrai-wallet receive` to get an address.

```
tenrai-miner -a '<address>' --stratum stratum+tls://bridge.example:28721 -w rig1
tenrai-miner -a '<address>' --stratum stratum+tls://bridge-a:28721,stratum2+tls://bridge-b:28722 -w rig1
tenrai-miner -a '<address>' --stratum stratum+tls://pool.example:28741 -w rig1 --pool
tenrai-miner -a '<address>' --stratum stratum2+tls://pool.example:28742 -w rig1 --pool
tenrai-miner -a '<address>' --backend cuda --gpu-only
tenrai-miner -a '<address>' --threads all
tenrai-miner --list-devices
tenrai-miner --benchmark
```

Use `--pool` when the operator controls the block payout address. In solo and
bridge modes, the miner requires the work to pay `-a`.

When a V2 pool offers [standby jobs](../../protocol/tenrai-mining-v2.md#standby-jobs),
the miner enables them automatically. It can start the next job as soon as it
finds a block. Older servers continue to send ordinary jobs.

Solo mining starts when the node is synchronized. The miner waits while the
node catches up or is unreachable and retries automatically. For a lone
development node, start the node with `tenraid run --network development --mine-when-not-synced`.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `-a, --mining-address` | asked for | Payout address, also read from `TENRAI_MINING_ADDRESS`. Through a bridge the login is `<address>.<worker>` and every block pays this address; a pool pays it out of its own wallet |
| `-s, --node <HOST[:PORT]>` | `127.0.0.1:28702`, testnet 28707, development 28712 | Node mining-control endpoint for solo mining; a URL works too |
| `--stratum <URL,...>` | | Comma-separated bridge or pool URLs in failover order. Omit the scheme to use `stratum+tls://`. Use `stratum+tcp://` only on loopback. |
| `-w, --worker` | host name | Worker name sent to the bridge: letters, digits, `.`, `_`, `-`, at most 32 |
| `-p, --password` | empty | Bridge password; `d=<difficulty>` or `<password>,d=<difficulty>` asks for a fixed share difficulty |
| `--pool` | off | Mine for a pool: accept work that pays the pool address the server announces; without it only work paying `-a` is mined |
| `--tls-ca <FILE>` | | Extra PEM certificate to trust for `stratum+tls://` and `stratum2+tls://`, e.g. a bridge's self-signed one |
| `--retry-delay <S>` | 5 | Wait after every bridge in the list failed, and before a V2 reconnect |
| `--chain-id <HEX>` | | Refuse a node on another chain |
| `--tag <TEXT>` | `Tenrai Ref v<version>` | Tag shown in the explorer for your blocks, at most 20 characters, empty for none; a bridge may replace it with its pool name |
| `--tenq-mode full\|light` | `full` | On public networks, `full` keeps the 2 GiB dataset in memory. `light` uses a 256 MiB cache and computes dataset nodes on demand, which is slower on CPU and GPU. `full` falls back to light when memory is tight. |
| `--no-tenq-prefetch` | off | Builds the next epoch's dataset only when the epoch starts, and mining pauses for it. By default it is built 1024 cuts ahead when 2 GiB and 512 MiB are free |
| `--cpu-only`, `--gpu-only` | both | Restrict mining to one kind of device |
| `-t, --threads <N\|all>` | 2 | CPU threads. `all` takes every thread but the ones that feed the GPUs: 1, or 2 with more than 3 GPUs |
| `--reserve-threads <N>` | | Mine on every CPU thread but N, which stay free to feed the GPUs; `0` mines on all |
| `--backend auto\|opencl-3.0\|opencl-1.2\|cuda` | `auto` | GPU backend to start with, see [GPUs](#gpus) |
| `--no-fallback` | fallback on | Stay on the chosen backend when it fails |
| `-g, --devices <0,2,...>` | all | GPUs to use, see `--list-devices` |
| `-i, --intensity <N,...>` | tuned | Hashes per GPU launch, one value or one per GPU. Automatic tuning accounts for memory, launch time and the number of blocks a job can accept. The miner reduces a batch the driver cannot allocate. |
| `--gpu-duty-cycle <1-100>` | 100 | Target percentage of time spent running GPU mining batches. Lower values pause between launches. |
| `--cpu-batch <N,...>` | tuned | Hashes per CPU batch, one value or one per thread |
| `--no-autotune` | tuning on | Use the standard target time per GPU launch. Default CPU batches stay at 32 hashes. |
| `--temp-limit <C>` | | Pause a GPU at this temperature, resume 5 degrees below |
| `--api-bind <IP[:PORT]>` | `127.0.0.1:28770`, testnet 28773, development 28776 | The dashboard at `/` and the JSON statistics |
| `--no-dashboard` | dashboard on | Serve the JSON statistics without the dashboard |
| `--no-api` | | Serve neither the dashboard nor the statistics |
| `--metrics-bind <ADDR>` | off | Prometheus metrics at `/metrics` on a listener of their own, see [Metrics](#metrics) |
| `--report-interval <S>` | 30 | Seconds between the device reports in the log |
| `--config <FILE>` | `tenrai-miner.json` next to the program | JSON file with the same options; the default one is created on the first start |
| `--benchmark [development\|mainnet]` | mainnet | Measure the hashrate on a synthetic job |
| `--once` | off | Exit after the first accepted block or share |
| `-d, --debug` | off | Log jobs, shares and difficulty changes |
| `--log-file <FILE>`, `--no-color` | | Also write the log to a file, moved to `<file>.old` at 64 MiB; plain console output |

A config file uses the long option names. Command-line values override single
settings and append to lists.

Set `RUST_LOG` to `warn,tenrai_miner=info,tenrai_mining=info,tenrai_miner::block_candidate=debug`
to trace block finds, Stratum submissions and replies alongside the normal device reports.
GPU finds are logged before CPU verification and submission limits.

```json
{
  "mining-address": "trai1...",
  "stratum": ["stratum+tls://bridge-a:28721", "stratum2+tls://bridge-b:28722"],
  "worker": "rig1",
  "threads": 4,
  "backend": "cuda",
  "no-dashboard": true
}
```

In solo mode the miner requests fresh work after a block find, including for
empty templates. It drops any further solution that repeats a template's
transactions.

## GPUs

| Case | Behaviour |
| --- | --- |
| `auto` | CUDA where NVRTC 12.x is installed, then OpenCL. Otherwise the sub-group kernel where the driver has `cl_khr_subgroup_shuffle` and sub-groups: OpenCL 3.0 with OpenCL C 3.0 and `__opencl_c_subgroups`, or OpenCL 2.0 with OpenCL C 2.x and `cl_khr_subgroups`; otherwise OpenCL 1.2, then CUDA |
| `opencl-3.0` | The sub-group kernel even when the check says no, then OpenCL 1.2, then CUDA |
| `opencl-1.2` | OpenCL 1.2, then CUDA |
| `cuda` | CUDA 12.4, then OpenCL: driver R550+ and NVRTC 12.x (`nvrtc64_120_0.dll`, `libnvrtc.so.12`) from the toolkit or next to the binary |
| NVIDIA | `auto` runs CUDA with NVRTC 12.x, without it OpenCL 1.2: the drivers report OpenCL 3.0 without sub-groups |
| Backend fails: kernel build, sub-group layout, self-test, 3 wrong hashes in a row, driver error | Next backend in the list, unless `--no-fallback` |
| New TenQ epoch | GPU self-test against the CPU |
| Every find | Hashed again on the CPU; a mismatch counts as a hardware error and is not sent |
| No backend left | Card starts over after 30 s, then after up to 5 minutes |
| No hashes for 90 s | Card marked `stalled` |

## Statistics

`GET /v1/stats` returns the worker connection, device rates, share counters
and recent submissions. HiveOS uses the same endpoint. `GET /v1/history`
returns per-minute hashrate and difficulty samples for the dashboard.

## Metrics

Set `--metrics-bind 127.0.0.1:28793` to enable unauthenticated Prometheus
scrapes at `/metrics`.

| Metric | Type | Labels |
| --- | --- | --- |
| `tenrai_miner_info` | gauge, always 1 | `version`, `algorithm`, `tenq_mode`, `mode`, `protocol` (empty off stratum) |
| `tenrai_miner_uptime_seconds` | gauge | |
| `tenrai_miner_hashrate_hashes_per_second` | gauge | `window`: `now`, `1m`, `15m` |
| `tenrai_miner_submissions_total` | counter | `result`: `accepted`, `rejected`, `stale` (shares on stratum, blocks on a node) |
| `tenrai_miner_blocks_total`, `tenrai_miner_hardware_errors_total` | counter | |
| `tenrai_miner_connected`, `tenrai_miner_height`, `tenrai_miner_share_difficulty`, `tenrai_miner_last_find_age_seconds` | gauge | |
| `tenrai_miner_device_hashrate_hashes_per_second` | gauge | `device`, `name`, `kind`, `backend`, `window` |
| `tenrai_miner_device_temperature_celsius`, `tenrai_miner_device_fan_percent`, `tenrai_miner_device_power_watts` | gauge | `device`, `name`, `kind`, `backend`; only with a reading |
| `tenrai_miner_device_submissions_total` | counter | device labels and `result` |
| `tenrai_miner_device_blocks_total`, `tenrai_miner_device_hardware_errors_total` | counter | device labels |
| `tenrai_miner_device_state` | gauge, 1 for the current state | device labels and `state`: `mining`, `waiting`, `paused`, `stalled`, `failed` |

## HiveOS

Build the package on Linux and host the archive where the rig can download it:

```bash
cargo build --release --locked -p tenrai-miner
bash bins/miner/hiveos/package.sh
```

Flight sheet with **Custom** miner:

| Field | Value |
| --- | --- |
| Miner name | `tenrai-miner` |
| Installation URL | URL of `tenrai-miner-<version>.tar.gz` |
| Hash algorithm | `tenq` |
| Wallet and worker template | `%WAL%.%WORKER_NAME%` |
| Pool URL | `stratum+tls://host:port` or `stratum2+tls://host:port`, several separated by spaces, or `http://127.0.0.1:28702` for a node on the rig |
| Pass | bridge password, if any; `d=<difficulty>` for a fixed share difficulty |
| Extra config arguments | any option above, e.g. `--backend cuda --temp-limit 80` |
