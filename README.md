# Tenrai

This workspace contains the Tenrai node, CLI wallet, miner and Stratum bridge.
TRAIDAG produces blocks in parallel with TenQ proof of work and finalizes them
with a stake quorum.
TSP-2 provides confidential TRAI transfers.

## Mainnet node requirements

| Resource | Minimum | Recommended |
| --- | --- | --- |
| CPU | 3 cores | 6 cores |
| RAM | 8 GB | 12 to 16 GB |
| Internet connection | 50 Mbit/s | 100 Mbit/s |
| Storage | Fast SSD | NVMe SSD |

### Disk space

Use these estimates to size the SSD for sustained full load on mainnet.

| Node configuration | SSD space at full load |
| --- | --- |
| Pruned node with 1 day of history | Up to 256 GB |
| Pruned node with 2 days of history | 512 GB |
| Full node | 512 GB |

See the [node setup guide](https://docs.tenrai-technologies.org/run/node/#requirements) for platform support, peer ports and configuration.

## Build

```sh
cargo build --workspace --release --locked
```

Rustup uses `rust-toolchain.toml`. Install a C and C++ compiler and libclang.

| Platform | Build dependencies |
| --- | --- |
| Debian or Ubuntu | `sudo apt install build-essential clang libclang-dev` |
| Fedora | `sudo dnf install gcc gcc-c++ clang clang-devel` |
| macOS | `xcode-select --install` |
| Windows | Visual Studio Build Tools with C++ and LLVM. Set `LIBCLANG_PATH` to the LLVM `bin` directory if bindgen cannot find it. |

The binaries are in `target/release/` by default, with a `.exe` suffix on
Windows. The miner loads CUDA and OpenCL at runtime. The TSP-2 proving crates
use their own pinned nightly toolchains.

## Docker

Run a mainnet node from the repository root. Compose defaults to `full` storage.

```sh
docker compose up --build -d
docker compose logs -f tenraid
```

Compose configuration is documented for the
[node](bins/tenraid/README.md#docker), [validator](bins/tenraid/README.md#docker-validator),
[Stratum bridge](bins/stratum-bridge/README.md#docker) and
[wallet daemon](bins/wallet/README.md#docker-daemon).

## Development node

Start a local development node with its development validator.

```sh
cargo run --locked -p tenraid -- run --network development --data-dir ./.tenrai --dev-validator --p2p-role bootstrap --listen 127.0.0.1 --mine-when-not-synced
```

In another terminal, create a development wallet and get its receive address.

```sh
cargo run --locked -p tenrai-wallet-cli -- --network development init
cargo run --locked -p tenrai-wallet-cli -- --network development address
```

Start the CPU miner with that address.

```sh
cargo run --locked -p tenrai-miner -- --cpu-only -a '<development-address>'
```

Use a dedicated node data directory for each network.

## Documentation

| Component | Guide |
| --- | --- |
| `tenraid` | [Node commands and configuration](bins/tenraid/README.md), [Linux installation](docs/operations/linux-servers.md), [networking and client events](docs/operations/networking-readiness.md) |
| `tenrai-wallet` | [Wallet and daemon](bins/wallet/README.md) |
| `tenrai-miner` | [Mining and devices](bins/miner/README.md) |
| `tenrai-stratum-bridge` | [Bridge configuration](bins/stratum-bridge/README.md) |
| Protocol | [Specifications](protocol/), [capacity](protocol/traidag-capacity-v1.md), [upgrades](protocol/traidag-upgrades-v1.md) |
| TSP-2 | [Private payments](protocol/tsp2-zk-v1.md), [Q1 construction](docs/tsp2/zk-protocol-spec.md), [parameters](docs/tsp2/security-parameters.md) |
| Release | [Signing](docs/runbooks/release-signing.md), [qualification suites](docs/runbooks/mainnet-production-ci.md) |

See [network manifests](config/) and [consensus parameters](crates/primitives/src/params/).

## Checks

```sh
cargo fmt -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p tenrai-primitives -p tenrai-wire --lib
```

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

[Website](https://tenrai-technologies.org/) · [Docs](https://docs.tenrai-technologies.org/) · [Discord](https://discord.tenrai-technologies.org/)
