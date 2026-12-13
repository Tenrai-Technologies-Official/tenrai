# Linux mainnet servers

Build `tenraid` from the release commit and run it under systemd.

## Requirements

64-bit Linux (x86_64 or ARM64) with glibc, systemd and Python 3.9 or newer, plus these packages:

| System | Packages |
| --- | --- |
| Debian, Ubuntu | `sudo apt install build-essential clang libclang-dev git python3` |
| Fedora | `sudo dnf install gcc gcc-c++ clang clang-devel git python3` |

RocksDB needs C++ and libclang. AWS-LC, SQLite, zstd and lz4 need a C compiler.
Install Rust with [rustup](https://rustup.rs). `rust-toolchain.toml` and `Cargo.lock`
pin the toolchain and Rust dependencies.

## Build

Set `REPOSITORY` to the Git clone URL and `COMMIT` to the full release commit ID.
Build as an ordinary user.

```sh
git clone "$REPOSITORY" tenrai && cd tenrai
git checkout "$COMMIT"
AWS_LC_SYS_USE_SYSTEM=0 cargo build --release --locked -p tenraid --bin tenraid
```

`AWS_LC_SYS_USE_SYSTEM=0` builds AWS-LC from the locked dependency. Rebuild after
changing commits so the binary is newer than its sources.

## Install

Choose the command for the node's storage or validator role.

```sh
sudo scripts/linux/install-node.sh --commit "$COMMIT" --role full
sudo scripts/linux/install-node.sh --commit "$COMMIT" --role pruned
sudo scripts/linux/install-node.sh --commit "$COMMIT" --role validator --node-json "$VALIDATOR_CONFIG"
```

The installer checks the checkout, binary version, build freshness and the
pinned chain and genesis IDs. Stop the service before replacing a binary.
Set `storage.disk_pressure.mode` to `enforce` and use the thresholds in
[`node.example.json`](../../config/node.example.json) as a starting point.
Validators require `tenq.full_dataset` and keys readable only by the service account.
Non-voting nodes can use `tenq.light` in place of the dataset.

| Path | Purpose |
| --- | --- |
| `/opt/tenrai/bin/tenraid` | Node binary. The installer keeps the previous binary as `tenraid.previous`. |
| `/opt/tenrai/tenraid.sha256`, `/opt/tenrai/identity.txt` | Binary hash and chain identity for the startup checks |
| `/opt/tenrai/install-history.txt` | Commit, role, binary and configuration hashes, chain ID and genesis ID per installation |
| `/var/lib/tenrai/mainnet` | Data and `node.json` owned by the service account |
| `/etc/systemd/system/tenraid.service` | Systemd unit |

A new full or pruned node gets a `node.json` with P2P port 28700, the chosen
storage mode and the TenQ dataset. Set `--p2p-role bootstrap` for a seed and
`--tenq-threads N` to set the build thread count from 1 to 64. The default is at most eight.
The installer keeps existing settings and leaves service startup to the operator.

## Validators

Put the validator's key and password files in its provisioning directory,
for example `/srv/tenrai/`. Copy the overlay identity to
`/var/lib/tenrai/mainnet/network/validator-overlay/`.

Pass the validator's configuration file with `--node-json`. The installer
sets permissions so only the `tenrai` account can read the keys.

A genesis validator signs only with a local signer journal. Its server prepares that journal once, before the first
finalized cut, with `--prepare-genesis-signer`. Never prepare it on two machines, and never run two copies of a
validator key.

## Start and operation

```sh
sudo systemctl enable --now tenraid
journalctl -u tenraid -f
```

Open 28700 TCP and UDP for P2P. Validators use UDP on 28700 for P2P and 28704
for the validator overlay.
Open 28760 UDP on mainnet seeds running with the bootstrap role. This port
answers short peer-address queries even when the regular P2P slots are full.
Publish the same UDP port when running a seed in a container.

Before startup the service checks the binary's SHA-256 and both pinned
mainnet identifiers.

Systemd sends SIGINT for a clean shutdown. It restarts the service after a
failure or recovery exit 75 with a ten-second delay. After five starts in ten
minutes, check the service logs before running `systemctl reset-failed tenraid`
and `systemctl start tenraid`.

A full or pruned node can start from a verified peer snapshot. A peer expires
the download after five minutes without progress. Configure several independent
`bootstrap_peers` so the node can retry with another provider. [Node configuration](node-configuration.md)

To update a server:

1. Check out the new release commit.
2. Build again.
3. Run `systemctl stop tenraid`.
4. Run the installer.
5. Start the service.
