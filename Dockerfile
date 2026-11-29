# syntax=docker/dockerfile:1
FROM rust:1.98.1-slim-bookworm AS source

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential clang libclang-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN cargo --version
COPY bins/ bins/
COPY crates/ crates/
COPY vendor/ vendor/
COPY config/ config/

FROM source AS build-node
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    AWS_LC_SYS_USE_SYSTEM=0 cargo build --locked --release -p tenraid --bin tenraid \
    && install -Dm755 target/release/tenraid /out/tenraid

FROM source AS build-stratum
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    AWS_LC_SYS_USE_SYSTEM=0 cargo build --locked --release -p tenrai-stratum-bridge --bin tenrai-stratum-bridge \
    && install -Dm755 target/release/tenrai-stratum-bridge /out/tenrai-stratum-bridge

FROM source AS build-wallet
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    AWS_LC_SYS_USE_SYSTEM=0 cargo build --locked --release -p tenrai-wallet-cli --bin tenrai-wallet \
    && install -Dm755 target/release/tenrai-wallet /out/tenrai-wallet

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libstdc++6 tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 tenrai \
    && useradd --uid 10001 --gid tenrai --home-dir /var/lib/tenrai --no-create-home tenrai \
    && install -d -m 0700 -o tenrai -g tenrai /var/lib/tenrai

COPY LICENSE NOTICE /usr/share/doc/tenrai/

USER tenrai
WORKDIR /var/lib/tenrai
STOPSIGNAL SIGINT

FROM runtime AS stratum-bridge
COPY --from=build-stratum /out/tenrai-stratum-bridge /usr/local/bin/tenrai-stratum-bridge
EXPOSE 28721/tcp 28722/tcp
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/tenrai-stratum-bridge"]
CMD ["--no-color"]

FROM runtime AS wallet-daemon
COPY --from=build-wallet /out/tenrai-wallet /usr/local/bin/tenrai-wallet
VOLUME ["/var/lib/tenrai"]
EXPOSE 28703/tcp
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/tenrai-wallet"]
CMD ["daemon"]

FROM runtime AS tenraid
COPY --from=build-node /out/tenraid /usr/local/bin/tenraid
COPY --chmod=0755 scripts/tenraid-recovery-supervisor.sh /usr/local/bin/tenraid-recovery-supervisor
VOLUME ["/var/lib/tenrai"]
EXPOSE 28700/tcp 28700/udp 28760/udp
# Treat the supervisor's SIGINT exit as a normal container stop.
ENTRYPOINT ["/usr/bin/tini", "-g", "-e", "130", "--", "/usr/local/bin/tenraid-recovery-supervisor", "/usr/local/bin/tenraid"]
CMD ["--no-color", "run", "--network", "mainnet", "--data-dir", "/var/lib/tenrai/mainnet", "--storage-mode", "full", "--tenq-threads", "4"]
