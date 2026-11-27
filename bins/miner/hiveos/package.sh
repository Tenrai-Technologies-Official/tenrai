#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../.." && pwd)
. "$here/h-manifest.conf"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
package="$stage/$CUSTOM_NAME"
mkdir -p "$package"
cp "$root/target/release/tenrai-miner" "$here"/h-*.sh "$here/h-manifest.conf" "$package/"
cuda=${CUDA_PATH:-/usr/local/cuda}
cp -P "$cuda"/lib64/libnvrtc.so* "$cuda"/lib64/libnvrtc-builtins.so* "$package/" 2>/dev/null || true
chmod +x "$package"/tenrai-miner "$package"/h-*.sh
tar -C "$stage" -czf "$root/target/$CUSTOM_NAME-$CUSTOM_VERSION.tar.gz" "$CUSTOM_NAME"
echo "$root/target/$CUSTOM_NAME-$CUSTOM_VERSION.tar.gz"
