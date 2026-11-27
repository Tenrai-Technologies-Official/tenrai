#!/usr/bin/env bash
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BIN="$REPO/target/release/tenraid"
DEST=/opt/tenrai
DATA=/var/lib/tenrai/mainnet
KEYS=/srv/tenrai
ACCOUNT=tenrai
COMMIT="" ROLE="" NODE_JSON="" P2P_ROLE="" THREADS="" PREPARE=no
usage() {
  cat <<'USAGE'
Usage: sudo scripts/linux/install-node.sh --commit SHA --role full|pruned|validator
       [--node-json FILE] [--p2p-role standard|bootstrap] [--tenq-threads N]
       [--prepare-genesis-signer]

Installs the mainnet systemd service. Start it with systemctl after installation.
USAGE
}
while [ $# -gt 0 ]; do
  case $1 in
    -h | --help) usage; exit 0 ;;
    --commit) COMMIT=${2:?}; shift 2 ;;
    --role) ROLE=${2:?}; shift 2 ;;
    --node-json) NODE_JSON=${2:?}; shift 2 ;;
    --p2p-role) P2P_ROLE=${2:?}; shift 2 ;;
    --tenq-threads) THREADS=${2:?}; shift 2 ;;
    --prepare-genesis-signer) PREPARE=yes; shift ;;
    *) usage >&2; exit 64 ;;
  esac
done
case $ROLE in full | pruned | validator) ;; *) usage >&2; exit 64 ;; esac
[ -n "$COMMIT" ] || { usage >&2; exit 64; }

refuse() { printf 'install-node.sh: FAIL %s\n' "$*" >&2; exit 1; }
say() { printf 'install-node.sh: %s\n' "$*"; }
check() { python3 -I "$HERE/node_check.py" "$@"; }
[ "$(uname -s)" = Linux ] || refuse "installs on Linux only"
[ "$(id -u)" -eq 0 ] || refuse "run it with sudo: it creates the account $ACCOUNT, $DEST and $DATA"
[ -d /run/systemd/system ] || refuse "systemd is not running here"
for tool in python3 runuser sha256sum; do command -v "$tool" > /dev/null || refuse "$tool is missing"; done
[ -z "$NODE_JSON" ] || [ -z "$P2P_ROLE$THREADS" ] || refuse "with --node-json set the P2P role and TenQ threads in that file"

git=(git -c safe.directory="$REPO" -C "$REPO")
head=$("${git[@]}" rev-parse HEAD)
[ "$head" = "$COMMIT" ] || refuse "the checkout is $head, the release is $COMMIT"
[ -z "$("${git[@]}" status --porcelain --untracked-files=no)" ] || refuse "the checkout has local changes"
check fresh "$BIN" || refuse "build tenraid from this checkout first: cargo build --release --locked -p tenraid --bin tenraid"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$REPO/Cargo.toml")
[ "$("$BIN" --version)" = "tenraid $version" ] || refuse "$BIN is not tenraid $version"
genesis=$("$BIN" --no-color genesis --network mainnet) || refuse "tenraid genesis failed"
value() { sed -n "s/^$1=//p" <<< "$genesis"; }
[ "$(value network)" = mainnet ] || refuse "tenraid does not compute the mainnet identity"
[ "$(value chain_id)" = "$(cat "$REPO/config/mainnet.chain-id")" ] || refuse "the chain ID differs from config/mainnet.chain-id"
[ "$(value genesis_id)" = "$(cat "$REPO/config/mainnet.genesis-id")" ] || refuse "the genesis ID differs from config/mainnet.genesis-id"
! systemctl is-active --quiet tenraid || refuse "tenraid is running; stop it first with systemctl stop tenraid"

install -d -m 0755 "$DEST" "$DEST/bin"
[ ! -f "$DEST/bin/tenraid" ] || cp -p "$DEST/bin/tenraid" "$DEST/bin/tenraid.previous"
install -m 0555 "$BIN" "$DEST/bin/tenraid"
sha256sum "$DEST/bin/tenraid" > "$DEST/tenraid.sha256"
printf '%s\n' "$genesis" > "$DEST/identity.txt"
chmod 0444 "$DEST/tenraid.sha256" "$DEST/identity.txt"

id -u "$ACCOUNT" > /dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/tenrai --no-create-home \
  --shell "$(command -v nologin || echo /usr/sbin/nologin)" "$ACCOUNT"
install -d -m 0755 -o root -g root /var/lib/tenrai
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$DATA"
for path in "$DATA/network" "$DATA/network/validator-overlay"; do
  [ ! -d "$path" ] || { chown "$ACCOUNT:$ACCOUNT" "$path"; chmod 0700 "$path"; }
done
for path in "$DATA"/network/validator-overlay/* "$DATA/node.json"; do
  [ ! -f "$path" ] || { chown "$ACCOUNT:$ACCOUNT" "$path"; chmod 0600 "$path"; }
done
foreign=$(find "$DATA" ! -user "$ACCOUNT" -print -quit)
[ -z "$foreign" ] || refuse "$foreign belongs to another user; give $DATA to $ACCOUNT"

settings="$DATA/node.json"
if [ -n "$NODE_JSON" ]; then
  [ ! -e "$settings" ] || cmp -s "$NODE_JSON" "$settings" || refuse "$settings exists and differs; move it away first"
  install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$NODE_JSON" "$settings"
elif [ ! -e "$settings" ]; then
  [ "$ROLE" != validator ] || refuse "a validator needs --node-json, its node.json with the key files"
  threads=${THREADS:-$(nproc)}
  [ -n "$THREADS" ] || [ "$threads" -le 8 ] || threads=8
  check settings "$ROLE" "${P2P_ROLE:-standard}" "$threads" > "$DEST/node.json.new"
  install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$DEST/node.json.new" "$settings"
  rm -f "$DEST/node.json.new"
else
  [ -z "$P2P_ROLE$THREADS" ] || refuse "$settings exists; change the P2P role or the TenQ threads there"
fi

if [ "$ROLE" = validator ]; then
  keys=$(python3 -I -c 'import json, sys
v = json.load(open(sys.argv[1], encoding="utf-8")).get("validator") or {}
h = v.get("heartbeat") or {}
print("\n".join(p for p in (v.get("consensus_key_file"), v.get("password_file"), h.get("fee_key_file"),
                            h.get("fee_key_password_file")) if p))' "$settings")
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    case $file in "$KEYS"/* | "$DATA"/*) ;; *) refuse "$file lies outside $KEYS and $DATA" ;; esac
    [ -f "$file" ] || refuse "$file is missing"
    case $file in "$KEYS"/*) install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$KEYS" ;; esac
    chown "$ACCOUNT:$ACCOUNT" "$file"
    chmod 0600 "$file"
  done <<< "$keys"
fi
key=$(check config "$settings" "$ROLE" "$DATA" "$REPO/config/mainnet.traidag.json" "$(id -u "$ACCOUNT")") \
  || refuse "$settings does not fit a $ROLE node"
[ "$PREPARE" = no ] || [ -n "$key" ] || refuse "--prepare-genesis-signer is only for a validator of the mainnet genesis"

install -m 0644 "$HERE/tenraid.service" /etc/systemd/system/tenraid.service
systemctl daemon-reload
printf '%s commit=%s role=%s tenraid_sha256=%s chain_id=%s genesis_id=%s node_json_sha256=%s\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$COMMIT" "$ROLE" "$(cut -d' ' -f1 "$DEST/tenraid.sha256")" \
  "$(value chain_id)" "$(value genesis_id)" "$(sha256sum "$settings" | cut -d' ' -f1)" >> "$DEST/install-history.txt"
say "installed tenraid $version of commit $COMMIT as a $ROLE node; record in $DEST/install-history.txt"

if [ "$PREPARE" = yes ]; then
  runuser -u "$ACCOUNT" -- "$DEST/bin/tenraid" --no-color prepare-genesis-validator-signer --network mainnet \
    --data-dir "$DATA" --consensus-public-key "$key" --confirm
elif [ -n "$key" ]; then
  say "genesis validator: before the launch run this once more with --prepare-genesis-signer, on this server only"
fi
say "start the installed service with systemctl enable --now tenraid"
