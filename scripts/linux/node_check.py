#!/usr/bin/env python3
"""Checks of install-node.sh that need JSON or cargo's dependency file; Python 3.9 or newer, standard library only.

    node_check.py fresh BINARY                       BINARY is newer than every source cargo built it from
    node_check.py config FILE ROLE DATA_DIR MANIFEST UID
                                                     FILE fits the role; prints a genesis validator's consensus key
    node_check.py settings ROLE P2P_ROLE THREADS     prints the node.json of a full or pruned server
"""
import json
import os
import re
import stat
import sys
from pathlib import Path

STORAGE = {"full": ("full",), "pruned": ("pruned",), "validator": ("full", "pruned")}
OVERLAY = ("network/validator-overlay/host.key", "network/validator-overlay/mldsa65.seed")


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def fresh(binary):
    """Cargo's own rule: a binary is current when no source in its dependency file is newer than it."""
    binary = Path(binary)
    depfile = binary.with_name(binary.name + ".d")
    require(binary.is_file() and depfile.is_file(), f"{binary} or {depfile} is missing")
    _, _, deps = depfile.read_text(encoding="utf-8").partition(": ")
    sources = [item.replace("\\ ", " ") for item in re.findall(r"(?:\\ |[^ \n])+", deps)]
    require(bool(sources), f"{depfile} lists no source")
    built = binary.stat().st_mtime
    for source in sources:
        require(os.path.exists(source), f"{source} is gone since the build")
        require(os.stat(source).st_mtime <= built, f"{source} changed after the build")
    return len(sources)


def config(settings, role, data_dir, manifest, owner_uid=None, stat_of=os.stat):
    with open(settings, encoding="utf-8") as handle:
        values = json.load(handle)
    require(isinstance(values, dict), "node.json is not an object")
    mode = (values.get("storage") or {}).get("mode", "full")
    require(mode in STORAGE[role], f"a {role} node needs storage mode {' or '.join(STORAGE[role])}, node.json has {mode}")
    require(not values.get("mine_when_not_synced"), "node.json sets mine_when_not_synced, which no mainnet server may")
    tenq = values.get("tenq") or {}
    require(isinstance(tenq.get("full_dataset"), dict) or (tenq.get("light") is True and role != "validator"),
            "node.json must set tenq.full_dataset, or tenq.light on a node that does not vote: mainnet starts with neither")
    validator = values.get("validator")
    if role != "validator":
        require(validator is None, f"a {role} node has no validator section")
        return None
    require(isinstance(validator, dict), "a validator needs the validator section of its node.json")
    heartbeat = validator.get("heartbeat") or {}
    files = [validator.get("consensus_key_file"), validator.get("password_file")]
    if heartbeat:
        files += [heartbeat.get("fee_key_file"), heartbeat.get("fee_key_password_file")]
    require(all(isinstance(path, str) and path for path in files), "the validator section names no key file")
    with open(manifest, encoding="utf-8") as handle:
        genesis = {entry["validator_id"]: entry["consensus_public_key"] for entry in json.load(handle)["validators"]}
    key = genesis.get(heartbeat.get("validator_id"))
    if key is not None:
        files += [os.path.join(data_dir, name) for name in OVERLAY]
    for path in files:
        path = path if os.path.isabs(path) else os.path.join(data_dir, path)
        try:
            info = stat_of(path)
        except OSError:
            raise Refused(f"{path} is missing") from None
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & (stat.S_IRWXG | stat.S_IRWXO),
                f"{path} must be a file only its owner can read")
        require(owner_uid is None or info.st_uid == owner_uid, f"{path} must belong to the node's account")
    return key


def settings(role, p2p_role, threads):
    require(role in ("full", "pruned"), "a validator brings its node.json with its key files")
    require(p2p_role in ("standard", "bootstrap"), f"unknown P2P role {p2p_role}")
    require(1 <= threads <= 256, "TenQ dataset threads must be 1 to 256")
    return {"public_p2p": {"listen_addrs": ["0.0.0.0:28700"], "role": p2p_role}, "storage": {"mode": role},
            "tenq": {"full_dataset": {"build_threads": threads, "prefetch_heights": 1024}}}


def main(argv):
    try:
        if argv[:1] == ["fresh"] and len(argv) == 2:
            fresh(argv[1])
        elif argv[:1] == ["config"] and len(argv) == 6:
            print(config(argv[1], argv[2], argv[3], argv[4], int(argv[5])) or "")
        elif argv[:1] == ["settings"] and len(argv) == 4:
            print(json.dumps(settings(argv[1], argv[2], int(argv[3])), indent=2))
        else:
            print(__doc__, file=sys.stderr)
            return 64
    except (Refused, OSError, ValueError, KeyError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
