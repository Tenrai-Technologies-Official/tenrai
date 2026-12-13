#!/usr/bin/env python3
"""Checks of install-node.sh that need JSON or cargo's dependency file; Python 3.9 or newer, standard library only.

    node_check.py fresh BINARY                       BINARY is newer than every source cargo built it from
    node_check.py config FILE ROLE DATA_DIR MANIFEST UID
                                                     FILE fits the role; prints a genesis validator's consensus key
    node_check.py key-files FILE                      lists the validator files to assign to the service account
    node_check.py settings ROLE P2P_ROLE THREADS     prints the node.json of a full or pruned server
"""
import json
import os
import re
import stat
import sys
from pathlib import Path

NODE_EXAMPLE = Path(__file__).resolve().parents[2] / "config/node.example.json"
MAX_DATASET_BUILD_THREADS = 64
TENQ_EPOCH_HEIGHTS = 34_560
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


def check_disk_pressure(pressure):
    require(isinstance(pressure, dict) and pressure.get("mode") == "enforce",
            "mainnet needs storage.disk_pressure in enforce mode")
    limits = [pressure.get(name) for name in ("hard_free_bytes", "soft_free_bytes", "recovery_free_bytes")]
    require(all(type(n) is int for n in limits) and 0 < limits[0] < limits[1] < limits[2] < 2**64,
            "storage.disk_pressure needs positive, increasing hard, soft and recovery limits")
    seconds = pressure.get("poll_seconds")
    require(type(seconds) is int and 1 <= seconds <= 300, "storage.disk_pressure.poll_seconds must be 1 to 300")


def check_tenq(tenq, role):
    require(isinstance(tenq, dict), "mainnet needs tenq.full_dataset or tenq.light")
    dataset = tenq.get("full_dataset")
    light = tenq.get("light", False)
    require(type(light) is bool, "tenq.light must be a boolean")
    if light:
        require(role != "validator" and dataset is None,
                "tenq.light is only for non-voting nodes without tenq.full_dataset")
        return
    require(isinstance(dataset, dict), "mainnet needs tenq.full_dataset")
    threads = dataset.get("build_threads")
    require(type(threads) is int and 1 <= threads <= MAX_DATASET_BUILD_THREADS,
            f"tenq.full_dataset.build_threads must be 1 to {MAX_DATASET_BUILD_THREADS}")
    if "prefetch_heights" in dataset:
        prefetch = dataset["prefetch_heights"]
        require(type(prefetch) is int and 0 <= prefetch <= TENQ_EPOCH_HEIGHTS,
                f"tenq.full_dataset.prefetch_heights must be 0 to {TENQ_EPOCH_HEIGHTS}")


def validator_files(validator):
    require(isinstance(validator, dict), "a validator needs the validator section of its node.json")
    files = [validator.get("consensus_key_file"), validator.get("password_file")]
    heartbeat = validator.get("heartbeat")
    validator_id = None
    if heartbeat is not None:
        require(isinstance(heartbeat, dict), "validator.heartbeat must be an object")
        validator_id = heartbeat.get("validator_id")
        require(isinstance(validator_id, str) and re.fullmatch(r"[a-f0-9]{96}", validator_id.strip()),
                "validator.heartbeat.validator_id needs 96 lower-case hex digits")
        validator_id = validator_id.strip()
        for field in ("max_fee_atoms", "fee_rate_per_mass"):
            fee = heartbeat.get(field)
            if field == "fee_rate_per_mass" and fee is None:
                continue
            require(type(fee) is int and 0 < fee < 2**128, f"validator.heartbeat.{field} needs a positive u128")
        reserve = heartbeat.get("fee_reserve_outpoint")
        if reserve is not None:
            match = isinstance(reserve, str) and re.fullmatch(r"[a-f0-9]{96}\s*:(0|[1-9][0-9]{0,9})", reserve.strip())
            require(match and int(match[1]) < 2**32, "invalid validator.heartbeat.fee_reserve_outpoint")
        files += [heartbeat.get("fee_key_file"), heartbeat.get("fee_key_password_file")]
    require(all(isinstance(path, str) and path and not re.search(r"[\0\r\n]", path) for path in files),
            "each validator key file needs a single path")
    return validator_id, files


def settings_for_role(settings, role):
    with open(settings, encoding="utf-8") as handle:
        values = json.load(handle)
    require(isinstance(values, dict), "node.json is not an object")
    storage = values.get("storage", {})
    require(isinstance(storage, dict), "storage must be an object")
    mode = storage.get("mode", "full")
    require(mode in STORAGE[role], f"a {role} node needs storage mode {' or '.join(STORAGE[role])}, node.json has {mode}")
    require(not values.get("mine_when_not_synced"), "node.json sets mine_when_not_synced, which no mainnet server may")
    check_disk_pressure(storage.get("disk_pressure"))
    check_tenq(values.get("tenq"), role)
    validator = values.get("validator")
    if role != "validator":
        require(validator is None, f"a {role} node has no validator section")
        require(values.get("validator_overlay") is None, "validator_overlay requires a validator key")
        return None, []
    return validator_files(validator)


def config(settings, role, data_dir, manifest, owner_uid=None, stat_of=os.stat):
    validator_id, files = settings_for_role(settings, role)
    if role != "validator":
        return None
    with open(manifest, encoding="utf-8") as handle:
        genesis = {entry["validator_id"]: entry["consensus_public_key"] for entry in json.load(handle)["validators"]}
    key = genesis.get(validator_id)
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
    defaults = json.loads(NODE_EXAMPLE.read_text(encoding="utf-8"))
    pressure = defaults["storage"]["disk_pressure"]
    dataset = defaults["tenq"]["full_dataset"]
    tenq = {"full_dataset": dict(dataset, build_threads=threads)}
    check_disk_pressure(pressure)
    check_tenq(tenq, role)
    return {"public_p2p": {"listen_addrs": ["0.0.0.0:28700"], "role": p2p_role},
            "storage": {"mode": role, "disk_pressure": pressure}, "tenq": tenq}


def main(argv):
    try:
        if argv[:1] == ["fresh"] and len(argv) == 2:
            fresh(argv[1])
        elif argv[:1] == ["config"] and len(argv) == 6:
            print(config(argv[1], argv[2], argv[3], argv[4], int(argv[5])) or "")
        elif argv[:1] == ["key-files"] and len(argv) == 2:
            _, paths = settings_for_role(argv[1], "validator")
            print("\n".join(paths))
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
