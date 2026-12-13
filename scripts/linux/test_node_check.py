"""Tests of node_check.py."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_check as check  # noqa: E402

KEYS = ["validator-key.sealed", "validator-key.pass", "heartbeat-fee-key.sealed", "heartbeat-fee-key.pass"]
GENESIS_ID = "ab" * 48
EXAMPLE = json.loads((Path(__file__).resolve().parents[2] / "config/node.example.json").read_text(encoding="utf-8"))
PRESSURE = EXAMPLE["storage"]["disk_pressure"]
DATASET = {name: EXAMPLE[name] for name in ("storage", "tenq")}


class Fresh(unittest.TestCase):
    def test_a_binary_newer_than_its_sources_is_current_and_an_older_one_is_not(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "my src").mkdir()
            source, other = root / "my src" / "main.rs", root / "lib.rs"
            for path in (source, other):
                path.write_text("fn main() {}\n", encoding="utf-8")
            binary = root / "tenraid"
            binary.write_bytes(b"\x7fELF")
            escaped = str(source).replace(" ", "\\ ")
            (root / "tenraid.d").write_text(f"{binary}: {escaped} {other}\n", encoding="utf-8")
            for path in (source, other):
                os.utime(path, (1_000, 1_000))
            os.utime(binary, (2_000, 2_000))
            self.assertEqual(check.fresh(binary), 2)
            os.utime(source, (3_000, 3_000))
            with self.assertRaisesRegex(check.Refused, "changed after the build"):
                check.fresh(binary)
            os.utime(source, (1_000, 1_000))
            other.unlink()
            with self.assertRaisesRegex(check.Refused, "gone"):
                check.fresh(binary)


class Config(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.manifest = self.root / "mainnet.traidag.json"
        self.manifest.write_text(json.dumps({"validators": [{"validator_id": GENESIS_ID, "consensus_public_key": "ab"}]}),
                                 encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def run_check(self, values, role, files=KEYS + ["host.key", "mldsa65.seed"], mode=0o600, uid=None):
        path = self.root / "node.json"
        path.write_text(json.dumps(values), encoding="utf-8")

        def stat_of(name):
            if Path(name).name not in files:
                raise FileNotFoundError(name)
            return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=1000)
        return check.config(path, role, str(self.root / "data"), self.manifest, uid, stat_of)

    def validator(self, validator_id=GENESIS_ID):
        return dict(DATASET, validator={
            "consensus_key_file": "/srv/tenrai/validator-key.sealed", "password_file": "/srv/tenrai/validator-key.pass",
            "heartbeat": {"validator_id": validator_id, "max_fee_atoms": 1,
                          "fee_key_file": "/srv/tenrai/heartbeat-fee-key.sealed",
                          "fee_key_password_file": "/srv/tenrai/heartbeat-fee-key.pass"}})

    def test_full_and_pruned_nodes_need_their_storage_mode_and_no_validator(self):
        self.assertIsNone(self.run_check(DATASET, "full"))
        self.assertIsNone(self.run_check(dict(DATASET, storage=dict(DATASET["storage"], mode="pruned")), "pruned"))
        with self.assertRaisesRegex(check.Refused, "storage mode pruned"):
            self.run_check(DATASET, "pruned")
        with self.assertRaisesRegex(check.Refused, "no validator section"):
            self.run_check(self.validator(), "full")

    def test_mainnet_needs_the_tenq_dataset_and_a_validator_cannot_go_light(self):
        with self.assertRaisesRegex(check.Refused, "tenq.full_dataset"):
            self.run_check({"storage": DATASET["storage"]}, "full")
        self.assertIsNone(self.run_check(dict(DATASET, tenq={"light": True}), "full"))
        with self.assertRaisesRegex(check.Refused, "tenq.full_dataset"):
            self.run_check(dict(self.validator(), tenq={"light": True}), "validator")
        with self.assertRaisesRegex(check.Refused, "mine_when_not_synced"):
            self.run_check(dict(DATASET, mine_when_not_synced=True), "full")

    def test_server_defaults_enforce_disk_pressure_for_both_roles(self):
        for role in ("full", "pruned"):
            for p2p in ("standard", "bootstrap"):
                with self.subTest(role=role, p2p=p2p):
                    config = check.settings(role, p2p, 8)
                    self.assertEqual(config["storage"].get("disk_pressure"), PRESSURE)
                    self.assertEqual(config["public_p2p"]["role"], p2p)
                    self.assertEqual(config["tenq"], DATASET["tenq"])
                    self.assertIsNone(self.run_check(config, role))

    def test_custom_disk_limits_must_be_enforced_and_ordered(self):
        valid = dict(PRESSURE, hard_free_bytes=1, soft_free_bytes=2, recovery_free_bytes=3, poll_seconds=300)
        self.assertIsNone(self.run_check(dict(DATASET, storage={"disk_pressure": valid}), "full"))
        for changes in ({"mode": "observe"}, {"poll_seconds": 0}, {"poll_seconds": 301},
                        {"hard_free_bytes": 0}, {"hard_free_bytes": True}, {"soft_free_bytes": 3},
                        {"recovery_free_bytes": 1 << 64}):
            with self.subTest(changes=changes), self.assertRaisesRegex(check.Refused, "disk_pressure"):
                self.run_check(dict(DATASET, storage={"disk_pressure": dict(valid, **changes)}), "full")
        with self.assertRaisesRegex(check.Refused, "disk_pressure"):
            self.run_check(dict(self.validator(), storage={}), "validator")

    def test_tenq_settings_match_the_node_limits(self):
        for threads in (1, 64):
            self.assertIsNone(self.run_check(check.settings("full", "standard", threads), "full"))
        for threads in (0, 65, 256, True):
            with self.subTest(threads=threads), self.assertRaises(check.Refused):
                check.settings("full", "standard", threads)
            with self.subTest(threads=threads), self.assertRaises(check.Refused):
                self.run_check(dict(DATASET, tenq={"full_dataset": {"build_threads": threads}}), "full")
        for tenq in ({"full_dataset": {}}, dict(DATASET["tenq"], light=True),
                     {"full_dataset": {"build_threads": 8, "prefetch_heights": 34561}},
                     {"full_dataset": {"build_threads": 8, "prefetch_heights": None}}):
            with self.subTest(tenq=tenq), self.assertRaises(check.Refused):
                self.run_check(dict(DATASET, tenq=tenq), "full")
        self.assertIsNone(self.run_check(dict(DATASET, tenq={"full_dataset": {"build_threads": 4}}), "full"))
        for prefetch in (0, 34560):
            self.assertIsNone(self.run_check(dict(DATASET, tenq={"full_dataset": {
                "build_threads": 4, "prefetch_heights": prefetch}}), "full"))

    def test_a_genesis_validator_needs_its_keys_and_overlay_identity(self):
        self.assertEqual(self.run_check(self.validator(), "validator", uid=1000), "ab")
        with self.assertRaisesRegex(check.Refused, "mldsa65.seed is missing"):
            self.run_check(self.validator(), "validator", files=KEYS + ["host.key"])
        self.assertIsNone(self.run_check(self.validator("cd" * 48), "validator", files=KEYS))

    def test_heartbeat_matches_validator_startup(self):
        config = self.validator(f" {GENESIS_ID} ")
        validator = config["validator"]
        valid = dict(validator["heartbeat"], fee_rate_per_mass=1, max_fee_atoms=2**128 - 1,
                     fee_reserve_outpoint=f"{GENESIS_ID}:4294967295")
        validator["heartbeat"] = valid
        self.assertEqual(self.run_check(config, "validator"), "ab")
        for bad in (False, {}, dict(valid, validator_id=GENESIS_ID.upper()), dict(valid, validator_id="ab"),
                    dict(valid, max_fee_atoms=0), dict(valid, max_fee_atoms=2**128), dict(valid, fee_rate_per_mass=True),
                    dict(valid, fee_rate_per_mass=0), dict(valid, fee_reserve_outpoint=f"{GENESIS_ID}:01"),
                    dict(valid, fee_reserve_outpoint=f"{GENESIS_ID}:4294967296"), dict(valid, fee_reserve_outpoint=""),
                    dict(valid, fee_key_file="a\nb"), {k: v for k, v in valid.items() if k != "max_fee_atoms"}):
            validator["heartbeat"] = bad
            with self.subTest(heartbeat=bad), self.assertRaises(check.Refused):
                self.run_check(config, "validator")
        validator["heartbeat"] = None
        self.assertIsNone(self.run_check(config, "validator", files=KEYS[:2]))
        del validator["heartbeat"]
        self.assertIsNone(self.run_check(config, "validator", files=KEYS[:2]))

    def test_only_a_validator_can_set_an_overlay(self):
        with self.assertRaises(check.Refused):
            self.run_check(dict(DATASET, validator_overlay={}), "full")

    def test_readable_keys_and_foreign_owners_are_refused(self):
        with self.assertRaisesRegex(check.Refused, "only its owner"):
            self.run_check(self.validator(), "validator", mode=0o640)
        with self.assertRaisesRegex(check.Refused, "node's account"):
            self.run_check(self.validator(), "validator", uid=0)

    def test_invalid_install_options_are_refused(self):
        with self.assertRaisesRegex(check.Refused, "brings its node.json"):
            check.settings("validator", "standard", 8)


def service_settings():
    """The [Unit] and [Service] settings of tenraid.service, by section."""
    sections, current = {}, None
    for line in (Path(__file__).resolve().parent / "tenraid.service").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
            continue
        key, value = line.split("=", 1)
        current[key] = value
    return sections


class Service(unittest.TestCase):
    def test_a_crash_starts_tenraid_again_but_a_stop_stays_a_stop(self):
        service = service_settings()["Service"]
        self.assertEqual(service["Restart"], "on-failure", "a clean exit after SIGINT or systemctl stop stays down")
        self.assertEqual(service["KillSignal"], "SIGINT")
        self.assertEqual(service["RestartForceExitStatus"], "75")
        self.assertGreaterEqual(int(service["RestartSec"]), 5)

    def test_quick_restarts_end_after_five_in_ten_minutes(self):
        unit = service_settings()["Unit"]
        self.assertEqual(unit["StartLimitBurst"], "5")
        self.assertEqual(unit["StartLimitIntervalSec"], "600")
        self.assertNotIn("StartLimitBurst", service_settings()["Service"], "systemd reads the limit in [Unit]")

    def test_a_crashed_container_starts_again_but_a_stop_stays_a_stop(self):
        compose = (Path(__file__).resolve().parents[2] / "compose.yaml").read_text(encoding="utf-8")
        self.assertEqual([line.strip() for line in compose.splitlines() if line.strip().startswith("restart:")],
                         ["restart: on-failure"])


if __name__ == "__main__":
    unittest.main()
