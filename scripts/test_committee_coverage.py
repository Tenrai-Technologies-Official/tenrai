"""Tests of committee_coverage.py against a stand-in node that serves the staking API's pages."""
import contextlib
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import importlib.util

SPEC = importlib.util.spec_from_file_location("committee_coverage", Path(__file__).with_name("committee_coverage.py"))
coverage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coverage)
TRAI = 100_000_000


def network(stakes, inactive=()):
    """Validators with these bonded stakes in TRAI; the indexes in `inactive` are not active."""
    return [{"validator_id": f"{index:096x}", "is_active": index not in inactive, "stake": stake * TRAI}
            for index, stake in enumerate(stakes)]


class Node:
    def __init__(self, validators, page=100):
        self.validators, self.page = validators, page

    def __enter__(self):
        validators, page = self.validators, self.page

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = urlparse(self.path)
                query = parse_qs(url.query)
                if url.path == "/v1/staking/validators":
                    start = int(query.get("cursor", ["0"])[0])
                    chunk = validators[start:start + min(page, int(query["limit"][0]))]
                    after = start + len(chunk)
                    self.answer({"finalized_height": 4096, "total_bonded": "0",
                                 "validators": [{"validator_id": entry["validator_id"], "is_active": entry["is_active"]}
                                                for entry in chunk],
                                 "next_cursor": str(after) if after < len(validators) else None})
                    return
                for entry in validators:
                    if url.path == f"/v1/staking/validators/{entry['validator_id']}/positions":
                        self.answer({"validator_id": entry["validator_id"], "total_bonded": str(entry["stake"]),
                                     "positions": [], "next_cursor": None})
                        return
                self.send_error(404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


def run(validators, page=100):
    with Node(validators, page) as base:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = coverage.main([base])
    return code, json.loads(out.getvalue())


class CommitteeCoverageTests(unittest.TestCase):
    def test_the_three_launch_validators_hold_all_of_the_stake(self):
        code, report = run(network([400_000, 300_000, 300_000]))
        self.assertEqual((code, report["status"], report["active_validators"], report["coverage"]), (0, "OK", 3, 1.0))
        self.assertEqual(report["committee_stake"], report["eligible_stake"])

    def test_up_to_sixty_four_active_validators_all_sit(self):
        code, report = run(network([1_000] * 64), page=10)
        self.assertEqual((report["coverage"], report["active_validators"]), (1.0, 64))
        self.assertEqual((code, report["status"]), (1, "WARN"), "more than 48 active validators warn before any freeze")

    def test_inactive_validators_count_for_neither_side(self):
        code, report = run(network([1_000] * 70, inactive=range(64, 70)))
        self.assertEqual((report["active_validators"], report["coverage"]), (64, 1.0))

    def test_eighty_one_equal_validators_freeze_the_rotation(self):
        code, report = run(network([1_000] * 81), page=7)
        self.assertAlmostEqual(report["coverage"], 64 / 81, places=6)
        self.assertEqual((code, report["status"]), (2, "CRITICAL"))

    def test_large_validators_keep_the_coverage_above_the_freeze(self):
        code, report = run(network([100_000] * 64 + [1_000] * 40))
        self.assertGreater(report["coverage"], 0.99)
        self.assertEqual(report["status"], "WARN", "104 active validators still warn")

    def test_the_largest_sixty_four_sit_whatever_the_order(self):
        stakes = list(range(1, 101))
        seated, eligible, share = coverage.coverage([stake * TRAI for stake in stakes])
        self.assertEqual(seated, sum(range(37, 101)) * TRAI)
        self.assertEqual(eligible, sum(stakes) * TRAI)

    def test_an_unreachable_node_is_reported_as_such(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = coverage.main(["http://127.0.0.1:9"])
        self.assertEqual((code, json.loads(out.getvalue())["status"]), (3, "UNREADABLE"))


if __name__ == "__main__":
    unittest.main()
