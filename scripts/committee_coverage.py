#!/usr/bin/env python3
"""Committee coverage of a Tenrai network, read from a node's public API.

A committee is the 64 largest active validators by bonded stake. A new committee forms only while it holds at least
80 % of the eligible stake (S/E). Below that the committee in office stays, no validator outside it gets a seat, and
exits from it wait. docs/security/committee-and-stake.md says what each status requires.

    python3 scripts/committee_coverage.py http://127.0.0.1:28701

Prints one JSON line. Exit 0 at OK, 1 at WARN, 2 at CRITICAL, 3 when the node could not be read. The node's own rule
decides the committee; this reads the validators' public state at the finalized head, so it is the operators' early
warning, not a consensus value.
"""
import argparse
import json
import sys
import urllib.parse
import urllib.request

COMMITTEE_SEATS = 64
FREEZE_COVERAGE = 0.80
WARN_COVERAGE = 0.90
WARN_ACTIVE = 48


def read(base, path, query):
    url = base.rstrip("/") + path + ("?" + urllib.parse.urlencode(query) if query else "")
    with urllib.request.urlopen(url, timeout=30) as answer:
        return json.load(answer)


def validators(base):
    found, cursor = [], None
    while True:
        page = read(base, "/v1/staking/validators", {"limit": 100, **({"cursor": cursor} if cursor else {})})
        found += page["validators"]
        cursor = page.get("next_cursor")
        if not cursor:
            return found, page["finalized_height"]


def bonded(base, validator_id):
    page = read(base, f"/v1/staking/validators/{validator_id}/positions", {"limit": 1})
    return int(page["total_bonded"])


def coverage(stakes):
    """S/E of the stakes of the active validators, S being the stake of the 64 largest."""
    ordered = sorted(stakes, reverse=True)
    eligible = sum(ordered)
    seated = sum(ordered[:COMMITTEE_SEATS])
    return seated, eligible, (seated / eligible if eligible else 1.0)


def status(share, active):
    if share < FREEZE_COVERAGE:
        return "CRITICAL"
    if share < WARN_COVERAGE or active > WARN_ACTIVE:
        return "WARN"
    return "OK"


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("node", help="the node's API, such as http://127.0.0.1:28701")
    args = parser.parse_args(arguments)
    try:
        listed, height = validators(args.node)
        active = [entry for entry in listed if entry.get("is_active")]
        stakes = [bonded(args.node, entry["validator_id"]) for entry in active]
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps({"status": "UNREADABLE", "error": str(error)}))
        return 3
    seated, eligible, share = coverage(stakes)
    level = status(share, len(active))
    print(json.dumps({
        "status": level,
        "finalized_height": height,
        "active_validators": len(active),
        "committee_seats": COMMITTEE_SEATS,
        "committee_stake": str(seated),
        "eligible_stake": str(eligible),
        "coverage": round(share, 6),
        "freeze_below": FREEZE_COVERAGE,
    }))
    return {"OK": 0, "WARN": 1, "CRITICAL": 2}[level]


if __name__ == "__main__":
    sys.exit(main())
