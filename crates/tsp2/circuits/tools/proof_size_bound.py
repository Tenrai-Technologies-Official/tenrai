#!/usr/bin/env python3
"""The largest Q1 proof any query positions can give, and how often random ones come near the limit.

Four parts of a proof depend on where its 151 queries fall (proof_layout.py reads them all): the Merkle
siblings of the four trace trees and of the FRI layer trees (48 bytes each), the FRI witness values (16
bytes each), the leaf salts of the three hiding trace trees (9 words of 4 bytes per distinct leaf) and the
opened trace values (4 bytes per column and distinct leaf). Everything else has the same size in every
proof of the release profile.

Let n_i be the number of distinct query positions after dropping their lowest i bits, for a trace lifted to
2^L (n_L = 1). A Merkle level of n_i nodes under n_{i+1} parents needs 2 n_{i+1} - n_i siblings, so a tree
whose leaves are the positions shifted by a bits needs 2 - n_a + sum_{a<i<L} n_i siblings up to its root.
FRI layer j starts at shift s_j, folds f_j bits (4 each, the last one what is left down to the last layer
domain of 2^2 points, as `FriVerifier` derives it) and sends the values of its opened cosets that the
queries do not give: 2^f_j n_{s_j + f_j} - n_{s_j}. Inside an opened coset every leaf is known, so its tree
needs siblings only from the coset level up. All of this is linear in the n_i, with positive weights for
every i >= 1, so the size is largest where every n_i is: n_i = min(151, 2^(L-i)), a sequence that a set of
positions reaches (a non-increasing sequence with n_{i+1} >= ceil(n_i / 2) is a tree). Repeated positions
make a proof smaller.
    py -3 proof_size_bound.py [trials] PROOF.bin...
"""
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proof_layout import parse  # noqa: E402

HASH, VALUE, WORD = 48, 16, 4
QUERIES, FOLD, LOG_BLOWUP, LOG_LAST_LAYER_BOUND = 151, 4, 2, 0
TREES, SALTED_TREES, SALT_WORDS, COLUMNS = 4, 3, 9, 95 + 330 + 152 + 36
LIMIT = 1_100_000


def folds(log_domain):
    """The bits each FRI layer folds, as `FriVerifier::commit` derives them."""
    steps = [FOLD]
    bound = log_domain - LOG_BLOWUP - FOLD
    while bound > LOG_LAST_LAYER_BOUND:
        step = min(FOLD, bound - LOG_LAST_LAYER_BOUND)
        steps.append(step)
        bound -= step
    return steps


def variable(n, log_domain):
    """Bytes of the position-dependent parts for distinct counts n[0..L]; n may hold one array per trial."""
    def tree(a):
        return 2 - n[a] + sum(n[i] for i in range(a + 1, log_domain))

    siblings, witness, shift = TREES * tree(0), 0, 0
    for step in folds(log_domain):
        witness = witness + (2 ** step) * n[shift + step] - n[shift]
        shift += step
        siblings = siblings + tree(shift)
    salts = SALTED_TREES * SALT_WORDS * n[0]
    values = COLUMNS * n[0]
    return siblings * HASH + witness * VALUE + (salts + values) * WORD, siblings, witness, salts


def measured_variable(proof):
    trees = proof["decommitments"]
    layers = [proof["fri_first_layer"]] + proof["fri_inner_layers"]
    siblings = sum(tree["hash_witness"] for tree in trees) + sum(layer["hash_witness"] for layer in layers)
    witness = sum(layer["fri_witness"] for layer in layers)
    salts = sum(tree["leaf_salts"] for tree in trees) + sum(layer["leaf_salts"] for layer in layers)
    values = sum(item["columns"] * item["per_column"][0] for item in proof["queried_values"])
    return siblings * HASH + witness * VALUE + (salts + values) * WORD


def worst_counts(log_domain):
    return [min(QUERIES, 2 ** (log_domain - i)) for i in range(log_domain + 1)]


def random_counts(trials, log_domain, generator):
    positions = np.sort(generator.integers(0, 2 ** log_domain, size=(trials, QUERIES), dtype=np.int64), axis=1)
    return [1 + np.count_nonzero(np.diff(positions >> shift, axis=1), axis=1) for shift in range(log_domain + 1)]


def main():
    arguments = sys.argv[1:]
    trials = int(arguments.pop(0)) if arguments and arguments[0].isdigit() else 200_000
    proofs = [(Path(path).name, Path(path).read_bytes()) for path in arguments]
    generator = np.random.default_rng(20261107)
    domains = sorted({parse(data)["trace_lifting_log_size"] for _, data in proofs})
    model = {}
    for log_domain in domains:
        worst = variable(worst_counts(log_domain), log_domain)
        sample = variable(random_counts(trials, log_domain, generator), log_domain)[0]
        model[log_domain] = (worst[0], sample)
        print(f"lifted to 2^{log_domain}: folds {folds(log_domain)}, worst n = {worst_counts(log_domain)}")
        print(f"  largest variable part {worst[0]:,} bytes ({worst[1]:,} siblings, {worst[2]:,} witness values);"
              f" {trials:,} random sets: mean {sample.mean():,.0f}, sd {sample.std():,.0f}, max {int(sample.max()):,}")
    print(f"\n{'proof':26} {'L':>2} {'bytes':>10} {'variable':>9} {'fixed':>8} {'z':>6} {'largest':>10} {'to limit':>9}"
          f" {'random sets above':>18}")
    for name, data in proofs:
        log_domain = parse(data)["trace_lifting_log_size"]
        measured = measured_variable(parse(data))
        worst, sample = model[log_domain]
        fixed = len(data) - measured
        largest = fixed + worst
        above = int(np.count_nonzero(sample > LIMIT - fixed))
        print(f"{name:26} {log_domain:2} {len(data):10,} {measured:9,} {fixed:8,}"
              f" {(measured - sample.mean()) / sample.std():6.2f} {largest:10,} {LIMIT - largest:9,} {above:9} of {trials:,}")


if __name__ == "__main__":
    main()
