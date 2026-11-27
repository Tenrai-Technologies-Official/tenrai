#!/usr/bin/env python3
"""Compute the round-by-round Q1 bounds using exact arithmetic.

Run with a profile name or omit it for Q1. See docs/tsp2/security-argument.md.
"""
from fractions import Fraction
from math import log2
import sys

P = 2**31 - 1
Q = P**4  # QM31

# Trace sizes and LogUp slots per row.
COMPONENTS = {
    # name: (log size, slots)
    "gate": (19, 3),
    "range": (18, 3),
    "xor": (14, 6),
    "table": (17, 1),
    "sha512": (17, 12),
    "keccak": (18, 25),
    "sink": (11, 1),
}
TUPLE_WIDTH = 6
CONSTRAINTS = [3, 2, 4, 2, 233, 175, 2]
COLUMNS = {"preprocessed": 95, "base": 330, "interaction": 152, "composition": 36}
SAMPLES = {"preprocessed": 190, "base": 2766, "interaction": 416, "composition": 68}
MASK_COLUMNS = 4

LOG_TRACE = max(log_size for log_size, _ in COMPONENTS.values())
FOLD_STEP = 4
OODS_POINTS = 2
INTERACTION_POW = 20
OODS_POW = 16
QUERY_POW = 26
# Z2 commits the parts one level above the degree: Q* has degree below 2^(M + d + 2).
LOG_COMPOSITION_DEGREE = LOG_TRACE + 2 + 2
SIGMA = 384
SALT_BITS = 279

PROFILES = {
    # name: (log blowup, queries, composition pow, batching pow, fold pows[, OODS pow, periodicity points])
    "q1": (2, 151, 13, 26, [25, 21, 17, 13, 9]),
    "q1-reserve": (2, 154, 15, 27, [27, 23, 19, 15, 11]),
    "q1-blowup8": (3, 123, 13, 27, [26, 22, 18, 14, 10]),
    "q1-blowup16": (4, 112, 13, 28, [27, 23, 19, 15, 11]),
}


def parts(profile):
    """A profile with the OODS proof of work and the periodicity checks per column filled in."""
    log_blowup, queries, composition_pow, batching_pow, fold_pows, *rest = profile
    oods_pow, periodicity_points = (rest + [OODS_POW, OODS_POINTS][len(rest):])[:2]
    return log_blowup, queries, composition_pow, batching_pow, fold_pows, oods_pow, periodicity_points


def bits(probability):
    return -log2(probability) if probability > 0 else float("inf")


def fractions():
    return sum((1 << log_size) * slots for log_size, slots in COMPONENTS.values())


def folds():
    """FRI folds from degree 2^M down to the last layer of one coefficient, `FOLD_STEP` at a time."""
    factors, remaining = [], LOG_TRACE
    while remaining > 0:
        step = min(FOLD_STEP, remaining)
        factors.append(1 << step)
        remaining -= step
    return factors


def independent_terms(periodicity_points):
    periodicity = periodicity_points * (sum(COLUMNS.values()) - MASK_COLUMNS)
    return sum(SAMPLES.values()) + periodicity


def rounds(profile):
    log_blowup, queries, composition_pow, batching_pow, fold_pows, oods_pow, periodicity_points = parts(profile)
    log_domain = LOG_TRACE + log_blowup
    out = []
    logup = Fraction(TUPLE_WIDTH * fractions(), Q)
    out.append(("LogUp, two independent instances", logup**2, INTERACTION_POW, "Schwartz-Zippel per instance"))
    batching = Fraction(sum(CONSTRAINTS) - 1, Q)
    out.append(("Constraint batching, powers of one coefficient", batching, composition_pow, "Schwartz-Zippel"))
    deep = Fraction(1 << LOG_COMPOSITION_DEGREE, Q)
    # A committed word of a short column is not periodic by construction: the lifted Merkle verifier hashes the
    # values given for each position and never compares positions of one fibre. A non-periodic proximate is
    # caught only by the periodicity terms, `h = p(. zeta) - p` vanishing at the column's last sample point around
    # each OODS point; `h` has at most 2^LOG_TRACE zeros on the circle, and each point must hit one.
    periodicity = Fraction(1 << LOG_TRACE, Q)
    out.append((f"DEEP, two independent points, periodicity at {periodicity_points}",
                deep**OODS_POINTS + periodicity**periodicity_points, oods_pow,
                "S-two Theorem 15, round 3, per point; Schwartz-Zippel"))
    affine = Fraction(1 << log_domain, Q)
    out.append((f"DEEP batching, {independent_terms(periodicity_points)} independent coefficients", affine, batching_pow,
                "S-two Remark 20, BCIKS20 Thm 1.6"))
    size = 1 << log_domain
    for index, factor in enumerate(folds()):
        size //= factor
        error = Fraction((factor - 1) * size, Q)
        out.append((f"Fold {index}, factor {factor}", error, fold_pows[index], "S-two Theorem 19, Remark 20"))
    rho = Fraction(1, 1 << log_blowup)
    theta = (1 - rho) / 2
    query = (1 - theta) ** queries
    out.append((f"{queries} queries below delta/2", query, QUERY_POW, "S-two Theorem 19"))
    return out


def expected_hashes(profile):
    """Expected nonce trials of an honest prover: 2^bits per round."""
    _, _, composition_pow, batching_pow, fold_pows, oods_pow, _ = parts(profile)
    pows = [INTERACTION_POW, composition_pow, oods_pow, batching_pow, *fold_pows, QUERY_POW]
    return sum(2**bits for bits in pows)


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "q1"
    profile = PROFILES[name]
    log_blowup, queries = profile[0], profile[1]
    print(f"Profile {name}: blowup 2^{log_blowup}, {queries} queries, trace 2^{LOG_TRACE}, folds {folds()}")
    print()
    print("| Round | Error per attempt, bits | Proof of work | Bits | Basis |")
    print("| --- | ---: | ---: | ---: | --- |")
    least = None
    for round_name, error, pow_bits, basis in rounds(profile):
        total = bits(error) + pow_bits
        least = total if least is None else min(least, total)
        print(f"| {round_name} | {bits(error):.2f} | {pow_bits} | {total:.2f} | {basis} |")
    print()
    print(f"LogUp fractions F_L = {fractions():,}, constraints C = {sum(CONSTRAINTS)}, batched terms L = {independent_terms(parts(profile)[6]):,}")
    print(f"Round-by-round soundness: b = {least:.6f} bits")
    trials = expected_hashes(profile)
    print(f"Expected proof-of-work trials: 2^{log2(trials):.2f}")
    print()
    print("Classical, T oracle queries: forgery <= (T + k) 2^-b + 3 (T^2 + 1) 2^-384")
    for log_t in (64, 80, 100, 120):
        value = log2(2**log_t * 2**-least + 3 * 2 ** (2 * log_t) * 2.0**-SIGMA)
        print(f"  T = 2^{log_t}: forgery <= 2^{value:.1f}")
    print()
    print("QROM estimate under the assumptions in docs/tsp2/security-argument.md:")
    print("  forgery <= 320 t^2 2^-b + 2240 t^3 2^-sigma")
    half = (least - log2(320) - 1) / 2
    merkle = (SIGMA - log2(2240) - 1) / 3
    print(f"  success 1/2 needs t >= 2^{min(half, merkle):.1f} (rounds 2^{half:.1f}, Merkle 2^{merkle:.1f})")
    print(f"  NIST category 1 model: classical gates 2^{least + 17:.1f} vs 2^143; "
          f"quantum gates 2^{least + 33.2:.1f} / MAXDEPTH vs 2^157 / MAXDEPTH")
    print()
    functionals = 4 * OODS_POINTS + queries
    print("Zero knowledge, per offset of a column:")
    print(f"  functionals F = 4 * {OODS_POINTS} + {queries} = {functionals}; "
          f"rows per pair group 2F + 1 = {2 * functionals + 1}")
    print(f"  salted leaves: {SALT_BITS} bits per leaf; hiding fails with at most about q_RO 2^-{SALT_BITS} classically,")
    print(f"  q_RO^2 2^-{SALT_BITS} against a quantum distinguisher (see docs/tsp2/zk-protocol-spec.md)")


if __name__ == "__main__":
    main()
