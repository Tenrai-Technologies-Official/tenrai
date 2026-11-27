#!/usr/bin/env python3
"""Every part of a Q1 proof file, read field by field from its bincode encoding.

The layout is that of `GateProof` in crates/tsp2/verifier/src/native/gates/proving.rs and the STWO
`CommitmentSchemeProof` it carries (fixed-width little-endian integers, an 8-byte length before every
vector, M31 as 4 bytes, QM31 as 16, a SHAKE256-384 digest as 48 bytes without a length). A file is read
only if the parse ends exactly at its last byte, so a wrong layout cannot pass unnoticed.
    py -3 proof_layout.py PROOF.bin...
"""
import struct
import sys

HEADER = 4 + 2 + 16
HASH = 48
M31 = 4
QM31 = 16
SALT_WORDS = 9
COMPONENTS = 7


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        if self.at + count > len(self.data):
            raise ValueError(f"the file ends at {len(self.data)}, {count} bytes wanted at {self.at}")
        part = self.data[self.at:self.at + count]
        self.at += count
        return part

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u64(self):
        return struct.unpack("<Q", self.take(8))[0]

    def length(self):
        value = self.u64()
        if value > len(self.data):
            raise ValueError(f"a length of {value} at {self.at - 8} cannot be one")
        return value

    def skip(self, count, width):
        self.take(count * width)
        return count


def decommitment(reader):
    witness = reader.skip(reader.length(), HASH)
    salts = reader.skip(reader.length(), M31)
    return {"hash_witness": witness, "leaf_salts": salts}


def parse(data):
    reader = Reader(data)
    if data[:4] != b"TSP2":
        raise ValueError("not a TSP-2 proof")
    reader.take(HEADER)
    proof = {}
    fri = {key: reader.u32() for key in ("pow_bits", "log_blowup_factor", "log_last_layer_degree_bound")}
    fri["n_queries"] = reader.u64()
    fri["fold_step"] = reader.u32()
    proof["fri_config"] = fri
    proof["trace_lifting_log_size"] = reader.u32()
    proof["preprocessed_lifting_log_size"] = reader.u32()
    proof["commitments"] = reader.skip(reader.length(), HASH)
    reader.u64()
    trees = reader.length()
    proof["sampled_values"] = []
    for _ in range(trees):
        columns = reader.length()
        proof["sampled_values"].append(sum(reader.skip(reader.length(), QM31) for _ in range(columns)))
    proof["decommitments"] = [decommitment(reader) for _ in range(reader.length())]
    proof["queried_values"] = []
    for _ in range(reader.length()):
        columns = reader.length()
        counts = [reader.skip(reader.length(), M31) for _ in range(columns)]
        proof["queried_values"].append({"columns": columns, "per_column": sorted(set(counts))})
    reader.u64()

    def layer():
        witness = reader.skip(reader.length(), QM31)
        part = decommitment(reader)
        reader.take(HASH)
        return {"fri_witness": witness, **part}

    proof["fri_first_layer"] = layer()
    proof["fri_inner_layers"] = [layer() for _ in range(reader.length())]
    proof["last_layer_coefficients"] = reader.skip(reader.length(), QM31)
    reader.u32()
    reader.u64()
    reader.take(COMPONENTS * QM31)
    if reader.take(1) == b"\x01":
        reader.take(COMPONENTS * QM31)
    reader.u64()
    reader.u64()
    proof["fold_nonces"] = reader.skip(reader.length(), 8)
    if reader.at != len(data):
        raise ValueError(f"{len(data) - reader.at} bytes left after the last field")
    return proof


def main():
    for path in sys.argv[1:]:
        data = open(path, "rb").read()
        proof = parse(data)
        name = path.replace("\\", "/").split("/")[-1]
        print(f"{name}: {len(data):,} bytes, fri {proof['fri_config']}, lifting {proof['trace_lifting_log_size']}"
              f"/{proof['preprocessed_lifting_log_size']}, {proof['commitments']} commitments")
        for index, (tree, values) in enumerate(zip(proof["decommitments"], proof["queried_values"])):
            print(f"  tree {index}: {values['columns']} columns x {values['per_column']} values,"
                  f" {tree['hash_witness']} siblings, {tree['leaf_salts']} salt words"
                  f" ({tree['leaf_salts'] // SALT_WORDS if tree['leaf_salts'] else 0} leaves)")
        for index, item in enumerate([proof["fri_first_layer"]] + proof["fri_inner_layers"]):
            print(f"  fri layer {index}: {item['fri_witness']} witness values, {item['hash_witness']} siblings,"
                  f" {item['leaf_salts']} salt words")
        print(f"  last layer {proof['last_layer_coefficients']} coefficients, sampled values per tree"
              f" {proof['sampled_values']}, {proof['fold_nonces']} fold nonces")


if __name__ == "__main__":
    main()
