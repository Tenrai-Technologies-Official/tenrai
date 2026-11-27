"""Assembles crates/tsp2/verifier from the verifier side of crates/tsp2/circuits.

The AIR definitions, the blinding sizes, the lookup helper and the encoding are copied, so that
prover and verifier read the same constraints; the rest is cut out of the circuit sources at fixed
markers. Only what the verifier uses is kept.

    python build_verifier_crate.py <repository root> Transfer=<hex>,Enter1=<hex>,Enter2=<hex>,Exit1=<hex>,Exit2=<hex>

The digests are those of the keys the qualification wrote; the key files go to crates/tsp2/verifier/keys.
"""
import os
import subprocess
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
SOURCES = os.path.join(ROOT, "crates", "tsp2", "circuits", "src")
OUT = os.path.join(ROOT, "crates", "tsp2", "verifier")
NL = chr(10)


def read(path):
    with open(os.path.join(SOURCES, path), encoding="utf-8", newline="") as handle:
        text = handle.read()
    assert chr(13) not in text, path
    return text

# Extraction markers can include exact Rust doc comments.
def between(text, start, end, include_end=False):
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i : j + (len(end) if include_end else 0)]


WRITTEN = []


def write(path, text):
    full = os.path.join(OUT, path)
    WRITTEN.append(full)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="") as handle:
        handle.write(text.rstrip() + NL)


def replace(text, old, new):
    assert old in text, old[:80]
    return text.replace(old, new, 1)


def items(text, names):
    """The `pub(crate) const` items of `names`, each with the doc comment above it, in file order."""
    found = []
    for name in names:
        start = text.index("pub(crate) const " + name + ":")
        doc = start
        while True:
            previous = text.rfind(NL, 0, doc - 1)
            line = text[previous + 1 : doc]
            if line.startswith("///"):
                doc = previous + 1
            else:
                break
        depth, end = 0, start
        while True:
            char = text[end]
            depth += char in "([{"
            depth -= char in ")]}"
            if char == ";" and depth == 0:
                break
            end += 1
        found.append((start, text[doc : end + 1] + NL))
    return "".join(item for _, item in sorted(found))


write("Cargo.toml", """[package]
name = "tenrai-tsp2-verifier"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish = false
description = "Verifier of the TSP-2 private-transfer proof under the Q1 protocol, without prover code"

[dependencies]
bincode = "=1.3.3"
serde = { version = "1.0.219", default-features = false, features = ["derive"] }
sha3 = { version = "=0.11.0", default-features = false, features = ["alloc"] }
stwo = { path = "../../../vendor/tsp2-proving-backend/crates/stwo", default-features = false, features = ["std"] }
stwo-constraint-framework = { path = "../../../vendor/tsp2-proving-backend/crates/constraint-framework", default-features = false, features = ["std"] }
""")

write("src/lib.rs", """//! Verifier of the TSP-2 private proofs under the Q1 protocol of `crates/tsp2/circuits`.
//!
//! It holds no prover code and builds with the node's stable toolchain. Its only entry point is
//! [`Tsp2Verifier`]: one protocol, one pinned key per circuit ([`Tsp2Circuit`]), no profile
//! parameter, so that the unhardened profile, whose proofs reveal a function of the witness, cannot
//! be accepted through it. The AIR definitions are copies from `crates/tsp2/circuits`
//! (`tools/build_verifier_crate.py` there); `tests/compatibility.rs` checks proofs made there,
//! `tests/resources.rs` the heap one verification needs.

mod hash;
mod native;

pub use native::gates::release::{
    Tsp2Circuit, Tsp2Verifier, Tsp2VerifyError, MAX_PROOF_BYTES, STATEMENT_DIGEST_BYTES,
    LARGEST_MEASURED_PROOF_BYTES, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};
""")

blinding = read("native/blinding.rs")
blinding = replace(blinding, between(blinding, "impl ComponentBlinding {", "/// The blinding rows of every component."), "")
write("src/native/blinding.rs", blinding)

lookups = read("native/lookups.rs")
lookups = replace(lookups, "use circuit_verifier::relations::CommonLookupElements;" + NL, "")
lookups = replace(lookups, "use stwo_constraint_framework::{EvalAtRow, RelationEntry};" + NL,
    "use stwo_constraint_framework::{relation, EvalAtRow, RelationEntry};" + NL + NL
    + "// The lookup elements of the circuit crate, drawn the same way." + NL
    + "const COMMON_LOOKUP_ELEMENTS_SIZE: usize = 128;" + NL
    + "relation!(CommonLookupElements, COMMON_LOOKUP_ELEMENTS_SIZE);" + NL)
lookups = replace(lookups, between(lookups, "impl Lookups {", "/// Adds `fractions` to every instance"), "")
write("src/native/lookups.rs", lookups)

sha_mod = read("native/sha512/mod.rs")
constants = items(sha_mod, ["ROUNDS", "PRE_ROWS", "FEED_FORWARD_OFFSET", "N_BASE_COLUMNS", "CARRY_LIMBS",
    "A_CARRY_BITS", "W_CARRY_BITS", "GATE_RELATION_ID", "N_SLOTS", "LOGUP_BATCH", "N_INTERACTION_COLUMNS",
    "PREPROCESSED_SELECTORS", "PREPROCESSED_K"])
helpers = between(sha_mod, "pub(crate) fn column_id(name: &str) -> PreProcessedColumnId {",
    "pub(crate) fn trace_log_size(calls: usize) -> u32 {")
write("src/native/sha512/mod.rs", "mod air;" + NL + NL
    + "use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;" + NL + NL
    + "pub(crate) use air::Sha512CompressEval;" + NL + NL + constants + NL + helpers)
write("src/native/sha512/air.rs", read("native/sha512/air.rs"))

keccak_mod = read("native/keccak/mod.rs")
constants = items(keccak_mod, ["LANES", "RHO", "N_BASE_COLUMNS", "N_SLOTS", "LOGUP_BATCH", "N_BATCHES",
    "N_INTERACTION_COLUMNS", "PREPROCESSED_FIXED"])
destination = between(keccak_mod, "pub(crate) fn destination(x: usize, y: usize) -> usize {", "pub(crate) fn chi(")
helpers = between(keccak_mod, "pub(crate) fn column_id(name: &str) -> PreProcessedColumnId {",
    "pub(crate) fn trace_log_size(calls: usize) -> u32 {")
write("src/native/keccak/mod.rs", "mod air;" + NL + NL
    + "use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;" + NL + NL
    + "pub(crate) use air::KeccakEval;" + NL + NL + constants + NL + destination + helpers)
write("src/native/keccak/air.rs", read("native/keccak/air.rs"))

write("src/native/gates/mod.rs", """mod air;
mod claims;
pub(crate) mod encoding;
mod proving;
pub(crate) mod release;
mod statement;

use stwo::core::fields::m31::M31;

pub(crate) const NO_WIRE: u32 = u32::MAX;

pub(crate) const fn zero() -> M31 {
    M31(0)
}

pub(crate) const fn one() -> M31 {
    M31(1)
}

/// `scale * wire + offset`; a constant has no wire and scale zero. The form of a public output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Affine {
    pub(crate) wire: u32,
    pub(crate) scale: M31,
    pub(crate) offset: M31,
}

impl Affine {
    pub(crate) fn is_constant(&self) -> bool {
        self.wire == NO_WIRE
    }

    pub(crate) fn is_wire(&self) -> bool {
        self.wire != NO_WIRE && self.scale == one() && self.offset == zero()
    }
}
""")

air = read("native/gates/air.rs")
air = replace(air, "pub(crate) const XOR_RUNNING_SIGN_COLUMN: usize = XOR_PREPROCESSED.len();" + NL, "")
write("src/native/gates/air.rs", air)

claims = read("native/gates/claims.rs")
columns = items(claims, ["SINK_PREPROCESSED", "SINK_BASE_COLUMNS", "SINK_INTERACTION_COLUMNS"])
sink_start = claims.index("/// Cancels the fractions of the converted pairs of all other components.")
evaluate = claims.index("fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {", sink_start)
sink_end = claims.index(NL + "}" + NL, evaluate)
write("src/native/gates/claims.rs", """use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use crate::{
    native::lookups::{add_fractions, Lookups},
    native::sha512::column_id,
};

""" + columns + NL + claims[sink_start : sink_end + 3])

statement = read("native/gates/statement.rs")
shape = between(statement, "pub(crate) const N_COMPONENTS: usize = 7;", "/// One lowered circuit.")
shape = replace(shape, "pub(crate) const MERKLE_OMITTED_LEVELS: u32 = 6;" + NL, "")
components = between(statement, "pub(crate) struct Components {", "impl Components {")
tree = between(statement, "/// Column log sizes of the preprocessed, base and interaction trees.", "impl<'a> GateStatement<'a> {")
tree = replace(tree, """    pub(crate) fn components(
        &self,
        lookup_elements: &CommonLookupElements,
        sums: [SecureField; N_COMPONENTS],
    ) -> Components {
        self.components_with(lookup_elements, sums, None)
    }

""", "")
write("src/native/gates/statement.rs", """use serde::{Deserialize, Serialize};
use stwo::core::{
    air::Component,
    channel::Channel,
    fields::{m31::M31, qm31::{QM31, SecureField}, FieldExpOps},
    fri::FriConfig,
    pcs::PcsConfig,
};
use stwo_constraint_framework::{
    preprocessed_columns::PreProcessedColumnId, FrameworkComponent, Relation, TraceLocationAllocator,
};

use super::{
    air::{
        GateEval, RangeEval, TableEval, XorEval, GATE_BASE_COLUMNS, GATE_INTERACTION_COLUMNS,
        GATE_PREPROCESSED, RANGE_BASE_COLUMNS, RANGE_INTERACTION_COLUMNS, RANGE_PREPROCESSED,
        TABLE_BASE_COLUMNS, TABLE_INTERACTION_COLUMNS, TABLE_PREPROCESSED, XOR_BASE_COLUMNS,
        XOR_INTERACTION_COLUMNS, XOR_PREPROCESSED, XOR_RUNNING_SIGN,
    },
    claims::{SinkEval, SINK_BASE_COLUMNS, SINK_INTERACTION_COLUMNS, SINK_PREPROCESSED},
    zero, Affine,
};
use crate::{
    native::blinding::Blinding,
    native::keccak::{self, KeccakEval},
    native::lookups::{CommonLookupElements, Lookups},
    native::sha512::{self, column_id, Sha512CompressEval, GATE_RELATION_ID},
};

""" + shape + components + """impl Components {
    pub(crate) fn verifiers(&self) -> [&dyn Component; N_COMPONENTS] {
        [&self.gate, &self.range, &self.xor, &self.table, &self.sha, &self.keccak, &self.sink]
    }
}

""" + tree)

proving = read("native/gates/proving.rs")
profile = between(proving, "/// Separates the transcript of a hardened profile from the production one.", "/// Q1 of docs/tsp2/security-parameters.md")
profile = replace(profile, between(profile, "/// The unhardened protocol reveals a function of the xor rows.", "/// The protocol of one proof"), "")
q1 = between(proving, "/// Q1 of docs/tsp2/security-parameters.md", "pub(crate) const DEGENERATE_CHALLENGES")
proof = between(proving, "#[derive(Clone, Debug, Serialize, Deserialize)]" + NL + "pub(crate) struct GateProof {", "impl GateProof {")
verify = proving[proving.index("/// The verifier over any transcript with the same Merkle hash"):]
verify = replace(verify, "/// The verifier over any transcript with the same Merkle hash, see [`prove_gates_on`].",
    "/// The verifier on any transcript with the SHAKE256-384 Merkle hash.")
write("src/native/gates/proving.rs", """use serde::{Deserialize, Serialize};
use stwo::core::{
    channel::{Channel, MerkleChannel},
    fields::qm31::{QM31, SecureField},
    fri::FriConfig,
    pcs::{CommitmentSchemeVerifier, PcsHardening},
    proof::StarkProof,
    verifier::{verify_hiding_hardened, HardeningNonces, ProofHardening},
};

use super::{
    statement::{GateShape, N_COMPONENTS},
    zero,
};
use crate::{
    hash::shake256::{Shake256384Hash, Shake256384MerkleHasher},
    native::blinding::Blinding,
    native::lookups::CommonLookupElements,
};

/// The proof of work of the interaction round, as in the SHA-512 component.
const INTERACTION_POW_BITS: u32 = 20;

""" + profile + q1 + proof + verify)

encoding = read("native/gates/encoding.rs")
for old, new in [
    ("pub(crate) const MAX_ENCODED_PROOF_BYTES", "pub const MAX_ENCODED_PROOF_BYTES"),
    ("pub(crate) struct VerifierKey", "pub struct VerifierKey"),
    ("pub(crate) fn to_bytes", "pub fn to_bytes"),
    ("pub(crate) fn from_bytes", "pub fn from_bytes"),
    ("pub(crate) fn digest", "pub fn digest"),
]:
    encoding = replace(encoding, old, new)
encoding = replace(encoding, between(encoding, "/// The bytes of a proof: magic, format version, profile tag",
    "/// Accepts only the encoding of a proof under `profile`"), "")
write("src/native/gates/encoding.rs", encoding)

# Use the qualified key digests for the files under keys/.
# The transfer run prints TSP2_SCALAR_KEY. The class runs print the ENTER and EXIT digests.
CIRCUITS = [
    ("Transfer", "Two private notes to two private notes.", "transfer"),
    ("Enter1", "Transparent value to one private note.", "enter-1"),
    ("Enter2", "Transparent value to two private notes.", "enter-2"),
    ("Exit1", "One private note to one transparent output.", "exit-1"),
    ("Exit2", "Two private notes to one transparent output.", "exit-2"),
]
PINNED_KEY_DIGESTS = {}
if len(sys.argv) > 2:
    for item in sys.argv[2].split(","):
        name, digest = item.split("=")
        PINNED_KEY_DIGESTS[name] = digest
assert sorted(PINNED_KEY_DIGESTS) == sorted(name for name, *_ in CIRCUITS), "pass Name=digest for every circuit"
PINNED_PROFILE_TAG = "5b6ed1f03c3e5300ff1101388e37cb8c"


def byte_array(hex_text):
    values = [hex_text[i : i + 2] for i in range(0, len(hex_text), 2)]
    rows = [", ".join("0x" + value for value in values[i : i + 12]) for i in range(0, len(values), 12)]
    return "[" + NL + "".join("    " + row + "," + NL for row in rows) + "]"


def circuit_enum():
    variants = "".join(f"    /// {doc}" + NL + f"    {name}," + NL for name, doc, _ in CIRCUITS)
    all_items = ", ".join("Self::" + name for name, *_ in CIRCUITS)
    digests = "".join(f"            Self::{name} => " + byte_array(PINNED_KEY_DIGESTS[name]).replace(NL, NL + "            ") + "," + NL
                      for name, *_ in CIRCUITS)
    keys = "".join(f'            Self::{name} => include_bytes!("../../../keys/{file}-verifier-key.bin"),' + NL
                   for name, _, file in CIRCUITS)
    return ("""/// The circuits of TSP-2. Each has its own verifier key; a proof verifies only under the key of
/// its circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tsp2Circuit {
""" + variants + """}

impl Tsp2Circuit {
    pub const ALL: [Self; """ + str(len(CIRCUITS)) + "] = [" + all_items + """];

    /// The digest of the one verifier key this release accepts for the circuit.
    pub const fn pinned_key_digest(self) -> [u8; 48] {
        match self {
""" + digests + """        }
    }

    /// The key this release carries for the circuit.
    fn pinned_key(self) -> &'static [u8] {
        match self {
""" + keys + """        }
    }
}
""")


write("src/native/gates/release.rs", """//! The one way a node verifies a private proof.

use core::fmt;

use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{
    encoding::{decode_proof, VerifierKey, HEADER_BYTES, MAX_ENCODED_PROOF_BYTES},
    proving::{q1_profile, verify_gates_on},
};
use crate::hash::shake256::{Shake256384Channel, Shake256384MerkleChannel};

/// A SHA-384 statement digest, the only public input of every circuit.
pub const STATEMENT_DIGEST_BYTES: usize = 48;

""" + circuit_enum() + """
/// The profile tag every accepted proof carries; it binds the Q1 rounds, version and blinding.
const PINNED_PROFILE_TAG: [u8; 16] = """ + byte_array(PINNED_PROFILE_TAG) + """;

/// The largest proof the decoder reads at all.
pub const MAX_PROOF_BYTES: usize = HEADER_BYTES + MAX_ENCODED_PROOF_BYTES as usize;

/// The verifier work a node charges for one proof, in logical units: one unit is a microsecond of
/// one core of the reference machine (Ryzen 5 5600X), where a proof verifies in a median of 31 to
/// 38 ms. A constant of the protocol, the same at every node, never a local measurement.
pub const VERIFIER_WORK_UNITS: u64 = 40_000;

/// The heap a node charges for one verification, valid or not. Measured (`tests/resources.rs`):
/// 1.8 MiB for a valid proof, 6.0 MiB for the longest input whose first vector claims all of it. A
/// decoded value takes at most three times its encoded bytes (a 24-byte vector for an 8-byte
/// length), a growing vector at most twice its length and briefly its old buffer as well, so no
/// input of at most [`MAX_PROOF_BYTES`] holds more than about 29 MiB.
pub const VERIFIER_SCRATCH_BYTES: u64 = 32 << 20;

/// The largest proof measured under the pinned keys of all circuits (qualification and node runs).
/// The size varies with the queries drawn from the transcript.
pub const LARGEST_MEASURED_PROOF_BYTES: u64 = 1_059_691;

const PUBLIC_WORDS: usize = 8;
const LIMBS_PER_WORD: usize = 4;
const LIMB_BYTES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tsp2VerifyError {
    /// The key bytes do not decode.
    MalformedKey(String),
    /// The key is not the one this release pins.
    UnpinnedKey,
    /// The bytes are not the canonical encoding of a Q1 proof.
    MalformedProof(String),
    /// The proof does not verify for this statement.
    Rejected(String),
}

impl fmt::Display for Tsp2VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedKey(reason) => write!(formatter, "malformed verifier key: {reason}"),
            Self::UnpinnedKey => formatter.write_str("the verifier key is not the pinned one"),
            Self::MalformedProof(reason) => write!(formatter, "malformed proof: {reason}"),
            Self::Rejected(reason) => write!(formatter, "proof rejected: {reason}"),
        }
    }
}

impl std::error::Error for Tsp2VerifyError {}

/// The verifier of one circuit under the Q1 protocol and the key pinned for that circuit.
pub struct Tsp2Verifier {
    circuit: Tsp2Circuit,
    key: VerifierKey,
}

impl Tsp2Verifier {
    /// The verifier of `circuit` with the key this release carries for it (`keys/`).
    pub fn pinned(circuit: Tsp2Circuit) -> Result<Self, Tsp2VerifyError> {
        Self::from_pinned_key(circuit, circuit.pinned_key())
    }

    /// Accepts the key only if its digest is the one pinned for `circuit`.
    pub fn from_pinned_key(circuit: Tsp2Circuit, bytes: &[u8]) -> Result<Self, Tsp2VerifyError> {
        let key = VerifierKey::from_bytes(bytes).map_err(Tsp2VerifyError::MalformedKey)?;
        let digest = key.digest().map_err(Tsp2VerifyError::MalformedKey)?;
        if digest != circuit.pinned_key_digest() || key.shape.blinding != q1_profile().blinding {
            return Err(Tsp2VerifyError::UnpinnedKey);
        }
        Ok(Self { circuit, key })
    }

    pub const fn circuit(&self) -> Tsp2Circuit {
        self.circuit
    }

    /// Accepts exactly the canonical encoding of a Q1 proof for this statement digest. The
    /// public input is derived here, never taken from the proof.
    pub fn verify(&self, proof: &[u8], statement_digest: &[u8; STATEMENT_DIGEST_BYTES]) -> Result<(), Tsp2VerifyError> {
        if proof.len() > MAX_PROOF_BYTES {
            return Err(Tsp2VerifyError::MalformedProof("the proof is too long".to_owned()));
        }
        if proof.get(6..HEADER_BYTES) != Some(&PINNED_PROFILE_TAG[..]) {
            return Err(Tsp2VerifyError::MalformedProof("the proof belongs to another profile".to_owned()));
        }
        let profile = q1_profile();
        let decoded = decode_proof(proof, &profile).map_err(Tsp2VerifyError::MalformedProof)?;
        let public = public_words(statement_digest);
        let channel = &mut Shake256384Channel::default();
        let (shape, root) = (&self.key.shape, self.key.preprocessed_root);
        verify_gates_on::<Shake256384MerkleChannel>(shape, decoded, &public, profile, root, channel)
            .map_err(Tsp2VerifyError::Rejected)
    }
}

/// The circuit's public outputs: the digest as 16 little-endian 24-bit limbs, four per word, then
/// zero words.
fn public_words(digest: &[u8; STATEMENT_DIGEST_BYTES]) -> [QM31; PUBLIC_WORDS] {
    let mut words = [QM31::from_m31_array([M31::from_u32_unchecked(0); 4]); PUBLIC_WORDS];
    for (word, chunk) in words.iter_mut().zip(digest.as_chunks::<{ LIMBS_PER_WORD * LIMB_BYTES }>().0) {
        *word = QM31::from_m31_array(std::array::from_fn(|limb| {
            let bytes = &chunk[limb * LIMB_BYTES..(limb + 1) * LIMB_BYTES];
            M31::from_u32_unchecked(u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16))
        }));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_tag_is_the_tag_of_q1() {
        let mut header = Vec::from(&b"TSP2"[..]);
        header.extend_from_slice(&1_u16.to_le_bytes());
        header.extend_from_slice(&PINNED_PROFILE_TAG);
        let error = decode_proof(&header, &q1_profile()).expect_err("a header alone decodes");
        assert!(error.contains("malformed"), "the tag of Q1 is not the pinned one: {error}");
    }

    #[test]
    fn the_public_words_hold_the_digest_in_24_bit_limbs() {
        let digest: [u8; 48] = std::array::from_fn(|index| index as u8);
        let words = public_words(&digest);
        assert_eq!(words[0].to_m31_array().map(|limb| limb.0), [0x020100, 0x050403, 0x080706, 0x0b0a09]);
        assert_eq!(words[3].to_m31_array().map(|limb| limb.0), [0x262524, 0x292827, 0x2c2b2a, 0x2f2e2d]);
        assert!(words[4..].iter().all(|word| word.to_m31_array().iter().all(|limb| limb.0 == 0)));
    }
}
""")

# Merge the three hash sources into the verifier's hash module.
hash_source = read("hash/shake256.rs") + read("hash/shake256/merkle.rs") + read("hash/shake256/channel.rs")
hash_source = hash_source.replace("pub(super) ", "").replace("pub(in crate::hash) ", "pub(crate) ")
labels = between(hash_source, 'const PROFILE_LABEL: &[u8] = b"TSP2_STWO_SHAKE256_384_DIRECT_V1";', "const POW_NONCE_SEARCH_CHUNK: u64 = 1 << 20;")
digest = between(hash_source, "/// A 384-bit SHAKE256 digest.", "/// The persistent cache stores the SHAKE256-384 Merkle hashes already")
hasher = between(hash_source, "/// Stateful SHAKE256 leaf hasher for STWO's lifted Merkle tree.", "impl GrindOps<Shake256384Channel> for SimdBackend {")
hasher = replace(hasher, between(hasher, "    /// The same state, prepared for a search over many nonces.",
    "    fn pow_prefix(&self, n_bits: u32) -> Option<Shake256384Hash> {"), "")
hasher = replace(hasher, "SHAKE256_384_MIX_COMMITMENT_LABEL", "MIX_COMMITMENT_LABEL")
# Use fixed-size slices to satisfy the node workspace's Clippy rules.
hasher = replace(hasher, """            for coordinates in values.chunks_exact(4) {
                output.push(SecureField::from_m31_array(
                    coordinates.try_into().expect("four base-field coordinates"),
                ));""", """            for coordinates in values.as_chunks::<4>().0 {
                output.push(SecureField::from_m31_array(*coordinates));""")
hasher = replace(hasher, """        bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("four-byte word")))
            .collect()""", """        bytes.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect()""")
pow = between(hash_source, "fn pow_nonce_matches(prepared: &Shake256, n_bits: u32, nonce: u64) -> bool {", "fn shake_lifted_merkle_leaf(")
xof = hash_source[hash_source.index("fn start_xof(label: &[u8]) -> Shake256 {"):]
write("src/hash/mod.rs", "pub(crate) mod shake256;" + NL)
write("src/native/mod.rs", """pub(crate) mod blinding;
pub(crate) mod gates;
pub(crate) mod keccak;
pub(crate) mod lookups;
pub(crate) mod sha512;
""")
write("src/hash/shake256.rs", """//! The SHAKE256-384 transcript and Merkle hash, verifier side only.

use core::fmt;

use serde::{
    de::{SeqAccess, Visitor},
    ser::SerializeTuple,
    Deserialize, Serialize,
};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use stwo::core::{
    channel::{Channel, MerkleChannel},
    fields::{
        m31::{BaseField, P},
        qm31::SecureField,
    },
    vcs::hash::Hash,
    vcs_lifted::{Hasher, MerkleHasherLifted},
};

/// Fixed output width needed for 128-bit post-quantum collision resistance.
pub(crate) const SHAKE256_384_DIGEST_BYTES: usize = 48;

""" + labels + 'const MIX_COMMITMENT_LABEL: &[u8] = b"mix-commitment";' + NL + NL + digest + hasher + pow + xof)
# Format the generated verifier for the node workspace.
subprocess.run(["rustfmt", "--edition", "2024", *[path for path in WRITTEN if path.endswith(".rs")]], check=True)
print("written", OUT)
