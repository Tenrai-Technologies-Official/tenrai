//! SHAKE256-384 transcript and Merkle hash of the STARK.

use core::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_prover::{
    circuit_air::circuit_components::CircuitComponents,
    circuit_hash::compute_circuit_hash,
    prover::{BaseColumnPool, CircuitProof, LocalPreprocessedRoot, SimdBackend},
};
use circuit_verifier::{
    circuit_claim::{
        CircuitClaim, CircuitInteractionClaim, CircuitInteractionElements,
        column_log_sizes_per_tree, lookup_sum,
    },
    circuit_components::{N_COMPONENTS, PerComponent},
    statement::{INTERACTION_POW_BITS, all_circuit_components, circuit_component_log_sizes},
};
use circuits::{ivalue::NoValue, wrappers::U32Wrapper};
use rayon::prelude::*;
use serde::{
    Deserialize, Serialize,
    de::{SeqAccess, Visitor},
    ser::SerializeTuple,
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
#[cfg(test)]
use stwo::prover::{backend::CpuBackend, vcs_lifted::persistent::PersistentLiftedMerkleTree};
use stwo::{
    core::{
        channel::{Channel, MerkleChannel},
        fields::{
            m31::{BaseField, P},
            qm31::{QM31, SecureField},
        },
        pcs::{CommitmentSchemeVerifier, PcsConfig},
        poly::circle::CanonicCoset,
        proof::ExtendedStarkProof,
        proof_of_work::GrindOps,
        vcs::hash::Hash,
        vcs_lifted::{Hasher, MerkleHasherLifted, verifier::LEAF_SALT_WORDS},
    },
    prover::{
        CommitmentTreeProver,
        backend::{BackendForChannel, Col, ColumnOps},
        poly::circle::PolyOps,
        vcs_lifted::{
            ops::{LeafSalt, MerkleOpsLifted},
            persistent::{PersistentMerkleHashCodec, PersistentMerkleTreeError},
        },
    },
};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

#[cfg(test)]
use crate::balance::{BalanceWitness, build_assignment, build_topology};
use crate::{
    balance::BalanceBinding,
    balance::nominal_fri_config,
    hash::shake_x4::{NonceBatch, ShakeBatch, ShakeState},
    proof_profile::SHAKE256_384_MIX_COMMITMENT_LABEL,
};

mod merkle;
use merkle::*;
mod channel;
pub(crate) use channel::*;

/// Fixed output width needed for 128-bit post-quantum collision resistance.
pub(crate) const SHAKE256_384_DIGEST_BYTES: usize = 48;

const PROFILE_LABEL: &[u8] = b"TSP2_STWO_SHAKE256_384_DIRECT_V1";
const MERKLE_LEAF_LABEL: &[u8] = b"merkle-leaf";
const MERKLE_NODE_LABEL: &[u8] = b"merkle-node";
const HASH_U32S_LABEL: &[u8] = b"hash-u32s";
const HASH_U32S_DIGEST_LABEL: &[u8] = b"hash-u32s-digest";
const MIX_FELTS_LABEL: &[u8] = b"mix-felts";
const MIX_U32S_LABEL: &[u8] = b"mix-u32s";
const DRAW_U32S_LABEL: &[u8] = b"draw-u32s";
const POW_PREFIX_LABEL: &[u8] = b"pow-prefix";
const POW_NONCE_LABEL: &[u8] = b"pow-nonce";
const POW_NONCE_SEARCH_CHUNK: u64 = 1 << 20;
const POW_NONCE_CANCELLATION_INTERVAL: usize = 256;

const ENVELOPE_VERSION: u8 = 1;
const BACKEND_PROFILE: [u8; 16] = *b"TSP2-STWO-SHAKE1";
const COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND: u32 = 1;
const PERSISTENT_MERKLE_CODEC_ID: &[u8] = b"TSP2/SHAKE256-384-LiftedM31/V1";

pub(crate) fn full_static_pcs_storage_plan(
    cache: &circuit_common::preprocessed::PersistentPreprocessedCircuit,
) -> Result<circuit_prover::persistent_preprocessed_tree::PersistentStaticPcsStoragePlan, String> {
    circuit_prover::persistent_preprocessed_tree::PersistentPreprocessedPcsTreeFor::<
        Shake256384PersistentMerkleCodec,
    >::storage_plan(
        cache.metadata(),
        nominal_fri_config(cache.metadata().trace_log_size),
    )
    .map_err(|error| error.to_string())
}

/// A 384-bit SHAKE256 digest.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Shake256384Hash(pub(crate) [u8; SHAKE256_384_DIGEST_BYTES]);

impl Default for Shake256384Hash {
    fn default() -> Self {
        Self([0; SHAKE256_384_DIGEST_BYTES])
    }
}

impl Serialize for Shake256384Hash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut tuple = serializer.serialize_tuple(SHAKE256_384_DIGEST_BYTES)?;
        for byte in self.0 {
            tuple.serialize_element(&byte)?;
        }
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for Shake256384Hash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct HashVisitor;

        impl<'de> Visitor<'de> for HashVisitor {
            type Value = Shake256384Hash;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a {SHAKE256_384_DIGEST_BYTES}-byte SHAKE256-384 digest"
                )
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut bytes = [0_u8; SHAKE256_384_DIGEST_BYTES];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = sequence
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(index, &self))?;
                }
                if sequence.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(
                        SHAKE256_384_DIGEST_BYTES + 1,
                        &self,
                    ));
                }
                Ok(Shake256384Hash(bytes))
            }
        }

        deserializer.deserialize_tuple(SHAKE256_384_DIGEST_BYTES, HashVisitor)
    }
}

impl Shake256384Hash {
    const fn as_bytes(&self) -> &[u8; SHAKE256_384_DIGEST_BYTES] {
        &self.0
    }
}

impl fmt::Display for Shake256384Hash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Shake256384Hash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl Hash for Shake256384Hash {}

/// The persistent cache stores the SHAKE256-384 Merkle hashes already used by the direct
/// PCS. Its identifier is checked before a cache can be opened, so a different Merkle
/// hash can never be selected by local cache contents.
#[derive(Clone, Debug, Default)]
pub(crate) struct Shake256384PersistentMerkleCodec;

impl PersistentMerkleHashCodec for Shake256384PersistentMerkleCodec {
    type MerkleHasher = Shake256384MerkleHasher;

    const IDENTIFIER: &'static [u8] = PERSISTENT_MERKLE_CODEC_ID;
    const HASH_BYTES: usize = SHAKE256_384_DIGEST_BYTES;

    fn encode_hash(hash: &Shake256384Hash) -> Vec<u8> {
        hash.0.to_vec()
    }

    fn decode_hash(bytes: &[u8]) -> Result<Shake256384Hash, PersistentMerkleTreeError> {
        let bytes: [u8; SHAKE256_384_DIGEST_BYTES] = bytes.try_into().map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent SHAKE256-384 Merkle hash has the wrong length",
            )
        })?;
        Ok(Shake256384Hash(bytes))
    }
}

/// Stateful SHAKE256 leaf hasher for STWO's lifted Merkle tree.
#[derive(Clone)]
pub(crate) struct Shake256384MerkleHasher {
    state: Shake256,
}

impl fmt::Debug for Shake256384MerkleHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Shake256384MerkleHasher")
            .finish_non_exhaustive()
    }
}

impl Default for Shake256384MerkleHasher {
    fn default() -> Self {
        Self {
            state: start_xof(MERKLE_LEAF_LABEL),
        }
    }
}

impl Serialize for Shake256384MerkleHasher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_unit_struct("Shake256384MerkleHasher")
    }
}

impl<'de> Deserialize<'de> for Shake256384MerkleHasher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        <()>::deserialize(deserializer)?;
        Ok(Self::default())
    }
}

impl Hasher for Shake256384MerkleHasher {
    type Hash = Shake256384Hash;

    fn hash_u32s(words: &[u32]) -> Self::Hash {
        let mut state = start_xof(HASH_U32S_LABEL);
        state.update(&(words.len() as u64).to_le_bytes());
        for word in words {
            state.update(&word.to_le_bytes());
        }
        finish_xof(state)
    }

    fn hash_u32s_followed_by_digest(words: &[u32], digest: Self::Hash) -> Self::Hash {
        let mut state = start_xof(HASH_U32S_DIGEST_LABEL);
        state.update(&(words.len() as u64).to_le_bytes());
        for word in words {
            state.update(&word.to_le_bytes());
        }
        state.update(digest.as_bytes());
        finish_xof(state)
    }
}

impl MerkleHasherLifted for Shake256384MerkleHasher {
    fn hash_children((left, right): (Self::Hash, Self::Hash)) -> Self::Hash {
        let mut state = start_xof(MERKLE_NODE_LABEL);
        state.update(left.as_bytes());
        state.update(right.as_bytes());
        finish_xof(state)
    }

    fn update_leaf(&mut self, column_values: &[BaseField]) {
        for value in column_values {
            self.state.update(&value.0.to_le_bytes());
        }
    }

    fn finalize(self) -> Self::Hash {
        finish_xof(self.state)
    }
}

/// A 48-byte SHAKE256 Fiat-Shamir channel with independently labelled state
/// transitions.  Its field sampling uses rejection rather than reduction.
#[derive(Clone, Debug, Default)]
pub(crate) struct Shake256384Channel {
    digest: Shake256384Hash,
    n_draws: u64,
}

impl Shake256384Channel {
    fn update_digest(&mut self, digest: Shake256384Hash) {
        self.digest = digest;
        self.n_draws = 0;
    }

    fn transition(&mut self, label: &[u8], data: &[u8]) {
        let mut state = start_xof(label);
        state.update(self.digest.as_bytes());
        state.update(&(data.len() as u64).to_le_bytes());
        state.update(data);
        self.update_digest(finish_xof(state));
    }

    fn mix_commitment(&mut self, root: Shake256384Hash) {
        self.transition(SHAKE256_384_MIX_COMMITMENT_LABEL, root.as_bytes());
    }

    // The prefix is fixed for all nonce candidates in one proof-of-work search. Prepare it once,
    // while retaining the verifier grammar.
    fn pow_nonce_state(&self, n_bits: u32) -> Option<Shake256> {
        let prefixed = self.pow_prefix(n_bits)?;
        let mut state = start_xof(POW_NONCE_LABEL);
        state.update(prefixed.as_bytes());
        Some(state)
    }

    /// The same state, prepared for a search over many nonces.
    fn pow_nonce_batch(&self, n_bits: u32) -> Option<NonceBatch> {
        let prefixed = self.pow_prefix(n_bits)?;
        let mut state = labelled_state(POW_NONCE_LABEL);
        state.absorb(prefixed.as_bytes());
        Some(NonceBatch::new(&state))
    }

    fn pow_prefix(&self, n_bits: u32) -> Option<Shake256384Hash> {
        if n_bits > u128::BITS {
            return None;
        }
        let mut prefixed = start_xof(POW_PREFIX_LABEL);
        prefixed.update(self.digest.as_bytes());
        prefixed.update(&n_bits.to_le_bytes());
        Some(finish_xof(prefixed))
    }

    fn draw_base_felts(&mut self) -> [BaseField; 8] {
        let mut values = [BaseField::default(); 8];
        let mut filled = 0;
        while filled < values.len() {
            for word in self.draw_u32s() {
                if word < P {
                    values[filled] = BaseField::from_u32_unchecked(word);
                    filled += 1;
                    if filled == values.len() {
                        break;
                    }
                }
            }
        }
        values
    }
}

impl Channel for Shake256384Channel {
    const BYTES_PER_HASH: usize = SHAKE256_384_DIGEST_BYTES;

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        self.pow_nonce_state(n_bits)
            .is_some_and(|state| pow_nonce_matches(&state, n_bits, nonce))
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        let mut bytes = Vec::with_capacity(std::mem::size_of_val(data));
        for word in data {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        self.transition(MIX_U32S_LABEL, &bytes);
    }

    fn mix_felts(&mut self, felts: &[SecureField]) {
        let mut bytes = Vec::with_capacity(felts.len() * 16);
        for felt in felts {
            for coordinate in felt.to_m31_array() {
                bytes.extend_from_slice(&coordinate.0.to_le_bytes());
            }
        }
        self.transition(MIX_FELTS_LABEL, &bytes);
    }

    fn mix_u64(&mut self, value: u64) {
        self.mix_u32s(&[value as u32, (value >> 32) as u32]);
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        let values = self.draw_base_felts();
        SecureField::from_m31_array(values[..4].try_into().expect("fixed field width"))
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        let mut output = Vec::with_capacity(n_felts);
        while output.len() < n_felts {
            let values = self.draw_base_felts();
            for coordinates in values.chunks_exact(4) {
                output.push(SecureField::from_m31_array(
                    coordinates.try_into().expect("four base-field coordinates"),
                ));
                if output.len() == n_felts {
                    break;
                }
            }
        }
        output
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        let mut state = start_xof(DRAW_U32S_LABEL);
        state.update(self.digest.as_bytes());
        state.update(&self.n_draws.to_le_bytes());
        self.n_draws = self
            .n_draws
            .checked_add(1)
            .expect("SHAKE channel draw counter overflow");
        let bytes = finish_xof(state).0;
        bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("four-byte word")))
            .collect()
    }
}

/// Couples SHAKE256-384 Merkle commitments and the SHAKE256-384 transcript.
#[derive(Default)]
pub(crate) struct Shake256384MerkleChannel;

impl MerkleChannel for Shake256384MerkleChannel {
    type C = Shake256384Channel;
    type H = Shake256384MerkleHasher;

    fn mix_hash(channel: &mut Self::C, hash: Shake256384Hash) {
        channel.mix_commitment(hash);
    }
}

impl GrindOps<Shake256384Channel> for SimdBackend {
    fn grind(channel: &Shake256384Channel, pow_bits: u32) -> u64 {
        let batch = channel
            .pow_nonce_batch(pow_bits)
            .expect("SHAKE proof-of-work difficulty exceeds the nonce digest width");
        let workers = search_workers();
        #[cfg(test)]
        let measurement_started =
            std::env::var_os("TSP2_SHAKE_GRIND_METRICS").map(|_| std::time::Instant::now());
        let nonce = deterministic_parallel_pow_nonce(&batch, pow_bits, workers);
        #[cfg(test)]
        if let Some(measurement_started) = measurement_started {
            eprintln!(
                "TSP2_SHAKE_GRIND pow_bits={pow_bits} workers={workers} nonce={nonce} elapsed_ms={}",
                measurement_started.elapsed().as_millis(),
            );
        }
        nonce
    }
}

#[cfg(test)]
mod tests;
