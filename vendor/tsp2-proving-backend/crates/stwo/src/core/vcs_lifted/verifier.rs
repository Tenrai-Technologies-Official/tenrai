use hashbrown::HashMap;
use hashbrown::hash_map::Entry;
use itertools::Itertools;
use serde::{Deserialize, Serialize};
use std_shims::{Vec, vec};
use thiserror::Error;

use crate::core::ColumnVec;
use crate::core::fields::m31::BaseField;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;

/// The log number of consecutive QM31s packed into a single Merkle leaf.
///
/// When FRI layers are skipped, adjacent evaluation points are grouped into chunks of
/// `2^LOG_PACKED_LEAF_SIZE` and hashed together, reducing the number of Merkle tree leaves.
pub const LOG_PACKED_LEAF_SIZE: u32 = 2;
pub const PACKED_LEAF_SIZE: usize = 1 << LOG_PACKED_LEAF_SIZE;

/// Field words of the salt that a hiding tree hashes after the column values of a leaf.
pub const LEAF_SALT_WORDS: usize = 9;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Default)]
pub struct MerkleDecommitmentLifted<H: MerkleHasherLifted> {
    /// Hash values that the verifier needs but cannot deduce from previous computations, in the
    /// order they are needed.
    pub hash_witness: Vec<H::Hash>,
    /// Salt words of the opened leaves of a hiding tree, by increasing position.
    #[serde(default)]
    pub leaf_salts: Vec<BaseField>,
}

impl<H: MerkleHasherLifted> MerkleDecommitmentLifted<H> {
    pub const fn empty() -> Self {
        Self { hash_witness: Vec::new(), leaf_salts: Vec::new() }
    }
}

/// Auxiliary data for Merkle decommitment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MerkleDecommitmentLiftedAux<H: MerkleHasherLifted> {
    /// For each layer, a map from node index to its hash value.
    pub all_node_values: Vec<HashMap<usize, H::Hash>>,
}

pub struct ExtendedMerkleDecommitmentLifted<H: MerkleHasherLifted> {
    pub decommitment: MerkleDecommitmentLifted<H>,
    pub aux: MerkleDecommitmentLiftedAux<H>,
}

/// The verifier part of the vector commitment scheme.
// TODO(Leo): the fields column_log_sizes contains more information than needed for implementing a
// merkle verifier (knowing the max and length of column_log_sizes is enough). However, this info is
// needed by the pcs and storing it here makes integration easier. Consider refactoring the API.
pub struct MerkleVerifierLifted<H: MerkleHasherLifted> {
    /// The commitment value.
    pub root: H::Hash,
    /// A vector containing the log sizes of the columns that were committed, in the order they
    /// were sent to the MerkleProver (i.e. before sorting).
    pub column_log_sizes: Vec<u32>,
    /// The height of the Merkle tree: the lifting log size, which must be at least the largest
    /// committed column's log size, and 0 when no columns were committed — the prover commits an
    /// empty tree as a single hash of no data.
    pub height: u32,
    /// Every leaf carries [`LEAF_SALT_WORDS`] salt words after its values.
    pub salted: bool,
}

impl<H: MerkleHasherLifted> MerkleVerifierLifted<H> {
    pub fn new(root: H::Hash, column_log_sizes: Vec<u32>, lifting_log_size: u32) -> Self {
        match column_log_sizes.iter().copied().max() {
            Some(max_column_log_size) => {
                assert!(
                    lifting_log_size >= max_column_log_size,
                    "lifting_log_size (= {lifting_log_size}) < max_column_log_size (= \
                     {max_column_log_size})"
                );
            }
            None => assert!(
                lifting_log_size == 0,
                "lifting_log_size must be 0 when no columns are committed"
            ),
        };

        Self { root, column_log_sizes, height: lifting_log_size, salted: false }
    }

    /// Verifies the decommitment of the columns.
    ///
    /// Returns `Ok(())` if the decommitment is successfully verified (including
    /// the case in which no columns were committed).
    ///
    /// # Arguments
    ///
    /// * `query_positions` - Indices of the query positions (assumed to be in range `[0,
    ///   2^max_log_size)` where max_log_size is the log size of the largest column). Note that the
    ///   positions are not necessarily sorted and may contain duplicates.
    /// * `queried_values` - A vector of queried values according to the order in
    ///   [`MerkleProver::decommit()`].
    /// * `decommitment` - The decommitment object containing the hash witness.
    ///
    /// # Errors
    ///
    /// Returns an error if any of the following conditions are met:
    ///
    /// * The witness is too long (not fully consumed).
    /// * The witness is too short (missing values).
    /// * The computed root does not match the expected root.
    ///
    /// # Note
    ///
    /// In the current implementation, the Merkle verifier expects a full row of values for each
    /// query. This means that the vector of queried values will contain redundancies: whenever
    /// two query positions map to the same index in a smaller column in the trace, the value at
    /// that index is sent twice.
    pub fn verify(
        &self,
        query_positions: &[usize],
        queried_values: ColumnVec<Vec<BaseField>>,
        decommitment: MerkleDecommitmentLifted<H>,
    ) -> Result<(), MerkleVerificationError> {
        if self.height == 0 {
            // The prover represents an empty tree by the hash of an empty leaf. A
            // height-zero tree with columns is unsupported by its leaf builder.
            if !self.column_log_sizes.is_empty() || !queried_values.is_empty() {
                return Err(MerkleVerificationError::InvalidColumnShape);
            }
            if !decommitment.hash_witness.is_empty() {
                return Err(MerkleVerificationError::WitnessTooLong);
            }
            if self.salted || !decommitment.leaf_salts.is_empty() {
                return Err(MerkleVerificationError::InvalidLeafSalts);
            }
            if H::default().finalize() != self.root {
                return Err(MerkleVerificationError::RootMismatch);
            }
            return Ok(());
        };
        // Proof data is untrusted: reject malformed shapes and positions rather than
        // panicking or allowing high position bits to alias a valid Merkle path.
        if queried_values.len() != self.column_log_sizes.len()
            || queried_values.iter().any(|values| values.len() != query_positions.len())
        {
            return Err(MerkleVerificationError::InvalidColumnShape);
        }
        let domain_size = 1usize
            .checked_shl(self.height)
            .ok_or(MerkleVerificationError::InvalidQueryPositions)?;
        if query_positions.is_empty() || query_positions.iter().any(|&pos| pos >= domain_size) {
            return Err(MerkleVerificationError::InvalidQueryPositions);
        }

        // Sort the queried values in ascending order by column log size.
        let queried_values_sorted_by_log_size = queried_values
            .into_iter()
            .zip_eq(self.column_log_sizes.iter())
            .sorted_by_key(|(_, col_log_size)| *col_log_size)
            .map(|(vals, _)| vals)
            .collect_vec();

        // Dedup the query positions and the associated queried values.
        let mut positions_and_values: HashMap<usize, Vec<BaseField>> = Default::default();
        for (idx, pos) in query_positions.iter().enumerate() {
            let values = queried_values_sorted_by_log_size
                .iter()
                .map(|col_vals| col_vals[idx])
                .collect_vec();
            match positions_and_values.entry(*pos) {
                // If we encounter `pos` for the first time, we insert the queried values.
                Entry::Vacant(entry) => {
                    entry.insert(values);
                }
                // Otherwise, we check that the queried values are equal to what's already in the
                // map.
                Entry::Occupied(entry) => {
                    let old_values = entry.get();
                    if old_values != &values {
                        return Err(MerkleVerificationError::InconsistentQueryValues);
                    }
                }
            }
        }

        // Pairs `(query_position, leaf_values)` in ascending position order; the hash map
        // already removed repeated positions.
        let leaves = positions_and_values.into_iter().sorted_by_key(|(pos, _)| *pos).collect_vec();
        let salt_words = if self.salted { LEAF_SALT_WORDS } else { 0 };
        if decommitment.leaf_salts.len() != leaves.len() * salt_words {
            return Err(MerkleVerificationError::InvalidLeafSalts);
        }
        let mut prev_layer_hashes: Vec<(usize, H::Hash)> = leaves
            .into_iter()
            .enumerate()
            .map(|(index, (pos, values))| {
                let mut hasher = H::default();
                hasher.update_leaf(&values);
                if salt_words > 0 {
                    let salt =
                        &decommitment.leaf_salts[index * salt_words..(index + 1) * salt_words];
                    hasher.update_leaf(salt);
                }
                (pos, hasher.finalize())
            })
            .collect();

        let mut hash_witness = decommitment.hash_witness.into_iter();
        // Verify inner layers
        for _ in 0..self.height {
            let mut curr_layer_hashes: Vec<(usize, H::Hash)> = vec![];
            // Chunk the previous layer by siblings.
            for chunk in prev_layer_hashes.as_slice().chunk_by(|a, b| a.0 ^ 1 == b.0) {
                // If `chunk` has length 1, we need to fetch the brother of `hash_0` from the
                // witness.
                let (idx_0, hash_0) = chunk[0];
                let children = if chunk.len() == 1 {
                    let witness =
                        hash_witness.next().ok_or(MerkleVerificationError::WitnessTooShort)?;
                    match idx_0 & 1 {
                        0 => (hash_0, witness),
                        1 => (witness, hash_0),
                        _ => unreachable!(),
                    }
                } else {
                    let (_, hash_1) = chunk[1];
                    (hash_0, hash_1)
                };

                curr_layer_hashes.push((idx_0 >> 1, H::hash_children(children)));
            }
            prev_layer_hashes = curr_layer_hashes;
        }
        // Check that the witness has been consumed.
        if hash_witness.next().is_some() {
            return Err(MerkleVerificationError::WitnessTooLong);
        }

        let [(root_index, computed_root)] = prev_layer_hashes.as_slice() else {
            return Err(MerkleVerificationError::InvalidQueryPositions);
        };
        if *root_index != 0 {
            return Err(MerkleVerificationError::InvalidQueryPositions);
        }
        if *computed_root != self.root {
            return Err(MerkleVerificationError::RootMismatch);
        }

        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MerkleVerificationError {
    #[error("Invalid column shape.")]
    InvalidColumnShape,
    #[error("Invalid query positions.")]
    InvalidQueryPositions,
    #[error("Inconsistent values for a repeated query position.")]
    InconsistentQueryValues,
    #[error("Witness is too short.")]
    WitnessTooShort,
    #[error("Witness is too long.")]
    WitnessTooLong,
    #[error("Root mismatch.")]
    RootMismatch,
    #[error("Leaf salts do not match the tree.")]
    InvalidLeafSalts,
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    use num_traits::Zero;
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};

    use crate::core::fields::m31::BaseField;
    use crate::core::vcs::blake2_hash::Blake2sHash;
    use crate::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
    use crate::core::vcs_lifted::test_utils::prepare_merkle;
    use crate::core::vcs_lifted::verifier::{
        MerkleDecommitmentLifted, MerkleVerificationError, MerkleVerifierLifted,
    };
    use crate::prover::backend::CpuBackend;
    use crate::prover::vcs_lifted::prover::MerkleProverLifted;

    #[test]
    fn test_merkle_success() {
        let (queries, decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();

        verifier.verify(&queries, values, decommitment).unwrap();
    }

    #[test]
    fn empty_merkle_tree_checks_root_and_rejects_unexpected_data() {
        let tree = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(vec![], 0, 0);
        let root = tree.root();
        let verifier = MerkleVerifierLifted::<Blake2sMerkleHasher>::new(root, vec![], 0);
        // Query positions may belong to the larger trace tree; an empty tree has no values.
        assert_eq!(verifier.verify(&[0, 9], vec![], MerkleDecommitmentLifted::empty()), Ok(()));

        let mut wrong_root = root;
        wrong_root.0[0] ^= 1;
        let wrong = MerkleVerifierLifted::<Blake2sMerkleHasher>::new(wrong_root, vec![], 0);
        assert_eq!(
            wrong.verify(&[0], vec![], MerkleDecommitmentLifted::empty()),
            Err(MerkleVerificationError::RootMismatch)
        );
        assert_eq!(
            verifier.verify(
                &[0],
                vec![],
                MerkleDecommitmentLifted { hash_witness: vec![root], leaf_salts: Vec::new() },
            ),
            Err(MerkleVerificationError::WitnessTooLong)
        );
        assert_eq!(
            verifier.verify(&[0], vec![vec![BaseField::zero()]], MerkleDecommitmentLifted::empty()),
            Err(MerkleVerificationError::InvalidColumnShape)
        );
        let unsupported = MerkleVerifierLifted::<Blake2sMerkleHasher>::new(root, vec![0], 0);
        assert_eq!(
            unsupported.verify(
                &[0],
                vec![vec![BaseField::zero()]],
                MerkleDecommitmentLifted::empty()
            ),
            Err(MerkleVerificationError::InvalidColumnShape)
        );
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn test_merkle_success_poseidon() {
        use crate::core::vcs_lifted::poseidon252_merkle::Poseidon252MerkleHasher;
        let (queries, decommitment, values, verifier) = prepare_merkle::<Poseidon252MerkleHasher>();
        verifier.verify(&queries, values, decommitment).unwrap();
    }

    #[test]
    fn test_merkle_invalid_witness() {
        let (queries, mut decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();
        decommitment.hash_witness[4] = Blake2sHash::default();

        assert_eq!(
            verifier.verify(&queries, values, decommitment).unwrap_err(),
            MerkleVerificationError::RootMismatch
        );
    }

    #[test]
    fn test_merkle_invalid_witness_poseidon() {
        let (queries, mut decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();
        decommitment.hash_witness[4] = Blake2sHash::default();

        assert_eq!(
            verifier.verify(&queries, values, decommitment).unwrap_err(),
            MerkleVerificationError::RootMismatch
        );
    }

    #[test]
    fn test_merkle_invalid_value() {
        let (queries, decommitment, mut values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();
        values[0][2] = BaseField::zero();

        assert_eq!(
            verifier.verify(&queries, values, decommitment).unwrap_err(),
            MerkleVerificationError::RootMismatch
        );
    }

    #[test]
    fn test_merkle_witness_too_short() {
        let (queries, mut decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();
        decommitment.hash_witness.pop();

        assert_eq!(
            verifier.verify(&queries, values, decommitment).unwrap_err(),
            MerkleVerificationError::WitnessTooShort
        );
    }

    #[test]
    fn test_merkle_witness_too_long() {
        let (queries, mut decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();
        decommitment.hash_witness.push(Blake2sHash::default());

        assert_eq!(
            verifier.verify(&queries, values, decommitment).unwrap_err(),
            MerkleVerificationError::WitnessTooLong
        );
    }

    #[test]
    fn test_merkle_unsorted_and_duplicate_query_positions() {
        let mut rng = SmallRng::seed_from_u64(42);
        let log_sizes = vec![3, 4, 3];
        let cols: Vec<Vec<BaseField>> = log_sizes
            .iter()
            .map(|&log_size| {
                (0..(1 << log_size))
                    .map(|_| BaseField::from(rng.random_range(1..(1u32 << 30))))
                    .collect()
            })
            .collect();
        let max_log_size = *log_sizes.iter().max().unwrap();

        let merkle = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            cols.iter().collect(),
            max_log_size,
            0,
        );

        // Queries given out of order with a duplicate.
        let queries = vec![13, 3, 7, 3, 1];
        let (values, decommitment) = merkle.decommit(&queries, cols.iter().collect());
        let verifier = MerkleVerifierLifted::new(merkle.root(), log_sizes, max_log_size);
        verifier.verify(&queries, values, decommitment.decommitment).unwrap();
    }

    #[test]
    fn malformed_merkle_queries_are_rejected_without_panicking() {
        let (queries, decommitment, values, verifier) = prepare_merkle::<Blake2sMerkleHasher>();

        let mut missing_column = values.clone();
        missing_column.pop();
        assert_eq!(
            verifier.verify(&queries, missing_column, decommitment.clone()),
            Err(MerkleVerificationError::InvalidColumnShape)
        );
        let mut missing_value = values.clone();
        missing_value[0].pop();
        assert_eq!(
            verifier.verify(&queries, missing_value, decommitment.clone()),
            Err(MerkleVerificationError::InvalidColumnShape)
        );
        let out_of_range: Vec<_> =
            queries.iter().map(|pos| pos + (1usize << verifier.height)).collect();
        assert_eq!(
            verifier.verify(&out_of_range, values.clone(), decommitment.clone()),
            Err(MerkleVerificationError::InvalidQueryPositions)
        );
        let empty_values = vec![vec![]; values.len()];
        assert_eq!(
            verifier.verify(&[], empty_values, decommitment.clone()),
            Err(MerkleVerificationError::InvalidQueryPositions)
        );

        let mut repeated_queries = queries.clone();
        repeated_queries.push(queries[0]);
        let mut inconsistent_values = values.clone();
        for column in &mut inconsistent_values {
            column.push(column[0]);
        }
        inconsistent_values[0][queries.len()] += BaseField::from(1);
        assert_eq!(
            verifier.verify(&repeated_queries, inconsistent_values, decommitment),
            Err(MerkleVerificationError::InconsistentQueryValues)
        );
    }
}
