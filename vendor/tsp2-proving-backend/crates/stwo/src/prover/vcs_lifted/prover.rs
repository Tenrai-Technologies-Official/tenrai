use hashbrown::HashMap;
use itertools::Itertools;
use tracing::{Level, span};

use std::sync::Arc;

use super::ops::{LeafSalt, MerkleOpsLifted};
use crate::core::ColumnVec;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SECURE_EXTENSION_DEGREE;
use crate::core::vcs_lifted::hasher::Hasher;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::{
    ExtendedMerkleDecommitmentLifted, LEAF_SALT_WORDS, MerkleDecommitmentLifted,
    MerkleDecommitmentLiftedAux,
};
use crate::prover::backend::{Col, Column};

/// The salt of a hiding tree; it never leaves the prover except for opened leaves.
#[derive(Clone)]
pub struct SaltSource(pub Arc<dyn LeafSalt>);

impl core::fmt::Debug for SaltSource {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SaltSource")
    }
}

/// Represents the prover side of a Merkle commitment scheme.
#[derive(Debug)]
pub struct MerkleProverLifted<B: MerkleOpsLifted<H>, H: MerkleHasherLifted> {
    /// Layers of the Merkle tree, sorted by increasing length.
    /// The first layer is a column of length 1, containing the root commitment.
    pub layers: Vec<Col<B, H::Hash>>,
    /// Lowest levels left out of `layers`; decommitting recomputes the parts it needs.
    pub omitted_levels: u32,
    /// Present for a hiding tree, whose leaves hash a salt after their values.
    pub salt: Option<SaltSource>,
}

impl<B: MerkleOpsLifted<H>, H: MerkleHasherLifted> MerkleProverLifted<B, H> {
    /// Commits to columns.
    /// Columns must be of power of 2 sizes, not necessarily sorted by length.
    ///
    /// # Arguments
    ///
    /// * `columns` - A vector of references to columns.
    ///
    /// # Returns
    ///
    /// A new instance of `MerkleProverLifted` with the committed layers.
    pub fn commit(
        columns: Vec<&Col<B, BaseField>>,
        lifting_log_size: u32,
        log_rows_per_leaf: u32,
    ) -> Self {
        let _span = span!(Level::TRACE, "Merkle", class = "MerkleCommitment").entered();
        if columns.is_empty() {
            // An empty tree is not lifted: it is committed as a single hash of no data, so its
            // height is 0 and the caller has to name that height. `MerkleVerifierLifted::new`
            // asserts the same, so a nonzero size here would be a tree the verifier rejects.
            assert!(
                lifting_log_size == 0,
                "lifting_log_size must be 0 when no columns are committed"
            );
            let layers = vec![B::build_leaves(&[], lifting_log_size)];
            return Self { layers, omitted_levels: 0, salt: None };
        }

        let mut layers: Vec<Col<B, H::Hash>> = Vec::new();
        // We enter this branch only during FRI commit phase, in which we commit 4 columns of the
        // same size. In particular, we don't need to sort the columns by size.
        if log_rows_per_leaf > 0 {
            // TODO(Leo): add support for higher log_rows_per_leaf sizes.
            assert_eq!(
                log_rows_per_leaf, 2,
                "Leaf packing is only supported for log_rows_per_leaf = 2."
            );
            let columns: [&Col<B, BaseField>; SECURE_EXTENSION_DEGREE] =
                columns.try_into().unwrap();
            let packed_columns = B::pack_leaves_input(&columns);
            let max_log_size = packed_columns[0].len().ilog2();
            assert!(lifting_log_size >= max_log_size);
            layers.push(B::build_leaves(&packed_columns.iter().collect_vec(), lifting_log_size));
        } else {
            let sorted_columns = columns.into_iter().sorted_by_key(|c| c.len()).collect_vec();
            let max_log_size = sorted_columns.last().unwrap().len().ilog2();
            assert!(lifting_log_size >= max_log_size, "{lifting_log_size} < {max_log_size}");
            layers.push(B::build_leaves(&sorted_columns, lifting_log_size));
        }

        (0..lifting_log_size).for_each(|_| {
            layers.push(B::build_next_layer(layers.last().unwrap()));
        });
        layers.reverse();

        Self { layers, omitted_levels: 0, salt: None }
    }

    /// Commits to columns like [`Self::commit`] without keeping the lowest
    /// `omitted_levels` levels of the tree. The root and every decommitment are
    /// the same; only the columns must be kept and passed to the decommitment.
    pub fn commit_capped(
        columns: Vec<&Col<B, BaseField>>,
        lifting_log_size: u32,
        omitted_levels: u32,
    ) -> Self {
        Self::commit_salted(columns, lifting_log_size, omitted_levels, None)
    }

    /// [`Self::commit_capped`] for a hiding tree when `salt` is present.
    pub fn commit_salted(
        columns: Vec<&Col<B, BaseField>>,
        lifting_log_size: u32,
        omitted_levels: u32,
        salt: Option<SaltSource>,
    ) -> Self {
        let omitted_levels = omitted_levels.min(lifting_log_size);
        if columns.is_empty() || (omitted_levels == 0 && salt.is_none()) {
            assert!(salt.is_none(), "an empty tree has no leaves to salt");
            return Self::commit(columns, lifting_log_size, 0);
        }
        let sorted_columns = columns.into_iter().sorted_by_key(|c| c.len()).collect_vec();
        let max_log_size = sorted_columns.last().unwrap().len().ilog2();
        assert!(lifting_log_size >= max_log_size, "{lifting_log_size} < {max_log_size}");
        let source = salt.as_ref().map(|salt| salt.0.as_ref());
        let mut layers = vec![B::build_capped_layer_salted(
            &sorted_columns,
            lifting_log_size,
            omitted_levels,
            source,
        )];
        (omitted_levels..lifting_log_size).for_each(|_| {
            layers.push(B::build_next_layer(layers.last().unwrap()));
        });
        layers.reverse();
        Self { layers, omitted_levels, salt }
    }

    pub fn height(&self) -> u32 {
        u32::try_from(self.layers.len() - 1).expect("Merkle tree height must fit u32")
            + self.omitted_levels
    }

    /// The omitted nodes below the stored layers for the subtrees of `positions`,
    /// keyed by level and index.
    fn recompute_omitted(
        &self,
        positions: &[usize],
        columns: &[&Col<B, BaseField>],
    ) -> HashMap<(usize, usize), <H as Hasher>::Hash> {
        let mut nodes = HashMap::new();
        if self.omitted_levels == 0 {
            return nodes;
        }
        let height = self.height();
        let sorted_columns = columns.iter().copied().sorted_by_key(|c| c.len()).collect_vec();
        let omitted = self.omitted_levels as usize;
        let subtrees = positions.iter().map(|position| position >> omitted).dedup();
        let salt = self.salt.as_ref().map(|salt| salt.0.as_ref());
        for subtree in subtrees {
            let first = subtree << omitted;
            let rows = first..first + (1 << omitted);
            let mut layer = B::build_leaf_range_salted(&sorted_columns, height, rows, salt);
            for up in 0..omitted {
                let level = height as usize - up;
                for (index, hash) in layer.iter().enumerate() {
                    nodes.insert((level, (first >> up) + index), *hash);
                }
                layer = layer
                    .chunks_exact(2)
                    .map(|pair| H::hash_children((pair[0], pair[1])))
                    .collect();
            }
        }
        nodes
    }

    /// Decommits to columns on the given queries.
    /// Queries are given as indices to the largest column.
    ///
    /// # Arguments
    ///
    /// * `query_positions` - Vector containing the positions of the queries. Note that the
    ///   positions are not necessarily sorted and may contain duplicates.
    /// * `columns` - A vector of references to columns.
    ///
    /// # Returns
    ///
    /// A tuple containing:
    /// * A vector `v` of queried values, where `v[col_idx][pos_idx]` contains the evaluation of the
    ///   `col_idx`-th column at the `query_position[pos_idx]` position.
    /// * A `MerkleDecommitment` containing the hash witness.
    pub fn decommit(
        &self,
        query_positions: &[usize],
        columns: Vec<&Col<B, BaseField>>,
    ) -> (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<H>) {
        // Prepare output buffers.
        let mut queried_values: ColumnVec<Vec<BaseField>> = vec![];
        let mut decommitment = MerkleDecommitmentLifted::<H>::default();
        let mut all_node_values: Vec<HashMap<usize, <H as Hasher>::Hash>> = vec![];

        // Compute the queried values.
        let max_log_size = self.height() as usize;
        for col in columns.iter() {
            let log_size = col.len().ilog2() as usize;
            let shift = max_log_size - log_size;
            let res: Vec<_> = query_positions
                .iter()
                .map(|pos| col.at((pos >> (shift + 1) << 1) + (pos & 1)))
                .collect();
            queried_values.push(res);
        }

        let mut prev_layer_queries: Vec<usize> =
            query_positions.iter().copied().sorted().dedup().collect();
        let omitted_nodes = self.recompute_omitted(&prev_layer_queries, &columns);
        if let Some(salt) = &self.salt {
            for &position in &prev_layer_queries {
                let words = salt.0.salts(position..position + 1);
                assert_eq!(words.len(), LEAF_SALT_WORDS, "a salt has a fixed number of words");
                decommitment.leaf_salts.extend(words);
            }
        }
        // The largest log size of a layer is equal to the tree height. We start iterating
        // from the layer of log size `height - 1` so that we always have a previous
        // layer available for the computation.
        for layer_log_size in (0..max_log_size).rev() {
            let mut all_node_values_for_layer = HashMap::<usize, <H as Hasher>::Hash>::new();
            // Prepare write buffer for queries to the current layer. This will propagate to the
            // next layer.
            let mut curr_layer_queries: Vec<usize> = vec![];

            // Each layer node is a hash of column values as previous layer hashes.
            // Prepare the previous layer hashes to read from.
            let prev_layer = layer_log_size + 1;
            let prev_layer_hash = |index: usize| match self.layers.get(prev_layer) {
                Some(layer) => layer.at(index),
                None => omitted_nodes[&(prev_layer, index)],
            };
            // All chunks have either length 1 (only one child is present) or 2 (both children are
            // present).
            for queries_chunk in prev_layer_queries.as_slice().chunk_by(|a, b| a ^ 1 == *b) {
                let first = queries_chunk[0];
                // If the brother of `first` was not queried before, add its hash to the witness.
                if queries_chunk.len() == 1 {
                    decommitment.hash_witness.push(prev_layer_hash(first ^ 1))
                }
                let curr_index = first >> 1;
                curr_layer_queries.push(curr_index);

                // Add the previous layer hashes to all_node_values.
                all_node_values_for_layer.insert(2 * curr_index, prev_layer_hash(2 * curr_index));
                all_node_values_for_layer
                    .insert(2 * curr_index + 1, prev_layer_hash(2 * curr_index + 1));
            }
            // Propagate queries to the next layer.
            prev_layer_queries = curr_layer_queries;

            all_node_values.push(all_node_values_for_layer);
        }
        (
            queried_values,
            ExtendedMerkleDecommitmentLifted {
                decommitment,
                aux: MerkleDecommitmentLiftedAux { all_node_values },
            },
        )
    }

    pub fn root(&self) -> H::Hash {
        self.layers.first().unwrap().at(0)
    }
}

#[cfg(test)]
mod test {
    use num_traits::Zero;

    use super::*;
    use crate::core::fields::m31::M31;
    use crate::core::poly::circle::CanonicCoset;
    use crate::core::vcs::blake2_hash::{Blake2sHash, Blake2sHasher};
    use crate::core::vcs::blake2_merkle::Blake2sMerkleHasher as Blake2sMerkleHasherCurrent;
    use crate::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
    use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
    use crate::core::vcs_lifted::test_utils::lift_poly;
    use crate::prover::backend::CpuBackend;
    use crate::prover::backend::cpu::CpuCirclePoly;
    use crate::prover::vcs::prover::MerkleProver;

    #[test]
    fn test_empty_cols() {
        // Check Merkle commitment on empty columns.
        let mixed_degree_merkle_prover =
            MerkleProver::<CpuBackend, Blake2sMerkleHasherCurrent>::commit(vec![]);
        let lifted_merkle_prover =
            MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(vec![], 0, 0);
        assert_eq!(mixed_degree_merkle_prover.layers, lifted_merkle_prover.layers);
    }

    fn prepare_merkle() -> (Vec<Vec<BaseField>>, MerkleProverLifted<CpuBackend, Blake2sHasher>) {
        let max_log_size = 4;
        let columns: Vec<Vec<BaseField>> = (2..=max_log_size)
            .map(|i| (0..1 << i).map(M31::from_u32_unchecked).collect())
            .collect();
        let merkle_prover = MerkleProverLifted::<CpuBackend, Blake2sHasher>::commit(
            columns.iter().collect(),
            max_log_size,
            0,
        );
        (columns, merkle_prover)
    }

    /// Computes the existing lifted Blake2s leaf/root layout with one source
    /// row at a time.  This deliberately exercises the same lifted-index rule
    /// as `MerkleProverLifted`; it is the reference boundary for a later
    /// file-backed source, not a distinct commitment scheme.
    fn streaming_lifted_blake2s_root(
        columns: &[Vec<BaseField>],
        lifting_log_size: u32,
    ) -> Blake2sHash {
        assert!(!columns.is_empty());
        assert!(
            columns.iter().all(|column| { column.len() >= 2 && column.len().is_power_of_two() })
        );
        assert!(columns.windows(2).all(|pair| pair[0].len() <= pair[1].len()));
        let max_log_size = columns.last().unwrap().len().ilog2();
        assert!(lifting_log_size >= max_log_size);
        let leaf_count = 1_usize.checked_shl(lifting_log_size).unwrap();
        let mut pending = vec![None; lifting_log_size as usize + 1];

        for leaf in 0..leaf_count {
            let mut hasher = Blake2sMerkleHasher::default();
            for column in columns {
                let column_log_size = column.len().ilog2();
                let log_ratio = lifting_log_size - column_log_size;
                let source = (leaf >> (log_ratio + 1) << 1) + (leaf & 1);
                hasher.update_leaf(&[column[source]]);
            }

            let mut node = hasher.finalize();
            let mut level = 0;
            loop {
                match pending[level].take() {
                    Some(left) => {
                        node = Blake2sMerkleHasher::hash_children((left, node));
                        level += 1;
                    }
                    None => {
                        pending[level] = Some(node);
                        break;
                    }
                }
            }
        }

        assert!(pending[..lifting_log_size as usize].iter().all(Option::is_none));
        pending[lifting_log_size as usize].take().unwrap()
    }

    #[test]
    fn test_lifted_merkle_leaves() {
        let (_, merkle_prover) = prepare_merkle();
        let leaves = &merkle_prover.layers.last().unwrap();

        // Compute the expected first leaf.
        let mut hasher = Blake2sHasher::default();
        let data = [0u8; 12];
        hasher.update(&data);
        assert_eq!(hasher.finalize(), leaves[0]);

        // Compute the expected fifth leaf.
        let mut hasher = Blake2sHasher::default();
        let mut data = Vec::new();
        data.extend(0_u32.to_le_bytes());
        data.extend(2_u32.to_le_bytes());
        data.extend(4_u32.to_le_bytes());
        hasher.update(&data);
        assert_eq!(hasher.finalize(), leaves[4]);

        // Compute the expected last leaf.
        let mut hasher = Blake2sHasher::default();
        let mut data = Vec::new();
        data.extend(3_u32.to_le_bytes());
        data.extend(7_u32.to_le_bytes());
        data.extend(15_u32.to_le_bytes());
        hasher.update(&data);

        assert_eq!(hasher.finalize(), *leaves.last().unwrap());
    }

    #[test]
    fn streaming_lifted_root_matches_existing_merkle_commitment() {
        let columns = [
            (0..4).map(|value| M31::from_u32_unchecked(value * 3 + 1)).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value * 5 + 2)).collect::<Vec<_>>(),
            (0..16).map(|value| M31::from_u32_unchecked(value * 7 + 3)).collect::<Vec<_>>(),
        ];

        for lifting_log_size in [4, 7] {
            let in_memory = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
                columns.iter().collect(),
                lifting_log_size,
                0,
            );
            assert_eq!(streaming_lifted_blake2s_root(&columns, lifting_log_size), in_memory.root());
        }
    }

    #[test]
    fn test_lifted_decommitted_values() {
        let (cols, merkle_prover) = prepare_merkle();
        // Test decommits at position 0.
        let queried_values = merkle_prover.decommit(&[0], cols.iter().collect_vec()).0;

        let expected_values = vec![vec![BaseField::zero()]; 3];
        assert_eq!(expected_values, queried_values);

        // Test decommits at position 4.
        let queried_values = merkle_prover.decommit(&[4], cols.iter().collect_vec()).0;
        let expected_values = vec![
            vec![BaseField::from_u32_unchecked(0)],
            vec![BaseField::from_u32_unchecked(2)],
            vec![BaseField::from_u32_unchecked(4)],
        ];
        assert_eq!(expected_values, queried_values);

        // Test decommits at position 15.
        let queried_values = merkle_prover.decommit(&[15], cols.iter().collect_vec()).0;
        let expected_values = vec![
            vec![BaseField::from_u32_unchecked(3)],
            vec![BaseField::from_u32_unchecked(7)],
            vec![BaseField::from_u32_unchecked(15)],
        ];
        assert_eq!(expected_values, queried_values);
    }

    /// See the docs of `[crate::prover::backend::cpu::blake2s_lifted::build_leaves]`.
    #[test]
    fn test_bit_reverse_lifted_merkle_cpu() {
        const LOG_SIZE: u32 = 3;
        const LIFTED_LOG_SIZE: u32 = 9;
        let domain = CanonicCoset::new(LOG_SIZE).circle_domain();
        let poly = CpuCirclePoly::new((0..1 << LOG_SIZE).map(BaseField::from).collect());
        let lifted_evaluation = lift_poly(&poly, LIFTED_LOG_SIZE);

        let last_column: Col<CpuBackend, BaseField> =
            (0..1 << LIFTED_LOG_SIZE).map(|_| M31::zero()).collect_vec();

        let mixed_degree_merkle_prover =
            MerkleProver::<CpuBackend, Blake2sMerkleHasherCurrent>::commit(vec![
                &lifted_evaluation.values,
                &last_column,
            ]);
        let lifted_merkle_prover_1 = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            vec![&lifted_evaluation.values, &last_column],
            LIFTED_LOG_SIZE,
            0,
        );
        let lifted_merkle_prover_2 = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            vec![&poly.evaluate(domain), &last_column],
            LIFTED_LOG_SIZE,
            0,
        );

        assert_eq!(lifted_merkle_prover_1.root(), lifted_merkle_prover_2.root());
        assert_eq!(mixed_degree_merkle_prover.root(), lifted_merkle_prover_1.root());
    }

    #[test]
    fn test_decommitment_aux() {
        let (columns, merkle_prover) = prepare_merkle();
        let (_, ExtendedMerkleDecommitmentLifted { decommitment: _, aux }) =
            merkle_prover.decommit(&[1], columns.iter().collect_vec());

        let mut expected: Vec<HashMap<usize, Blake2sHash>> = vec![];
        merkle_prover
            .layers
            .iter()
            .skip(1)
            .rev()
            .for_each(|layer| expected.push(HashMap::from_iter([(0, layer[0]), (1, layer[1])])));
        assert_eq!(expected, aux.all_node_values);
    }
}
