use serde::{Deserialize, Serialize};

use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SECURE_EXTENSION_DEGREE;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::PACKED_LEAF_SIZE;
use crate::prover::backend::{Col, Column, ColumnOps};

/// Secret salts of the leaves of a hiding tree.
pub trait LeafSalt: Send + Sync {
    /// [`LEAF_SALT_WORDS`] words for each row in `rows`, row after row.
    ///
    /// [`LEAF_SALT_WORDS`]: crate::core::vcs_lifted::verifier::LEAF_SALT_WORDS
    fn salts(&self, rows: core::ops::Range<usize>) -> Vec<BaseField>;
}

/// Trait for performing Merkle operations on a commitment scheme.
pub trait MerkleOpsLifted<H: MerkleHasherLifted>:
    ColumnOps<BaseField> + ColumnOps<H::Hash> + PackLeavesOps + for<'de> Deserialize<'de> + Serialize
{
    /// Computes the leaves of the lifted Merkle commitment.
    fn build_leaves(columns: &[&Col<Self, BaseField>], lifting_log_size: u32)
    -> Col<Self, H::Hash>;

    /// Given a layer of hashes as input, computes a new layer by hashing pairs
    /// of adjacent elements of the input, as in a standard Merkle tree.
    fn build_next_layer(prev_layer: &Col<Self, H::Hash>) -> Col<Self, H::Hash>;

    /// The layer `omitted_levels` above the leaves. A backend can compute it
    /// without ever holding the lower layers.
    fn build_capped_layer(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        omitted_levels: u32,
    ) -> Col<Self, H::Hash> {
        let mut layer = Self::build_leaves(columns, lifting_log_size);
        for _ in 0..omitted_levels {
            layer = Self::build_next_layer(&layer);
        }
        layer
    }

    /// The leaves at `rows`.
    fn build_leaf_range(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        rows: core::ops::Range<usize>,
    ) -> Vec<H::Hash> {
        let leaves = Self::build_leaves(columns, lifting_log_size);
        rows.map(|row| leaves.at(row)).collect()
    }

    /// [`Self::build_capped_layer`] for a tree whose leaves hash a salt after their values.
    fn build_capped_layer_salted(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        omitted_levels: u32,
        salt: Option<&dyn LeafSalt>,
    ) -> Col<Self, H::Hash> {
        assert!(salt.is_none(), "this backend has no salted Merkle leaves");
        Self::build_capped_layer(columns, lifting_log_size, omitted_levels)
    }

    /// [`Self::build_leaf_range`] for a tree whose leaves hash a salt after their values.
    fn build_leaf_range_salted(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        rows: core::ops::Range<usize>,
        salt: Option<&dyn LeafSalt>,
    ) -> Vec<H::Hash> {
        assert!(salt.is_none(), "this backend has no salted Merkle leaves");
        Self::build_leaf_range(columns, lifting_log_size, rows)
    }
}

pub trait PackLeavesOps: ColumnOps<BaseField> {
    /// Given a column of QM31s (represented as 4 columns of M31s), reshapes it into 4 columns of
    /// QM31s (represented as 16 columns of M31s). Denoting the input column as [v₀, v₁, v₂, v₃,
    /// ...] where vᵢ ∈ QM31, the output is [[v₀, v₄, v₈, ...], [v₁, v₅, v₉, ...], [v₂, v₆, v₁₀,
    /// ...], [v₃, v₇, v₁₁, ...]].
    fn pack_leaves_input(
        values: &[&Col<Self, BaseField>; SECURE_EXTENSION_DEGREE],
    ) -> [Col<Self, BaseField>; SECURE_EXTENSION_DEGREE * PACKED_LEAF_SIZE];
}
