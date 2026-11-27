use core::mem;
use core::ops::Deref;

use serde::{Deserialize, Serialize};
use std_shims::Vec;

use crate::core::circle::CirclePoint;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use crate::core::fri::{FriLayerProof, FriProof};
use crate::core::pcs::quotients::{CommitmentSchemeProof, CommitmentSchemeProofAux};
use crate::core::vcs::hash::Hash;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StarkProof<H: MerkleHasherLifted>(pub CommitmentSchemeProof<H>);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtendedStarkProof<H: MerkleHasherLifted> {
    pub proof: StarkProof<H>,
    pub aux: CommitmentSchemeProofAux<H>,
}

/// Combines the values of the composition parts at `point` into the value of the whole
/// composition polynomial. Parts are ordered depth first and each has `part_log_size`.
pub fn combine_composition_parts(
    parts: &[SecureField],
    point: CirclePoint<SecureField>,
    part_log_size: u32,
) -> Option<SecureField> {
    if parts.len() < 2 || !parts.len().is_power_of_two() {
        return None;
    }
    let mut values = parts.to_vec();
    let mut doublings = part_log_size.checked_sub(1)?;
    while values.len() > 1 {
        let factor = point.repeated_double(doublings).x;
        values = values.chunks_exact(2).map(|pair| pair[0] + factor * pair[1]).collect();
        doublings += 1;
    }
    Some(values[0])
}

/// The composition polynomial at `oods_point` from the composition columns sampled once there:
/// `n_parts` composition parts of log size `part_log_size`, followed by `n_mask_columns` columns
/// that are not part of it and need not be sampled at this point.
pub fn composition_oods_eval(
    composition_mask: &[Vec<SecureField>],
    oods_point: CirclePoint<SecureField>,
    part_log_size: u32,
    n_parts: usize,
    n_mask_columns: usize,
) -> Option<SecureField> {
    let n_part_columns = n_parts.checked_mul(SECURE_EXTENSION_DEGREE)?;
    if composition_mask.len() != n_part_columns.checked_add(n_mask_columns)? {
        return None;
    }
    let coordinate_evals = composition_mask[..n_part_columns]
        .iter()
        .map(|columns| {
            let &[eval] = &columns[..] else {
                return None;
            };
            Some(eval)
        })
        .collect::<Option<Vec<_>>>()?;
    let parts = coordinate_evals
        .chunks_exact(SECURE_EXTENSION_DEGREE)
        .map(|coordinates| Some(SecureField::from_partial_evals(coordinates.try_into().ok()?)))
        .collect::<Option<Vec<_>>>()?;
    combine_composition_parts(&parts, oods_point, part_log_size)
}

impl<H: MerkleHasherLifted> StarkProof<H> {
    /// Returns the estimate size (in bytes) of the proof.
    pub fn size_estimate(&self) -> usize {
        SizeEstimate::size_estimate(self)
    }

    /// Returns size estimates (in bytes) for different parts of the proof.
    pub fn size_breakdown_estimate(&self) -> StarkProofSizeBreakdown {
        let Self(commitment_scheme_proof) = self;

        let CommitmentSchemeProof {
            commitments,
            oods_proof_of_work,
            sampled_values,
            decommitments,
            queried_values,
            proof_of_work,
            fri_proof,
            config: _,
        } = commitment_scheme_proof;

        let FriProof { first_layer, inner_layers, last_layer_poly } = fri_proof;

        let mut inner_layers_samples_size = 0;
        let mut inner_layers_hashes_size = 0;

        for FriLayerProof { fri_witness, decommitment, commitment } in inner_layers {
            inner_layers_samples_size += fri_witness.size_estimate();
            inner_layers_hashes_size += decommitment.size_estimate() + commitment.size_estimate();
        }

        StarkProofSizeBreakdown {
            oods_samples: sampled_values.size_estimate(),
            queries_values: queried_values.size_estimate(),
            fri_samples: last_layer_poly.size_estimate()
                + inner_layers_samples_size
                + first_layer.fri_witness.size_estimate(),
            fri_decommitments: inner_layers_hashes_size
                + first_layer.decommitment.size_estimate()
                + first_layer.commitment.size_estimate(),
            trace_decommitments: commitments.size_estimate() + decommitments.size_estimate(),
            proof_of_work: mem::size_of_val(oods_proof_of_work) + mem::size_of_val(proof_of_work),
        }
    }
}

impl<H: MerkleHasherLifted> Deref for StarkProof<H> {
    type Target = CommitmentSchemeProof<H>;

    fn deref(&self) -> &CommitmentSchemeProof<H> {
        &self.0
    }
}

/// Size estimate (in bytes) for different parts of the proof.
#[derive(Debug)]
pub struct StarkProofSizeBreakdown {
    pub oods_samples: usize,
    pub queries_values: usize,
    pub fri_samples: usize,
    pub fri_decommitments: usize,
    pub trace_decommitments: usize,
    /// Both grinding nonces: the one before the OODS point and the one before the FRI queries.
    pub proof_of_work: usize,
}

trait SizeEstimate {
    fn size_estimate(&self) -> usize;
}

impl<T: SizeEstimate> SizeEstimate for [T] {
    fn size_estimate(&self) -> usize {
        self.iter().map(|v| v.size_estimate()).sum()
    }
}

impl<T: SizeEstimate> SizeEstimate for Vec<T> {
    fn size_estimate(&self) -> usize {
        self.iter().map(|v| v.size_estimate()).sum()
    }
}

impl<H: Hash> SizeEstimate for H {
    fn size_estimate(&self) -> usize {
        mem::size_of::<Self>()
    }
}

impl SizeEstimate for BaseField {
    fn size_estimate(&self) -> usize {
        mem::size_of::<Self>()
    }
}

impl SizeEstimate for SecureField {
    fn size_estimate(&self) -> usize {
        mem::size_of::<Self>()
    }
}

impl<H: MerkleHasherLifted> SizeEstimate for MerkleDecommitmentLifted<H> {
    fn size_estimate(&self) -> usize {
        let Self { hash_witness, leaf_salts } = self;
        hash_witness.size_estimate() + leaf_salts.size_estimate()
    }
}

impl<H: MerkleHasherLifted> SizeEstimate for FriLayerProof<H> {
    fn size_estimate(&self) -> usize {
        let Self { fri_witness, decommitment, commitment } = self;
        fri_witness.size_estimate() + decommitment.size_estimate() + commitment.size_estimate()
    }
}

impl<H: MerkleHasherLifted> SizeEstimate for FriProof<H> {
    fn size_estimate(&self) -> usize {
        let Self { first_layer, inner_layers, last_layer_poly } = self;
        first_layer.size_estimate() + inner_layers.size_estimate() + last_layer_poly.size_estimate()
    }
}

impl<H: MerkleHasherLifted> SizeEstimate for CommitmentSchemeProof<H> {
    fn size_estimate(&self) -> usize {
        let Self {
            commitments,
            oods_proof_of_work,
            sampled_values,
            decommitments,
            queried_values,
            proof_of_work,
            fri_proof,
            config,
        } = self;
        commitments.size_estimate()
            + mem::size_of_val(oods_proof_of_work)
            + sampled_values.size_estimate()
            + decommitments.size_estimate()
            + queried_values.size_estimate()
            + mem::size_of_val(proof_of_work)
            + fri_proof.size_estimate()
            + mem::size_of_val(config)
    }
}

impl<H: MerkleHasherLifted> SizeEstimate for StarkProof<H> {
    fn size_estimate(&self) -> usize {
        let Self(commitment_scheme_proof) = self;
        commitment_scheme_proof.size_estimate()
    }
}

#[cfg(test)]
mod tests {
    use num_traits::One;

    use crate::core::fields::m31::BaseField;
    use crate::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
    use crate::core::proof::SizeEstimate;

    #[test]
    fn test_base_field_size_estimate() {
        assert_eq!(BaseField::one().size_estimate(), 4);
    }

    #[test]
    fn test_secure_field_size_estimate() {
        assert_eq!(SecureField::one().size_estimate(), 4 * SECURE_EXTENSION_DEGREE);
    }
}
