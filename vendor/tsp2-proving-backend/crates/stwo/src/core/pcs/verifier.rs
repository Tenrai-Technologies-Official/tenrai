use core::iter::zip;

use itertools::Itertools;
use std_shims::Vec;

use super::super::circle::CirclePoint;
use super::super::fields::qm31::SecureField;
use super::super::fri::{CirclePolyDegreeBound, FriVerifier};
use super::quotients::{
    BatchingCoefficients, PointSample, draw_independent_coefficients, fri_answers,
};
use super::utils::{TreeVec, matching_sample_shapes};
use super::{PcsConfig, PcsHardening, PcsHardeningNonces};
use crate::core::ColumnVec;
use crate::core::channel::{Channel, MerkleChannel};
use crate::core::pcs::quotients::CommitmentSchemeProof;
use crate::core::pcs::utils::prepare_preprocessed_query_positions;
use crate::core::vcs_lifted::hasher::Hasher;
use crate::core::vcs_lifted::verifier::MerkleVerifierLifted;
use crate::core::verifier::VerificationError;

/// The verifier side of a FRI polynomial commitment scheme. See [super].
pub struct CommitmentSchemeVerifier<MC: MerkleChannel> {
    pub trees: TreeVec<MerkleVerifierLifted<MC::H>>,
    pub config: PcsConfig,
    /// Trees from this index on must carry salted leaves.
    pub salted_from: Option<usize>,
    /// Rounds of a hardened profile; the default adds none.
    pub hardening: PcsHardening,
    /// The proof's nonces for the rounds of `hardening`.
    pub hardening_nonces: PcsHardeningNonces,
}

impl<MC: MerkleChannel> CommitmentSchemeVerifier<MC> {
    pub fn new(config: PcsConfig) -> Self {
        Self {
            trees: TreeVec::default(),
            config,
            salted_from: None,
            hardening: PcsHardening::default(),
            hardening_nonces: PcsHardeningNonces::default(),
        }
    }

    /// A [TreeVec<ColumnVec>] of the log sizes of each column in each commitment tree.
    fn column_log_sizes(&self) -> TreeVec<ColumnVec<u32>> {
        self.trees.as_ref().map(|tree| tree.column_log_sizes.clone())
    }

    /// Reads a commitment from the prover.
    ///
    /// [`PcsConfig::lifting_log_size`] gives the tree its height by index: the first tree
    /// committed is the preprocessed one, every later one a trace tree.
    pub fn commit(
        &mut self,
        commitment: <MC::H as Hasher>::Hash,
        log_sizes: &[u32],
        channel: &mut MC::C,
    ) {
        let lifting_log_size = self.config.lifting_log_size(self.trees.len());
        MC::mix_hash(channel, commitment);
        let extended_log_sizes = log_sizes
            .iter()
            .map(|&log_size| log_size + self.config.fri_config.log_blowup_factor)
            .collect();
        let mut verifier =
            MerkleVerifierLifted::new(commitment, extended_log_sizes, lifting_log_size);
        verifier.salted = self.salted_from.is_some_and(|first| self.trees.len() >= first);
        self.trees.push(verifier);
    }

    pub fn verify_values(
        &self,
        sampled_points: TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        proof: CommitmentSchemeProof<MC::H>,
        channel: &mut MC::C,
    ) -> Result<(), VerificationError> {
        let tree_count = self.trees.len();
        if tree_count == 0
            || proof.commitments.len() != tree_count
            || proof.decommitments.len() != tree_count
            || proof.queried_values.len() != tree_count
            || sampled_points.len() != tree_count
            || !matching_sample_shapes(&sampled_points, &proof.sampled_values)
            || sampled_points
                .iter()
                .zip(self.trees.iter())
                .any(|(points, tree)| points.len() != tree.column_log_sizes.len())
        {
            return Err(VerificationError::InvalidStructure("Unexpected PCS proof layout".into()));
        }
        channel.mix_felts(&proof.sampled_values.clone().flatten_cols());
        let hardening = self.hardening;
        if hardening.batching_pow_bits > 0 {
            let nonce = self.hardening_nonces.batching;
            if !channel.verify_pow_nonce(hardening.batching_pow_bits, nonce) {
                return Err(VerificationError::BatchingProofOfWork);
            }
            channel.mix_u64(nonce);
        }
        let random_coeff = if hardening.independent_batching {
            let terms = sampled_points.iter().flatten().map(|points| points.len()).collect_vec();
            draw_independent_coefficients(
                channel,
                &terms,
                hardening.mask_columns,
                hardening.periodicity_points,
            )
        } else {
            BatchingCoefficients::Powers(channel.draw_secure_felt())
        };
        let lifting_log_size = self.trees.last().unwrap().height;
        let bound =
            CirclePolyDegreeBound::new(lifting_log_size - self.config.fri_config.log_blowup_factor);

        // FRI commitment phase on OODS quotients.
        let mut fri_verifier = FriVerifier::<MC>::commit_with_fold_pow(
            channel,
            self.config.fri_config,
            proof.fri_proof,
            bound,
            &hardening.fold_pow_bits,
            &self.hardening_nonces.folds,
        )?;

        // Verify proof of work.
        if !channel.verify_pow_nonce(self.config.fri_config.pow_bits, proof.proof_of_work) {
            return Err(VerificationError::ProofOfWork);
        }
        channel.mix_u64(proof.proof_of_work);
        // Get FRI query positions.
        let query_positions = fri_verifier.sample_query_positions(channel);
        let preprocessed_query_positions = prepare_preprocessed_query_positions(
            &query_positions,
            lifting_log_size,
            self.trees[0].height,
        );

        // Build the query positions tree: the preprocessed tree needs a different treatment than
        // the other trees.
        let query_positions_tree = TreeVec::new(
            self.trees
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    if i == 0 {
                        preprocessed_query_positions.as_slice()
                    } else {
                        query_positions.as_slice()
                    }
                })
                .collect::<Vec<_>>(),
        );
        // Verify decommitments.
        self.trees
            .as_ref()
            .zip_eq(proof.decommitments)
            .zip_eq(proof.queried_values.clone())
            .zip_eq(query_positions_tree)
            .map(|(((tree, decommitment), queried_values), query_positions)| {
                tree.verify(query_positions, queried_values, decommitment)
            })
            .0
            .into_iter()
            .collect::<Result<(), _>>()?;
        // Answer FRI queries.
        let samples = sampled_points.zip_cols(proof.sampled_values).map_cols(
            |(sampled_points, sampled_values)| {
                zip(sampled_points, sampled_values)
                    .map(|(point, value)| PointSample { point, value })
                    .collect_vec()
            },
        );

        let fri_answers = fri_answers(
            self.column_log_sizes(),
            samples,
            random_coeff,
            &query_positions,
            proof.queried_values,
            lifting_log_size,
            hardening.periodicity_points,
        )?;

        fri_verifier.decommit(fri_answers)?;

        Ok(())
    }
}
