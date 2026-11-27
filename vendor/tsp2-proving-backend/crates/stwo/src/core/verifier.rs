use num_traits::Zero;
use serde::{Deserialize, Serialize};
use std_shims::{String, Vec, vec};
use thiserror::Error;

use crate::core::ColumnVec;
use crate::core::air::{Component, Components};
use crate::core::channel::{Channel, MerkleChannel};
use crate::core::circle::CirclePoint;
use crate::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use crate::core::fri::FriVerificationError;
use crate::core::pcs::utils::matching_sample_shapes;
use crate::core::pcs::{CommitmentSchemeVerifier, PcsHardening, PcsHardeningNonces, TreeVec};
use crate::core::proof::{StarkProof, composition_oods_eval};
use crate::core::proof_of_work::OODS_POW_BITS;
use crate::core::vcs_lifted::verifier::MerkleVerificationError;
pub const PREPROCESSED_TRACE_IDX: usize = 0;

/// Minimum number of halvings of the composition polynomial.
pub const COMPOSITION_LOG_SPLIT: u32 = 1;

/// Coordinates of the masking polynomial that a hiding proof adds to the composition tree.
pub const HIDING_MASK_COLUMNS: usize = SECURE_EXTENSION_DEGREE;

/// Rounds a hardened profile adds to a proof. The default adds none and keeps the transcript and
/// the proof unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofHardening {
    /// Proof of work ground before the constraint batching coefficient is drawn.
    pub composition_pow_bits: u32,
    /// Independent out-of-domain points; every column is sampled at its mask offsets around each.
    pub oods_points: usize,
    pub pcs: PcsHardening,
}

impl Default for ProofHardening {
    fn default() -> Self {
        Self { composition_pow_bits: 0, oods_points: 1, pcs: PcsHardening::default() }
    }
}

/// The nonces of the rounds a [`ProofHardening`] grinds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningNonces {
    pub composition: u64,
    pub pcs: PcsHardeningNonces,
}

/// The sample points of every column: its mask points around each OODS point in turn, the OODS
/// points themselves for each of the `n_part_columns` composition columns, and the first OODS
/// point for each of the `n_mask_columns` columns of the masking polynomial.
pub fn sample_points_at(
    components: &Components<'_>,
    oods_points: &[CirclePoint<SecureField>],
    max_log_degree_bound: u32,
    include_all_preprocessed_columns: bool,
    n_part_columns: usize,
    n_mask_columns: usize,
) -> TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>> {
    let mut points = components.mask_points(
        oods_points[0],
        max_log_degree_bound,
        include_all_preprocessed_columns,
    );
    for &point in &oods_points[1..] {
        let more =
            components.mask_points(point, max_log_degree_bound, include_all_preprocessed_columns);
        for (tree, more) in points.iter_mut().zip(more.iter()) {
            for (column, more) in tree.iter_mut().zip(more.iter()) {
                column.extend(more.iter().copied());
            }
        }
    }
    let mut composition = vec![oods_points.to_vec(); n_part_columns];
    composition.extend(vec![oods_points[..1].to_vec(); n_mask_columns]);
    points.push(composition);
    points
}

/// The sampled values at the `index`-th of `count` OODS points. Every column holds the same
/// number of samples per point, except that a column sampled at fewer points than `count`, the
/// masking polynomial, holds them for the first points only.
pub fn sampled_values_at(
    sampled_values: &TreeVec<ColumnVec<Vec<SecureField>>>,
    index: usize,
    count: usize,
) -> Option<TreeVec<ColumnVec<Vec<SecureField>>>> {
    let trees = sampled_values
        .iter()
        .map(|tree| {
            tree.iter()
                .map(|column| {
                    if count == 0 {
                        return None;
                    }
                    let per_point = column.len().div_ceil(count);
                    let start = (index * per_point).min(column.len());
                    let end = ((index + 1) * per_point).min(column.len());
                    Some(column[start..end].to_vec())
                })
                .collect::<Option<Vec<_>>>()
        })
        .collect::<Option<Vec<_>>>()?;
    Some(TreeVec(trees))
}

/// Halvings that bring the composition polynomial down to the committed trace height.
/// AIRs with constraints of degree at most two keep the original single split.
pub fn composition_log_split(
    composition_log_degree_bound: u32,
    lifting_log_size: u32,
    log_blowup_factor: u32,
) -> u32 {
    composition_log_degree_bound
        .saturating_sub(lifting_log_size.saturating_sub(log_blowup_factor))
        .max(COMPOSITION_LOG_SPLIT)
}

pub fn verify<MC: MerkleChannel>(
    components: &[&dyn Component],
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
    proof: StarkProof<MC::H>,
) -> Result<(), VerificationError> {
    let include_all_preprocessed_columns = false;
    verify_ex(components, channel, commitment_scheme, proof, include_all_preprocessed_columns)
}

pub fn verify_ex<MC: MerkleChannel>(
    components: &[&dyn Component],
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
    proof: StarkProof<MC::H>,
    include_all_preprocessed_columns: bool,
) -> Result<(), VerificationError> {
    let hardening = ProofHardening::default();
    let nonces = HardeningNonces::default();
    let all_preprocessed = include_all_preprocessed_columns;
    verify_inner(
        components,
        channel,
        commitment_scheme,
        proof,
        all_preprocessed,
        false,
        hardening,
        &nonces,
    )
}

/// Verifies a proof whose composition parts carry one more split and a masking polynomial.
pub fn verify_hiding<MC: MerkleChannel>(
    components: &[&dyn Component],
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
    proof: StarkProof<MC::H>,
) -> Result<(), VerificationError> {
    let nonces = HardeningNonces::default();
    verify_hiding_hardened(
        components,
        channel,
        commitment_scheme,
        proof,
        ProofHardening::default(),
        &nonces,
    )
}

/// Like [`verify_hiding`], with the rounds of `hardening` and the proof's nonces for them.
pub fn verify_hiding_hardened<MC: MerkleChannel>(
    components: &[&dyn Component],
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
    proof: StarkProof<MC::H>,
    hardening: ProofHardening,
    nonces: &HardeningNonces,
) -> Result<(), VerificationError> {
    verify_inner(components, channel, commitment_scheme, proof, false, true, hardening, nonces)
}

#[allow(clippy::too_many_arguments)]
fn verify_inner<MC: MerkleChannel>(
    components: &[&dyn Component],
    channel: &mut MC::C,
    commitment_scheme: &mut CommitmentSchemeVerifier<MC>,
    proof: StarkProof<MC::H>,
    include_all_preprocessed_columns: bool,
    hiding: bool,
    hardening: ProofHardening,
    nonces: &HardeningNonces,
) -> Result<(), VerificationError> {
    if hardening.oods_points == 0 {
        return Err(VerificationError::InvalidStructure("no out-of-domain point".into()));
    }
    if commitment_scheme.trees.is_empty()
        || proof.commitments.len() != commitment_scheme.trees.len() + 1
    {
        return Err(VerificationError::InvalidStructure("Unexpected commitment layout".into()));
    }
    let n_preprocessed_columns =
        commitment_scheme.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len();

    let components = Components { components: components.to_vec(), n_preprocessed_columns };
    if components.uniform_constraint_log_degree().is_none() {
        return Err(VerificationError::InvalidStructure(
            "components use different constraint degrees".into(),
        ));
    }
    let composition_log_split = composition_log_split(
        components.composition_log_degree_bound(),
        commitment_scheme.config.trace_lifting_log_size,
        commitment_scheme.config.fri_config.log_blowup_factor,
    ) + u32::from(hiding);
    let n_composition_columns = (1 << composition_log_split) * SECURE_EXTENSION_DEGREE
        + if hiding { HIDING_MASK_COLUMNS } else { 0 };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - composition_log_split;
    tracing::info!(
        "Split composition polynomial log degree bound: {}",
        split_composition_log_degree_bound
    );

    let lifting_log_size = commitment_scheme.config.trace_lifting_log_size;
    if include_all_preprocessed_columns {
        let preprocessed_log_size = commitment_scheme.trees[PREPROCESSED_TRACE_IDX].height;
        if lifting_log_size < preprocessed_log_size {
            Err(crate::core::pcs::utils::InvalidLiftingLogSizeError {
                lifting_log_size,
                min_lifting_log_size: preprocessed_log_size,
            })?;
        }
    }
    // The composition tree is committed like any other trace tree, at
    // `trace_lifting_log_size` (see `CommitmentSchemeVerifier::commit`), so that height already
    // covers the split composition polynomials' domain and this `max` is a no-op. It only bites
    // for an AIR whose constraint degree pushes the composition past the trace's own domain,
    // which the lifted protocol does not support yet — there the commit below rejects the
    // oversized columns.
    let lifting_log_size = lifting_log_size.max(
        split_composition_log_degree_bound + commitment_scheme.config.fri_config.log_blowup_factor,
    );

    // The max degree of a committed polynomial.
    let max_log_degree_bound =
        lifting_log_size - commitment_scheme.config.fri_config.log_blowup_factor;

    if hardening.composition_pow_bits > 0 {
        if !channel.verify_pow_nonce(hardening.composition_pow_bits, nonces.composition) {
            return Err(VerificationError::CompositionProofOfWork);
        }
        channel.mix_u64(nonces.composition);
    }
    let random_coeff = channel.draw_secure_felt();

    // Read composition polynomial commitment.
    commitment_scheme.commit(
        *proof.commitments.last().unwrap(),
        &vec![max_log_degree_bound; n_composition_columns],
        channel,
    );

    // Verify the proof of work ground before the OODS point. Must mirror the prover: verify the
    // nonce, then mix it into the channel before drawing the OODS point.
    if !channel.verify_pow_nonce(OODS_POW_BITS, proof.oods_proof_of_work) {
        return Err(VerificationError::OodsProofOfWork);
    }
    channel.mix_u64(proof.oods_proof_of_work);

    // Draw the OODS points. A draw that maps to no point, or a point whose `y` lies in CM31 (on the
    // base circle, so possibly in a trace domain, or its own conjugate), is refused: the vanishing
    // polynomial or the conjugate line would divide by zero there. An honest prover meets it with
    // probability below 2^-60 per point and proves again.
    let mut oods_points: Vec<CirclePoint<SecureField>> = Vec::with_capacity(hardening.oods_points);
    for _ in 0..hardening.oods_points {
        let point = CirclePoint::<SecureField>::try_get_random_point(channel)
            .filter(|point| !point.y.1.is_zero())
            .ok_or_else(|| {
                VerificationError::InvalidStructure("a degenerate out-of-domain point".into())
            })?;
        oods_points.push(point);
    }
    // Get mask sample points relative to the OODS points, and the composition columns at them.
    let n_mask_columns = if hiding { HIDING_MASK_COLUMNS } else { 0 };
    let sample_points = sample_points_at(
        &components,
        &oods_points,
        max_log_degree_bound,
        include_all_preprocessed_columns,
        n_composition_columns - n_mask_columns,
        n_mask_columns,
    );

    if !matching_sample_shapes(&sample_points, &proof.sampled_values) {
        return Err(VerificationError::InvalidStructure(
            "Unexpected sampled_values structure".into(),
        ));
    }

    let sample_points_by_column = sample_points.as_cols_ref().flatten();
    tracing::info!("Sampling {} columns.", sample_points_by_column.len());
    tracing::info!(
        "Total sample points: {}.",
        sample_points_by_column.into_iter().flatten().count()
    );

    let invalid = || {
        VerificationError::InvalidStructure(std_shims::ToString::to_string(
            &"Unexpected sampled_values structure",
        ))
    };
    for (index, &oods_point) in oods_points.iter().enumerate() {
        let values = sampled_values_at(&proof.sampled_values, index, oods_points.len())
            .ok_or_else(invalid)?;
        let [.., composition_mask] = &**values else {
            return Err(invalid());
        };
        let composition_oods_eval = composition_oods_eval(
            composition_mask,
            oods_point,
            max_log_degree_bound - u32::from(hiding),
            1 << composition_log_split,
            if hiding { HIDING_MASK_COLUMNS } else { 0 },
        )
        .ok_or_else(invalid)?;

        if composition_oods_eval
            != components.eval_composition_polynomial_at_point(
                oods_point,
                &values,
                random_coeff,
                max_log_degree_bound,
            )
        {
            return Err(VerificationError::OodsNotMatching);
        }
    }
    commitment_scheme.hardening = PcsHardening {
        mask_columns: n_mask_columns,
        periodicity_points: hardening.oods_points,
        ..hardening.pcs
    };
    commitment_scheme.hardening_nonces = nonces.pcs.clone();
    commitment_scheme.verify_values(sample_points, proof.0, channel)
}

#[derive(Clone, Debug, Error)]
pub enum VerificationError {
    #[error("Proof has invalid structure: {0}.")]
    InvalidStructure(String),
    #[error(transparent)]
    Merkle(#[from] MerkleVerificationError),
    #[error(
        "The composition polynomial OODS value does not match the trace OODS values
    (DEEP-ALI failure)."
    )]
    OodsNotMatching,
    #[error(transparent)]
    Fri(#[from] FriVerificationError),
    #[error("Proof of work verification failed.")]
    ProofOfWork,
    #[error("OODS proof of work verification failed.")]
    OodsProofOfWork,
    #[error("Composition proof of work verification failed.")]
    CompositionProofOfWork,
    #[error("Batching proof of work verification failed.")]
    BatchingProofOfWork,
    #[error(transparent)]
    InvalidLiftingLogSize(#[from] crate::core::pcs::utils::InvalidLiftingLogSizeError),
    #[error(transparent)]
    InvalidCanonicCosetLogSize(#[from] crate::core::poly::circle::InvalidCanonicCosetLogSize),
}
