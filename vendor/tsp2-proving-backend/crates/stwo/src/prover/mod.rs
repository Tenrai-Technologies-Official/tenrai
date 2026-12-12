use num_traits::Zero;
use thiserror::Error;
use tracing::{Level, info, instrument, span};

use crate::core::channel::{Channel, MerkleChannel};
use crate::core::circle::CirclePoint;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use crate::core::pcs::PcsHardening;
use crate::core::pcs::utils::InvalidLiftingLogSizeError;
use crate::core::proof::{ExtendedStarkProof, StarkProof, composition_oods_eval};
use crate::core::proof_of_work::OODS_POW_BITS;
use crate::core::verifier::{
    COMPOSITION_LOG_SPLIT, HIDING_MASK_COLUMNS, HardeningNonces, PREPROCESSED_TRACE_IDX,
    ProofHardening, composition_log_split, sample_points_at, sampled_values_at,
};
use crate::prover::backend::{BackendForChannel, Column};
use crate::prover::poly::circle::{CircleCoefficients, PolyOps};

mod air;
pub use air::component_prover::{
    ComponentProver, ComponentProvers, Poly, PreprocessedColumnPageError,
    PreprocessedColumnPageProvider, Trace,
};
pub use air::{
    AccumulationOps, ColumnAccumulator, CompositionPageLimits, CompositionPageStorage,
    DomainEvaluationAccumulator, EvaluationMode, PagedCompositionEvaluation,
    PagedDomainEvaluationAccumulator,
};
pub mod pcs;
pub use pcs::quotient_ops::QuotientOps;
pub use pcs::{
    CommitmentSchemeProver, CommitmentTreeProver, CommitmentTreeStorage,
    CommitmentTreeStorageError, TreeBuilder,
};
pub mod backend;
pub mod channel;
pub mod fri;
pub mod line;
pub mod lookups;
pub mod mempool;
pub mod poly;
pub mod secure_column;
pub mod vcs;
pub mod vcs_lifted;

/// Interpolates and commits the same two composition halves from private pages.
pub trait PagedCompositionCommitter<B: BackendForChannel<MC>, MC: MerkleChannel> {
    fn validate(
        &self,
        log_size: u32,
        config: crate::core::pcs::PcsConfig,
        twiddles: &poly::twiddles::TwiddleTree<B>,
    ) -> Result<(), CommitmentTreeStorageError>;

    fn commit(
        &mut self,
        evaluation: PagedCompositionEvaluation,
        scheme: &mut CommitmentSchemeProver<'_, B, MC>,
        channel: &mut MC::C,
    ) -> Result<(), CommitmentTreeStorageError>;
}

pub struct PagedProvingOutput<'a, B: BackendForChannel<MC>, MC: MerkleChannel> {
    pub composition_storage: &'a mut dyn CompositionPageStorage,
    pub composition_limits: CompositionPageLimits,
    pub composition_committer: &'a mut dyn PagedCompositionCommitter<B, MC>,
    pub fri: &'a mut dyn pcs::PagedFriCommitment<MC>,
}

pub fn prove<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
) -> Result<StarkProof<MC::H>, ProvingError> {
    Ok(prove_ex(components, channel, commitment_scheme, false)?.proof)
}

/// Like [`prove`], but returns the proof even if it fails the prover's own OODS check.
/// It exists so tests can check that verifiers reject proofs of unsatisfied constraints.
#[doc(hidden)]
pub fn prove_unchecked<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
) -> Result<StarkProof<MC::H>, ProvingError> {
    Ok(prove_ex_inner(
        components,
        channel,
        commitment_scheme,
        include_all_preprocessed_columns,
        None,
        None,
        false,
    )?
    .proof)
}

/// Fills a buffer with fresh uniform field elements, known only to the prover.
pub type MaskRandomness<'a> = &'a mut dyn FnMut(&mut [BaseField]);

/// Coefficients of each randomizer of the composition parts.
const COMPOSITION_MASK_COEFFICIENTS: usize = 256;

/// Proves with masked composition parts and a masking polynomial in the composition tree.
pub fn prove_hiding<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    randomness: MaskRandomness<'_>,
    check_composition: bool,
) -> Result<StarkProof<MC::H>, ProvingError> {
    let hardening = ProofHardening::default();
    let (proof, _) = prove_hiding_hardened(
        components,
        channel,
        commitment_scheme,
        randomness,
        check_composition,
        hardening,
    )?;
    Ok(proof)
}

/// Like [`prove_hiding`], with the rounds of `hardening`; returns the proof and their nonces.
pub fn prove_hiding_hardened<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    randomness: MaskRandomness<'_>,
    check_composition: bool,
    hardening: ProofHardening,
) -> Result<(StarkProof<MC::H>, HardeningNonces), ProvingError> {
    let hiding = Some(randomness);
    let (proof, nonces) = prove_stark(
        components,
        channel,
        commitment_scheme,
        false,
        None,
        None,
        check_composition,
        hiding,
        hardening,
    )?;
    Ok((proof.proof, nonces))
}

#[instrument(skip_all)]
pub fn prove_ex<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
) -> Result<ExtendedStarkProof<MC::H>, ProvingError> {
    prove_ex_inner(
        components,
        channel,
        commitment_scheme,
        include_all_preprocessed_columns,
        None,
        None,
        true,
    )
}

/// Equivalent to [`prove_ex`], but lets selected framework components replay
/// their static inputs from a bounded authenticated source during composition.
///
/// The source is intentionally not used to change commitments, the transcript,
/// or the proof format.  Any source failure aborts the proof.
pub fn prove_ex_with_preprocessed_pages<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
    preprocessed_pages: &mut dyn PreprocessedColumnPageProvider,
) -> Result<ExtendedStarkProof<MC::H>, ProvingError> {
    prove_ex_inner(
        components,
        channel,
        commitment_scheme,
        include_all_preprocessed_columns,
        Some(preprocessed_pages),
        None,
        true,
    )
}

pub fn prove_ex_with_paged_output<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
    preprocessed_pages: &mut dyn PreprocessedColumnPageProvider,
    output: PagedProvingOutput<'_, B, MC>,
) -> Result<ExtendedStarkProof<MC::H>, ProvingError> {
    prove_ex_inner(
        components,
        channel,
        commitment_scheme,
        include_all_preprocessed_columns,
        Some(preprocessed_pages),
        Some(output),
        true,
    )
}

fn prove_ex_inner<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
    preprocessed_pages: Option<&mut dyn PreprocessedColumnPageProvider>,
    paged_output: Option<PagedProvingOutput<'_, B, MC>>,
    check_composition: bool,
) -> Result<ExtendedStarkProof<MC::H>, ProvingError> {
    let (proof, _) = prove_stark(
        components,
        channel,
        commitment_scheme,
        include_all_preprocessed_columns,
        preprocessed_pages,
        paged_output,
        check_composition,
        None,
        ProofHardening::default(),
    )?;
    Ok(proof)
}

fn random_values(randomness: &mut MaskRandomness<'_>, count: usize) -> Vec<BaseField> {
    let mut values = vec![BaseField::default(); count];
    randomness(&mut values);
    values
}

fn add_to_coefficients<B: PolyOps>(
    polynomial: &mut CircleCoefficients<B>,
    start: usize,
    values: &[BaseField],
    factor: u32,
) {
    let factor = BaseField::from(factor);
    let log_size = polynomial.log_size();
    for (index, value) in values.iter().enumerate() {
        let position = B::coefficient_position(log_size, start + index);
        let current = polynomial.coeffs.at(position);
        polynomial.coeffs.set(position, current + *value * factor);
    }
}

/// Adds a uniform element of the kernel of the reconstruction of `Q` from its
/// parts: `(-f S, S)` on each pair, `(T, -2 f T, T, 0)` on each group of four and
/// `(U, 0, 2 U, -4 f U, U, 0, 0, 0)` on a group of eight. Multiplying by `f` moves
/// a polynomial into the upper half of the coefficients of its part.
fn mask_composition_parts<B: PolyOps>(
    parts: &mut [[CircleCoefficients<B>; SECURE_EXTENSION_DEGREE]],
    randomness: &mut MaskRandomness<'_>,
) {
    let half = parts[0][0].coeffs.len() / 2;
    let count = COMPOSITION_MASK_COEFFICIENTS.min(half);
    let minus = BaseField::from(0_u32) - BaseField::from(1_u32);
    let minus = minus.0;
    let double_minus = (BaseField::from(minus) * BaseField::from(2_u32)).0;
    let quadruple_minus = (BaseField::from(minus) * BaseField::from(4_u32)).0;
    for coordinate in 0..SECURE_EXTENSION_DEGREE {
        for group in (0..parts.len()).step_by(2) {
            let values = random_values(randomness, count);
            add_to_coefficients(&mut parts[group][coordinate], half, &values, minus);
            add_to_coefficients(&mut parts[group + 1][coordinate], 0, &values, 1);
        }
        for group in (0..parts.len()).step_by(4) {
            let values = random_values(randomness, count);
            add_to_coefficients(&mut parts[group][coordinate], 0, &values, 1);
            add_to_coefficients(&mut parts[group + 1][coordinate], half, &values, double_minus);
            add_to_coefficients(&mut parts[group + 2][coordinate], 0, &values, 1);
        }
        if parts.len() == 8 {
            let values = random_values(randomness, count);
            add_to_coefficients(&mut parts[0][coordinate], 0, &values, 1);
            add_to_coefficients(&mut parts[2][coordinate], 0, &values, 2);
            add_to_coefficients(&mut parts[3][coordinate], half, &values, quadruple_minus);
            add_to_coefficients(&mut parts[4][coordinate], 0, &values, 1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prove_stark<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    mut commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
    include_all_preprocessed_columns: bool,
    mut preprocessed_pages: Option<&mut dyn PreprocessedColumnPageProvider>,
    mut paged_output: Option<PagedProvingOutput<'_, B, MC>>,
    check_composition: bool,
    mut hiding: Option<MaskRandomness<'_>>,
    hardening: ProofHardening,
) -> Result<(ExtendedStarkProof<MC::H>, HardeningNonces), ProvingError> {
    if hardening.oods_points == 0 {
        return Err(ProvingError::UnsupportedHardening("a proof needs an out-of-domain point"));
    }
    if paged_output.is_some() && hardening != ProofHardening::default() {
        return Err(ProvingError::UnsupportedHardening("paged output takes no hardened rounds"));
    }
    let preprocessed_tree = &commitment_scheme.trees[PREPROCESSED_TRACE_IDX];
    let n_preprocessed_columns = preprocessed_tree.column_log_sizes().len();
    let component_provers =
        ComponentProvers { components: components.to_vec(), n_preprocessed_columns };
    let evaluation_mode =
        component_provers.evaluation_mode(commitment_scheme.config.fri_config.log_blowup_factor);
    if matches!(evaluation_mode, EvaluationMode::ExtendToEvalDomain)
        && (!preprocessed_tree.has_resident_polynomials()
            || preprocessed_tree.polynomials.iter().any(|polynomial| polynomial.coeffs.is_none()))
    {
        return Err(ProvingError::PreprocessedCoefficientsRequired);
    }
    let trace = commitment_scheme.trace();
    component_provers.validate_trace_pages(
        &trace,
        preprocessed_pages.as_deref(),
        commitment_scheme.config.fri_config.log_blowup_factor,
    )?;
    if let Some(output) = paged_output.as_ref() {
        let pages = preprocessed_pages.as_deref().ok_or(PreprocessedColumnPageError::Layout(
            "paged output requires authenticated trace pages",
        ))?;
        component_provers.validate_paged_composition_output(
            &trace,
            pages,
            commitment_scheme.config.fri_config.log_blowup_factor,
            output.composition_storage,
            output.composition_limits,
        )?;
        output.composition_committer.validate(
            component_provers.components().composition_log_degree_bound(),
            commitment_scheme.config,
            commitment_scheme.twiddles,
        )?;
        output.fri.validate(commitment_scheme.config)?;
    }

    if component_provers.components().uniform_constraint_log_degree().is_none() {
        return Err(ProvingError::MixedConstraintDegrees);
    }
    let composition_log_split = composition_log_split(
        component_provers.components().composition_log_degree_bound(),
        commitment_scheme.config.trace_lifting_log_size,
        commitment_scheme.config.fri_config.log_blowup_factor,
    );
    if paged_output.is_some() && composition_log_split != COMPOSITION_LOG_SPLIT {
        return Err(ProvingError::UnsupportedCompositionSplit(composition_log_split));
    }
    let composition_log_split = composition_log_split + u32::from(hiding.is_some());
    if hiding.is_some() && composition_log_split > 3 {
        return Err(ProvingError::UnsupportedCompositionSplit(composition_log_split));
    }
    let n_mask_columns = if hiding.is_some() { HIDING_MASK_COLUMNS } else { 0 };
    let part_log_size_reduction = u32::from(hiding.is_some());

    let mut nonces = HardeningNonces::default();
    if hardening.composition_pow_bits > 0 {
        let _span = span!(Level::INFO, "Grind", class = "Composition POW").entered();
        nonces.composition = B::grind(channel, hardening.composition_pow_bits);
        channel.mix_u64(nonces.composition);
    }
    // Evaluate and commit on composition polynomial.
    let random_coeff = channel.draw_secure_felt();

    let span = span!(Level::INFO, "Composition", class = "Composition").entered();
    let span1 =
        span!(Level::INFO, "Generation", class = "CompositionPolynomialGeneration").entered();

    if let Some(output) = paged_output.as_mut() {
        let composition = component_provers.compute_paged_composition_evaluation(
            random_coeff,
            &trace,
            commitment_scheme.config.fri_config.log_blowup_factor,
            preprocessed_pages.take().expect("paged output was validated"),
            output.composition_storage,
            output.composition_limits,
        )?;
        span1.exit();
        let composition_commit_span =
            span!(Level::INFO, "Commit composition polynomial", class = "CompositionCommit")
                .entered();
        output.composition_committer.commit(composition, &mut commitment_scheme, channel)?;
        composition_commit_span.exit();
    } else {
        let composition_poly = component_provers.try_compute_composition_polynomial(
            random_coeff,
            &trace,
            commitment_scheme.twiddles,
            commitment_scheme.config.fri_config.log_blowup_factor,
            preprocessed_pages.take(),
        )?;
        span1.exit();

        // Commit on the composition polynomial split into parts of the committed trace height,
        // ordered depth first.
        let mut tree_builder = commitment_scheme.tree_builder();
        let mut parts = vec![composition_poly];
        for _ in 0..composition_log_split {
            parts = parts
                .into_iter()
                .flat_map(|part| {
                    let (left, right) = part.split_at_mid();
                    [left, right]
                })
                .collect();
        }

        let composition_commit_span =
            span!(Level::INFO, "Commit composition polynomial", class = "CompositionCommit")
                .entered();
        if let Some(randomness) = hiding.as_mut() {
            let mut parts: Vec<[CircleCoefficients<B>; SECURE_EXTENSION_DEGREE]> = parts
                .into_iter()
                .map(|part| part.into_coordinate_polys().map(B::pad_coefficients))
                .collect();
            mask_composition_parts(&mut parts, randomness);
            let log_size = parts[0][0].log_size();
            for part in parts {
                tree_builder.extend_polys(part);
            }
            tree_builder.extend_polys((0..HIDING_MASK_COLUMNS).map(|_| {
                let values = random_values(randomness, 1 << log_size);
                CircleCoefficients::<B>::new(values.into_iter().collect())
            }));
        } else {
            for part in parts {
                tree_builder.extend_polys(part.into_coordinate_polys());
            }
        }
        tree_builder.commit(channel);
        composition_commit_span.exit();
    }
    span.exit();

    // Proof of work before drawing the OODS point. Raises the cost of re-rolling the OODS
    // (DEEP) challenge in search of a favorable point.
    let oods_span = span!(Level::INFO, "Grind", class = "OODS POW").entered();
    let oods_proof_of_work = B::grind(channel, OODS_POW_BITS);
    oods_span.exit();
    channel.mix_u64(oods_proof_of_work);

    // Draw the OODS points. The verifier refuses a degenerate one, so the proof ends here with an
    // error instead of reaching a division by zero.
    let mut oods_points: Vec<CirclePoint<SecureField>> = Vec::with_capacity(hardening.oods_points);
    for _ in 0..hardening.oods_points {
        let point = CirclePoint::<SecureField>::try_get_random_point(channel)
            .filter(|point| !point.y.1.is_zero())
            .ok_or(ProvingError::DegenerateOodsPoint)?;
        oods_points.push(point);
    }

    // The composition tree was just committed like any other trace tree, so its height is
    // `trace_lifting_log_size` (see `CommitmentSchemeProver::commit`) — the height every tree
    // the queries are answered on was lifted to.
    let lifting_log_size = commitment_scheme.trees.last().unwrap().commitment_lifting_log_size();
    if include_all_preprocessed_columns {
        // If all the preprocessed columns are included, the lifting log size must be greater than
        // or equal to the preprocessed log size.
        let preprocessed_log_size =
            commitment_scheme.trees[PREPROCESSED_TRACE_IDX].commitment_lifting_log_size();
        if lifting_log_size < preprocessed_log_size {
            Err(InvalidLiftingLogSizeError {
                lifting_log_size,
                min_lifting_log_size: preprocessed_log_size,
            })?;
        }
    }
    let max_log_degree_bound =
        lifting_log_size - commitment_scheme.config.fri_config.log_blowup_factor;

    // Get mask sample points relative to the OODS points, and the composition columns at them.
    let sample_points = sample_points_at(
        &component_provers.components(),
        &oods_points,
        max_log_degree_bound,
        include_all_preprocessed_columns,
        (1 << composition_log_split) * SECURE_EXTENSION_DEGREE,
        n_mask_columns,
    );

    // Prove the trace and composition OODS values, and retrieve them.
    commitment_scheme.hardening = PcsHardening {
        mask_columns: n_mask_columns,
        periodicity_points: hardening.oods_points,
        ..hardening.pcs
    };
    let commitment_scheme_proof = if let Some(output) = paged_output {
        commitment_scheme.prove_values_with_paged_fri(
            sample_points,
            channel,
            oods_proof_of_work,
            output.fri,
        )?
    } else {
        commitment_scheme.prove_values_inner(sample_points, channel, oods_proof_of_work, None)?
    };
    nonces.pcs = commitment_scheme_proof.hardening_nonces;
    let proof = StarkProof(commitment_scheme_proof.proof);
    info!(proof_size_estimate = proof.size_estimate());

    // Evaluate composition polynomial at each OODS point and check that it matches the trace OODS
    // values. This is a sanity check.
    for (index, &oods_point) in oods_points.iter().enumerate().filter(|_| check_composition) {
        let values = sampled_values_at(&proof.sampled_values, index, oods_points.len())
            .ok_or(ProvingError::ConstraintsNotSatisfied)?;
        let [.., composition_mask] = &**values else {
            return Err(ProvingError::ConstraintsNotSatisfied);
        };
        let composition = composition_oods_eval(
            composition_mask,
            oods_point,
            max_log_degree_bound - part_log_size_reduction,
            1 << composition_log_split,
            n_mask_columns,
        )
        .ok_or(ProvingError::ConstraintsNotSatisfied)?;
        if composition
            != component_provers.components().eval_composition_polynomial_at_point(
                oods_point,
                &values,
                random_coeff,
                max_log_degree_bound,
            )
        {
            return Err(ProvingError::ConstraintsNotSatisfied);
        }
    }

    Ok((ExtendedStarkProof { proof, aux: commitment_scheme_proof.aux }, nonces))
}

#[derive(Debug, Error)]
pub enum ProvingError {
    #[error("Constraints not satisfied.")]
    ConstraintsNotSatisfied,
    #[error("the paged composition commitment supports one split, not {0}")]
    UnsupportedCompositionSplit(u32),
    #[error("unsupported hardened profile: {0}")]
    UnsupportedHardening(&'static str),
    #[error("components with constraints must share one constraint degree")]
    MixedConstraintDegrees,
    #[error(
        "preprocessed polynomial coefficients are required when constraints extend to the \
         evaluation domain"
    )]
    PreprocessedCoefficientsRequired,
    #[error(transparent)]
    PreprocessedColumnPage(#[from] PreprocessedColumnPageError),
    #[error(transparent)]
    InvalidLiftingLogSize(#[from] crate::core::pcs::utils::InvalidLiftingLogSizeError),
    #[error(transparent)]
    InvalidCanonicCosetLogSize(#[from] crate::core::poly::circle::InvalidCanonicCosetLogSize),
    #[error(transparent)]
    CommitmentTreeStorage(#[from] crate::prover::pcs::CommitmentTreeStorageError),
    #[error("the out-of-domain point is degenerate: prove again with fresh randomness")]
    DegenerateOodsPoint,
    #[error("the shared FRI mask coefficient is zero")]
    ZeroMaskCoefficient,
}
