use core::ops::Add;

use itertools::{Itertools, izip, zip_eq};
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
use std_shims::Vec;

use super::TreeVec;
use crate::core::ColumnVec;
use crate::core::channel::Channel;
use crate::core::circle::CirclePoint;
use crate::core::constraints::complex_conjugate_line_coeffs;
use crate::core::fields::batch_inverse;
use crate::core::fields::cm31::CM31;
use crate::core::fields::m31::{BaseField, M31};
use crate::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use crate::core::fri::{FriProof, FriProofAux};
use crate::core::pcs::{PcsConfig, PcsHardeningNonces};
use crate::core::poly::circle::CanonicCoset;
use crate::core::utils::bit_reverse_index;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::{MerkleDecommitmentLifted, MerkleDecommitmentLiftedAux};
use crate::core::verifier::VerificationError;
// Used for no_std support.
pub type IndexMap<K, V> = indexmap::IndexMap<K, V, core::hash::BuildHasherDefault<fnv::FnvHasher>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitmentSchemeProof<H: MerkleHasherLifted> {
    pub config: PcsConfig,
    pub commitments: TreeVec<H::Hash>,
    /// Proof of work nonce ground before the OODS point is drawn.
    pub oods_proof_of_work: u64,
    pub sampled_values: TreeVec<ColumnVec<Vec<SecureField>>>,
    pub decommitments: TreeVec<MerkleDecommitmentLifted<H>>,
    pub queried_values: TreeVec<ColumnVec<Vec<BaseField>>>,
    /// Proof of work nonce ground before the FRI query positions are drawn.
    pub proof_of_work: u64,
    pub fri_proof: FriProof<H>,
}

/// Auxiliary data for a [CommitmentSchemeProof].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitmentSchemeProofAux<H: MerkleHasherLifted> {
    /// The indices of the queries in the ordered they were sampled, before sorting and
    /// deduplication.
    pub unsorted_query_locations: Vec<usize>,
    /// For each trace, the Merkle decommitment auxiliary data.
    pub trace_decommitment: TreeVec<MerkleDecommitmentLiftedAux<H>>,
    /// The FRI auxiliary data.
    pub fri: FriProofAux<H>,
}

pub struct ExtendedCommitmentSchemeProof<H: MerkleHasherLifted> {
    pub proof: CommitmentSchemeProof<H>,
    pub aux: CommitmentSchemeProofAux<H>,
    /// Nonces of the rounds of a hardened profile, empty without one.
    pub hardening_nonces: PcsHardeningNonces,
}

/// A batch of column samplings at a point.
pub struct ColumnSampleBatch {
    /// The point at which the columns are sampled.
    pub point: CirclePoint<SecureField>,
    /// The sampled column indices, their values at the point, and the random coefficient power
    /// corresponding to the fri quotient associated with (point, column_index, value).
    pub cols_vals_randpows: Vec<NumeratorData>,
}

/// Helper struct used only in `ColumnSampleBatch`. For a sample point z in a `ColumnSampleBatch`,
/// this struct contains the index of a column with such sample, the value of the column poly at z,
/// and the random coefficient power corresponding to the fri quotient associated with (z,
/// column_index, value).
pub struct NumeratorData {
    pub column_index: usize,
    pub sample_value: SecureField,
    pub random_coeff: SecureField,
}

impl ColumnSampleBatch {
    /// Groups column samples by sampled point.
    /// # Arguments
    /// samples: For each column, a vector of samples.
    pub fn new_vec(samples_with_rand: &[&Vec<(PointSample, SecureField)>]) -> Vec<Self> {
        // Group samples by point, and create a ColumnSampleBatch for each point.
        // This should keep a stable ordering.
        let mut grouped_samples = IndexMap::default();
        for (column_index, samples) in samples_with_rand.iter().enumerate() {
            for (sample, rand_pow) in samples.iter() {
                grouped_samples.entry(sample.point).or_insert_with(Vec::new).push(NumeratorData {
                    column_index,
                    sample_value: sample.value,
                    random_coeff: *rand_pow,
                });
            }
        }
        grouped_samples
            .into_iter()
            .map(|(point, cols_vals_randpows)| ColumnSampleBatch { point, cols_vals_randpows })
            .collect()
    }
}

#[derive(Clone)]
pub struct PointSample {
    pub point: CirclePoint<SecureField>,
    pub value: SecureField,
}

/// For each query position, corresponding to a domain point `p`, compute the FRI quotients
/// ```plain
///     ∑ ∑ α^{k(i, z)} * (c(i, z) * f̃ᵢ(p) - b(i, z) - a(i, z)) / line(z,conj(z))(p)
/// ```
/// where:
/// * the outer sum is over the set of sample points `z`,
/// * the inner sum is over the set of columns (corresponding to index `i`),
/// * line(z,conj(z))(p) is the equation of the line through (z, conj(z)) evaluated at `p`
/// * f̃ᵢ is the lift of the trace poly fᵢ to the domain of maximal log size.
/// * (a(i, z), b(i, z), c(i, z)) are the coefficients of the line equation `cY - aX - b` through
///   (z.y, f̃ᵢ(z)), (conj(z.y), conj(f̃ᵢ(z)).
pub fn fri_answers(
    column_log_sizes: TreeVec<Vec<u32>>,
    samples: TreeVec<Vec<Vec<PointSample>>>,
    random_coeff: impl Into<BatchingCoefficients>,
    query_positions: &[usize],
    queried_values: TreeVec<ColumnVec<Vec<BaseField>>>,
    lifting_log_size: u32,
    points: usize,
) -> Result<Vec<SecureField>, VerificationError> {
    let queried_values = queried_values.flatten();
    assert!(
        queried_values.iter().all(|queries_per_col| queries_per_col.len() == query_positions.len())
    );
    let samples_with_randomness = build_samples_with_randomness_and_periodicity(
        &samples,
        column_log_sizes.0.into_iter().map(|x| x.into_iter()).collect(),
        lifting_log_size,
        points,
        random_coeff,
    );
    let sample_batches =
        ColumnSampleBatch::new_vec(&samples_with_randomness.iter().flatten().collect::<Vec<_>>());
    // A point whose `y` lies in CM31 equals its conjugate and defines no line; the quotient of
    // such a sample is undefined. Drawn at random this has probability about 2^-61 per point; a
    // proof that met it is refused here instead of reaching the assertion of the line.
    if sample_batches.iter().any(|batch| batch.point.y.1.is_zero()) {
        return Err(VerificationError::InvalidStructure(
            "a sample point does not define a complex-conjugate line".into(),
        ));
    }
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();
    // Compute the quotient constants for all batches.
    let quotient_constants = quotient_constants(&sample_batches);
    let mut res = Vec::with_capacity(query_positions.len());
    for (idx, position) in query_positions.iter().enumerate() {
        let queried_values_at_row = queried_values.iter().map(|col| col[idx]).collect_vec();
        let domain_point = lifting_domain.at(bit_reverse_index(*position, lifting_log_size));

        res.push(accumulate_row_quotients(
            &sample_batches,
            &queried_values_at_row,
            &quotient_constants,
            domain_point,
        ));
    }
    Ok(res)
}

pub fn accumulate_row_quotients(
    sample_batches: &[ColumnSampleBatch],
    queried_values_at_row: &[BaseField],
    quotient_constants: &QuotientConstants,
    domain_point: CirclePoint<BaseField>,
) -> SecureField {
    let sample_points = sample_batches.iter().map(|b| b.point).collect_vec();
    let denominator_inverses = denominator_inverses(&sample_points, domain_point);
    let mut row_accumulator = SecureField::zero();
    for (sample_batch, line_coeffs, denominator_inverse) in
        izip!(sample_batches, &quotient_constants.line_coeffs, denominator_inverses)
    {
        let mut numerator = SecureField::zero();
        for (NumeratorData { column_index, .. }, (a, b, c)) in
            zip_eq(&sample_batch.cols_vals_randpows, line_coeffs)
        {
            let value = queried_values_at_row[*column_index] * *c;
            // The numerator is a line equation passing through
            //   (sample_point.y, sample_value), (conj(sample_point), conj(sample_value))
            // evaluated at (domain_point.y, value).
            // When substituting a polynomial in this line equation, we get a polynomial with a root
            // at sample_point and conj(sample_point) if the original polynomial had the values
            // sample_value and conj(sample_value) at these points.
            let linear_term = *a * domain_point.y + *b;
            numerator += value - linear_term;
        }
        // Note that `denominator_inverse` is an element of CM31 (see the docs and comments in the
        // function `denominator_inverses`).
        row_accumulator += numerator.mul_cm31(denominator_inverse);
    }
    row_accumulator
}

/// Computes the sum
///     ∑ α^{k_i} * (cᵢ * f̃ᵢ(p) - bᵢ)
/// where:
/// * i is an index into `queried_values_at_row` that runs over the columns involved in the batch.
/// * f̃ᵢ(p) is `queried_values_at_row[i]`.
pub fn accumulate_row_partial_numerators(
    batch: &ColumnSampleBatch,
    queried_values_at_row: &[BaseField],
    coeffs: &Vec<(SecureField, SecureField, SecureField)>,
) -> SecureField {
    let mut numerator = SecureField::zero();
    for (NumeratorData { column_index, .. }, (_, b, c)) in zip_eq(&batch.cols_vals_randpows, coeffs)
    {
        let value = queried_values_at_row[*column_index] * *c;
        numerator += value - *b;
    }
    numerator
}

/// Precomputes the complex conjugate line coefficients for each column in each sample batch.
///
/// For the `i`-th numerator term `curr_coeff_power * alpha^i * (c * F(p) - (a * p.y + b))`,
/// we precompute and return the constants: (`curr_coeff_power * alpha^i * a`, `curr_coeff_power *
/// alpha^i * b`, `curr_coeff_power * alpha^i * c`). The index `i` is zero-based and runs
/// monotonically across all sample batches (i.e. the index of the `m`-th column in the `n`-th batch
/// is `m + Σ len(batch_k)`, for `k < n`).
pub fn column_line_coeffs(
    sample_batches: &[ColumnSampleBatch],
) -> Vec<Vec<(SecureField, SecureField, SecureField)>> {
    sample_batches
        .iter()
        .map(|sample_batch| {
            sample_batch
                .cols_vals_randpows
                .iter()
                .map(|NumeratorData { column_index: _, sample_value, random_coeff }| {
                    let sample = PointSample { point: sample_batch.point, value: *sample_value };
                    complex_conjugate_line_coeffs(&sample, *random_coeff)
                })
                .collect()
        })
        .collect()
}

/// For each sample point P, computes the equation of a line passing through P = (pₓ, pᵧ) ∈
/// QM31 x QM31 and its conjugate P̄ = (p̄ₓ, p̄ᵧ), where the conjugate of an element of QM31 is with
/// respect to CM31. Then evaluates the line equation at `domain_point`.
pub fn denominator_inverses(
    sample_points: &[CirclePoint<SecureField>],
    domain_point: CirclePoint<M31>,
) -> Vec<CM31> {
    let mut denominators = Vec::new();

    // To find the equation of the line through P and P̄: a point Q = (qₓ, qᵧ) is on the line iff P -
    // Q is parallel to P - P̄ = (pₓ - p̄ₓ, pᵧ - p̄ᵧ), which is a multiple of (Im(pₓ), Im(pᵧ)).
    // We have P - Q  = ((Re(pₓ) - qₓ) + u * Im(pₓ), (Re(pᵧ) - qᵧ) + u * Im(pᵧ)). The parallelism
    // check reduces to
    //      (Re(pₓ) - qₓ) * Im(pᵧ) - (Re(pᵧ) - qᵧ) * Im(pₓ) = 0.
    // Note that this expression, evaluated at an arbitrary Q with M31 coordinates, is an element of
    // CM31.
    for sample_point in sample_points {
        // Extract Re(pₓ), Re(pᵧ), Im(pₓ), Im(pᵧ).
        let prx = sample_point.x.0;
        let pry = sample_point.y.0;
        let pix = sample_point.x.1;
        let piy = sample_point.y.1;
        denominators.push((prx - domain_point.x) * piy - (pry - domain_point.y) * pix);
    }

    batch_inverse(&denominators)
}

pub fn quotient_constants(sample_batches: &[ColumnSampleBatch]) -> QuotientConstants {
    QuotientConstants { line_coeffs: column_line_coeffs(sample_batches) }
}

/// Holds the precomputed constant values used in each quotient evaluation.
pub struct QuotientConstants {
    /// The line coefficients for each quotient numerator term. For more details see
    /// [self::column_line_coeffs].
    pub line_coeffs: Vec<Vec<(SecureField, SecureField, SecureField)>>,
}

/// The coefficients of the DEEP quotient batch, one per batched term in the order of
/// [`build_samples_with_randomness_and_periodicity`].
#[derive(Clone, Debug)]
pub enum BatchingCoefficients {
    /// The powers of one random coefficient.
    Powers(SecureField),
    /// One independent random coefficient per term.
    Independent(Vec<SecureField>),
}

impl From<SecureField> for BatchingCoefficients {
    fn from(random_coeff: SecureField) -> Self {
        Self::Powers(random_coeff)
    }
}

impl From<&BatchingCoefficients> for BatchingCoefficients {
    fn from(coefficients: &BatchingCoefficients) -> Self {
        coefficients.clone()
    }
}

impl BatchingCoefficients {
    /// Panics when an independent list runs out: the caller drew fewer coefficients than terms.
    fn into_iter(self) -> impl Iterator<Item = SecureField> {
        let (powers, mut independent) = match self {
            Self::Powers(random_coeff) => (Some(random_coeff), Vec::new().into_iter()),
            Self::Independent(coefficients) => (None, coefficients.into_iter()),
        };
        let mut current = SecureField::one();
        core::iter::from_fn(move || match powers {
            Some(random_coeff) => {
                let value = current;
                current *= random_coeff;
                Some(value)
            }
            None => Some(independent.next().expect("one batching coefficient per term")),
        })
    }
}

/// The periodicity samples of a column with `samples` samples around `points` out-of-domain points:
/// one at the last sample around each point, or one at the last sample when the samples do not
/// split into a group per point; none for a column sampled once.
pub fn periodicity_sample_count(samples: usize, points: usize) -> usize {
    match samples {
        0 | 1 => 0,
        _ if points > 1 && samples % points == 0 => points,
        _ => 1,
    }
}

/// The number of batched quotient terms for columns with the given sample counts: every sample
/// and the periodicity samples of its column.
pub fn batched_term_count(samples_per_column: &[usize], points: usize) -> usize {
    samples_per_column.iter().map(|&count| count + periodicity_sample_count(count, points)).sum()
}

/// Draws one coefficient per batched term. The last `mask_columns` terms, the coordinates of a
/// masking polynomial, share one coefficient times the basis of the secure field: independent
/// coefficients would fail to span the field with probability about `1 / p` and leave the
/// batch unmasked.
pub fn draw_independent_coefficients<C: Channel>(
    channel: &mut C,
    samples_per_column: &[usize],
    mask_columns: usize,
    points: usize,
) -> BatchingCoefficients {
    let terms = batched_term_count(samples_per_column, points);
    if mask_columns == 0 {
        return BatchingCoefficients::Independent(channel.draw_secure_felts(terms));
    }
    let mut coefficients = channel.draw_secure_felts(terms + 1 - mask_columns);
    let shared = coefficients.pop().expect("at least one coefficient is drawn");
    coefficients.extend((0..mask_columns).map(|coordinate| {
        let mut unit = [M31::from_u32_unchecked(0); SECURE_EXTENSION_DEGREE];
        unit[coordinate] = M31::from_u32_unchecked(1);
        shared * SecureField::from_m31_array(unit)
    }));
    BatchingCoefficients::Independent(coefficients)
}

/// For every column, pairs each out-of-domain (OOD) sample with its Fiat–Shamir
/// random-coefficient power, and adds a periodicity sample.
///
/// Every column with two or more samples is read at several row offsets or around several
/// out-of-domain points. Its polynomial must then be periodic under the kernel of the lifting map,
/// or a constraint that reaches past the end of the column's rows sees the next repetition. The
/// periodicity sample at the last sample point around each of the `points` out-of-domain points,
/// shifted by the period generator, carries that sample's value and enforces it there: a
/// polynomial that is not periodic passes one such check with probability `2^19 / |C(F)|`, and
/// the checks at independent points multiply.
pub fn build_samples_with_randomness_and_periodicity(
    samples: &TreeVec<Vec<Vec<PointSample>>>,
    column_log_sizes: Vec<impl Iterator<Item = u32>>,
    lifting_log_size: u32,
    points: usize,
    random_coeff: impl Into<BatchingCoefficients>,
) -> TreeVec<Vec<Vec<(PointSample, SecureField)>>> {
    let mut random_pows = random_coeff.into().into_iter();
    let mut res: Vec<Vec<Vec<(PointSample, SecureField)>>> = Vec::new();
    let lifting_domain_generator = CanonicCoset::new(lifting_log_size).step();
    for (samples_per_tree, sizes_per_tree) in samples.iter().zip(column_log_sizes.into_iter()) {
        let samples_with_randomness_and_periodicity = samples_per_tree
            .iter()
            .zip(sizes_per_tree)
            .map(|(samples_per_cols, log_size)| {
                if samples_per_cols.is_empty() {
                    return Vec::new();
                }
                let mut new_samples: Vec<(PointSample, SecureField)> = Vec::new();
                // A periodicity check at the last sample around each out-of-domain point. Note that
                // this check is added even when the column is at its maximal size, in which case
                // the periodicity sample coincides with the OOD point sample. This simplifies the
                // Verifier logic by avoiding the need to track column sizes.
                let checks = periodicity_sample_count(samples_per_cols.len(), points);
                let period_generator = lifting_domain_generator.repeated_double(log_size);
                for check in 1..=checks {
                    let point_sample =
                        &samples_per_cols[check * samples_per_cols.len() / checks - 1];
                    new_samples.push((
                        PointSample {
                            point: point_sample.point.add(period_generator.into_ef()),
                            value: point_sample.value,
                        },
                        random_pows.next().unwrap(),
                    ));
                }
                for sample in samples_per_cols.iter() {
                    new_samples.push((sample.clone(), random_pows.next().unwrap()));
                }
                new_samples
            })
            .collect();
        res.push(samples_with_randomness_and_periodicity);
    }
    TreeVec(res)
}
