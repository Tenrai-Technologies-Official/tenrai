use std::collections::BTreeMap;
use std::iter::zip;
use std::ops::Range;

use itertools::Itertools;
use num_traits::Zero;
use thiserror::Error;
use tracing::{Level, span};

use crate::core::circle::CirclePoint;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SecureField;
use crate::core::pcs::TreeVec;
use crate::core::pcs::quotients::{
    BatchingCoefficients, ColumnSampleBatch, PointSample,
    build_samples_with_randomness_and_periodicity,
};
use crate::prover::AccumulationOps;
use crate::prover::backend::ColumnOps;
use crate::prover::poly::BitReversedOrder;
use crate::prover::poly::circle::{CircleEvaluation, PolyOps, SecureEvaluation};
use crate::prover::poly::twiddles::TwiddleTree;
use crate::prover::secure_column::SecureColumnByCoords;

/// The maximum number of LDE rows a paged quotient pass keeps beside its
/// output accumulator. Sources may impose a smaller bound.
pub const PAGED_QUOTIENT_PAGE_ROWS: usize = 1 << 14;

/// Failure while reading a public LDE page for quotient construction.
///
/// A source error must abort proving; substituting an in-memory value would
/// change the committed polynomial and invalidate the proof transcript.
#[derive(Debug, Error)]
pub enum PagedLdeColumnsError {
    #[error("paged LDE source failed: {0}")]
    Source(String),
    #[error("paged LDE source has an invalid layout: {0}")]
    Layout(&'static str),
}

impl PagedLdeColumnsError {
    pub fn source(message: impl Into<String>) -> Self {
        Self::Source(message.into())
    }
}

/// Bounded public-LDE source for the post-composition PCS steps.
///
/// The page order is the existing bit-reversed `CircleEvaluation` order. It
/// deliberately has no commitment or transcript methods: those remain owned
/// by the existing PCS and FRI code.
pub trait PagedLdeColumns: Send + Sync {
    /// The committed PCS tree served by this source.
    ///
    /// Existing public-preprocessing implementations serve tree zero by
    /// default. Sources for a later trace tree must override this instead of
    /// relying on the caller's tree index.
    fn tree_index(&self) -> usize {
        0
    }

    /// Exact LDE log sizes for the public tree this source serves, in the
    /// original committed-column order.
    fn column_log_sizes(&self) -> &[u32];

    fn read_page(
        &mut self,
        tree_index: usize,
        column_index: usize,
        rows: Range<usize>,
    ) -> Result<Vec<BaseField>, PagedLdeColumnsError>;

    /// Evaluates one stored public LDE column at an OODS point.
    ///
    /// Sources that only support the quotient pass must reject this operation.
    /// The PCS never falls back to a resident column when an attached source
    /// rejects an OODS evaluation.
    fn evaluate_oods_point(
        &mut self,
        _tree_index: usize,
        _column_index: usize,
        _point: CirclePoint<SecureField>,
    ) -> Result<SecureField, PagedLdeColumnsError> {
        Err(PagedLdeColumnsError::Layout("paged LDE source does not support OODS evaluation"))
    }
}

pub trait QuotientOps: PolyOps {
    /// Receives a non-empty set of columns of the *same* size, and populates the vector
    /// `accumulated_numerators_vec` with their FRI numerators accumulations, across
    /// `sample_batches`.
    ///
    /// For each sample batch in `sample_batches`, accumulates the numerators of the columns
    /// involved in this batch over the evaluation subdomain (the first
    /// `column_size >> log_blowup_factor` rows in bit-reversed order) and pushes an
    /// `AccumulatedNumerators` object into `accumulated_numerators_vec`.
    fn accumulate_numerators(
        columns: &[&CircleEvaluation<Self, BaseField, BitReversedOrder>],
        sample_batches: &[ColumnSampleBatch],
        accumulated_numerators_vec: &mut Vec<AccumulatedNumerators<Self>>,
        log_blowup_factor: u32,
    );

    /// Given a vector of `AccumulatedNumerators` (computed on evaluation subdomains), computes
    /// the full quotient on the subdomain of size `2^(lifting_log_size - log_blowup_factor)`,
    /// then interpolates and evaluates on the full domain of size `2^lifting_log_size`.
    ///
    /// For each subdomain point:
    /// * Computes the denominator inverse for each sample point.
    /// * Multiplies it by the accumulated numerator for that (subdomain point, sample point).
    /// * Sums across sample points.
    ///
    /// The result is then extended to the full evaluation domain via interpolation on the
    /// subdomain followed by evaluation on the full domain, using the provided `twiddles`.
    fn compute_quotients_and_combine(
        accs: Vec<AccumulatedNumerators<Self>>,
        lifting_log_size: u32,
        log_blowup_factor: u32,
        twiddles: &TwiddleTree<Self>,
    ) -> SecureEvaluation<Self, BitReversedOrder>;
}

/// Helper struct that keeps track of the accumulation of the numerators involved in the FRI
/// quotients.
///
/// Note: `Clone` is derived only for benchmarking purposes.
#[derive(Clone)]
pub struct AccumulatedNumerators<B: ColumnOps<BaseField>> {
    /// One of the sample points received by the pcs.
    pub sample_point: CirclePoint<SecureField>,
    /// Stores a circle evaluation of the form:
    ///     p -> ∑ α^{k_i} * (cᵢ * f̃ᵢ(p) - bᵢ)
    /// where
    /// * p ∈ canonic coset of log size = l (where l is the log size of the column).
    /// * i runs over some column indices of the trace.
    /// * α is the random coefficient for the accumulation.
    /// * k_i is the randomness exponent for column i and sample point `sample_point`.
    /// * f̃ᵢ is the lift of the trace poly fᵢ to log size l.
    /// * (bᵢ, cᵢ) are the `b` and `c` line coefficients for column i and sample point
    ///   `sample_point`.
    pub partial_numerators_acc: SecureColumnByCoords<B>,
    /// Stores an accumulation of the form
    ///      ∑ α^{k_i} * aᵢ
    /// where
    /// * i runs over some column indices of the trace.
    /// * α and k_i are as in the previous docstring for `partial_numerators_acc`.
    /// * aᵢ is the `a` line coefficient for column i and sample point `sample_point`.
    ///
    /// The index set of the summation is equal to the index set of the summation referred in the
    /// previous docstring for `partial_numerators_acc`.
    pub first_linear_term_acc: SecureField,
}

pub fn compute_fri_quotients<B: QuotientOps + AccumulationOps>(
    columns: &TreeVec<Vec<&CircleEvaluation<B, BaseField, BitReversedOrder>>>,
    samples: &TreeVec<Vec<Vec<PointSample>>>,
    random_coeff: impl Into<BatchingCoefficients>,
    lifting_log_size: u32,
    periodicity_points: usize,
    twiddles: &TwiddleTree<B>,
    log_blowup_factor: u32,
) -> SecureEvaluation<B, BitReversedOrder> {
    let _span = span!(Level::INFO, "Compute FRI quotients", class = "FRIQuotients").entered();
    let mut accumulated_numerators_vec: Vec<AccumulatedNumerators<B>> = vec![];
    let samples_with_randomness = build_samples_with_randomness_and_periodicity(
        samples,
        columns.0.iter().map(|x| x.iter().map(|c| c.domain.log_size())).collect(),
        lifting_log_size,
        periodicity_points,
        random_coeff,
    );

    // Populate `accumulated_numerators_vec`, per (log_size, sample_point). After this iteration,
    // `accumulated_numerators_vec` will have length equal to
    //
    //   ∑_k (# of distinct sample points per log size k).
    //
    zip(columns.iter().flatten(), samples_with_randomness.iter().flatten())
        .sorted_by_key(|(c, _)| c.domain.log_size())
        .group_by(|(c, _)| c.domain.log_size())
        .into_iter()
        .for_each(|(_, tuples)| {
            let (columns, samples_with_randomness): (Vec<_>, Vec<_>) = tuples.unzip();
            // TODO: slice.
            let sample_batches = ColumnSampleBatch::new_vec(&samples_with_randomness);
            B::accumulate_numerators(
                &columns,
                &sample_batches,
                &mut accumulated_numerators_vec,
                log_blowup_factor,
            )
        });

    combine_accumulated_numerators(
        accumulated_numerators_vec,
        lifting_log_size,
        log_blowup_factor,
        twiddles,
    )
}

/// Computes FRI quotients from public LDE pages instead of resident column
/// evaluations. It preserves the existing sample construction, randomness
/// order, quotient arithmetic and final FRI input; only the source of the
/// static base-field rows changes.
///
/// Source pages are bounded. Numerator accumulations and the final FRI input
/// still use the existing resident secure columns.
pub fn compute_fri_quotients_paged<B: QuotientOps + AccumulationOps>(
    source: &mut impl PagedLdeColumns,
    column_log_sizes: &TreeVec<Vec<u32>>,
    samples: &TreeVec<Vec<Vec<PointSample>>>,
    random_coeff: impl Into<BatchingCoefficients>,
    lifting_log_size: u32,
    periodicity_points: usize,
    twiddles: &TwiddleTree<B>,
    log_blowup_factor: u32,
) -> Result<SecureEvaluation<B, BitReversedOrder>, PagedLdeColumnsError> {
    let _span = span!(Level::INFO, "Compute paged FRI quotients", class = "FRIQuotients").entered();
    if column_log_sizes.len() != samples.len() {
        return Err(PagedLdeColumnsError::Layout("tree count does not match sampled-point layout"));
    }
    if column_log_sizes
        .iter()
        .zip(samples.iter())
        .any(|(sizes, tree_samples)| sizes.len() != tree_samples.len())
    {
        return Err(PagedLdeColumnsError::Layout(
            "column count does not match sampled-point layout",
        ));
    }

    let samples_with_randomness = build_samples_with_randomness_and_periodicity(
        samples,
        column_log_sizes.0.iter().map(|sizes| sizes.iter().copied()).collect(),
        lifting_log_size,
        periodicity_points,
        random_coeff,
    );
    let mut groups = BTreeMap::<u32, Vec<_>>::new();
    for (tree_index, (sizes, samples_with_randomness)) in
        column_log_sizes.iter().zip(samples_with_randomness.iter()).enumerate()
    {
        for (column_index, log_size) in sizes.iter().enumerate() {
            groups.entry(*log_size).or_default().push((
                tree_index,
                column_index,
                &samples_with_randomness[column_index],
            ));
        }
    }

    let mut accumulated_numerators_vec = Vec::new();
    for (log_size, columns) in groups {
        let subdomain_log_size = log_size.checked_sub(log_blowup_factor).ok_or(
            PagedLdeColumnsError::Layout("column LDE is smaller than the FRI blowup factor"),
        )?;
        let subdomain_size = 1_usize
            .checked_shl(subdomain_log_size)
            .ok_or(PagedLdeColumnsError::Layout("column subdomain length overflows usize"))?;
        let samples_for_columns = columns.iter().map(|(_, _, samples)| *samples).collect_vec();
        let sample_batches = ColumnSampleBatch::new_vec(&samples_for_columns);
        let quotient_constants = crate::core::pcs::quotients::quotient_constants(&sample_batches);

        for (sample_batch, coeffs) in zip(&sample_batches, quotient_constants.line_coeffs) {
            let mut partial_numerators_acc = SecureColumnByCoords::<B>::zeros(subdomain_size);
            for start in (0..subdomain_size).step_by(PAGED_QUOTIENT_PAGE_ROWS) {
                let end = (start + PAGED_QUOTIENT_PAGE_ROWS).min(subdomain_size);
                let mut page_accumulator = vec![SecureField::zero(); end - start];
                for (numerator_data, (_, b, c)) in
                    zip(&sample_batch.cols_vals_randpows, coeffs.iter())
                {
                    let (tree_index, column_index, _) = columns
                        .get(numerator_data.column_index)
                        .ok_or(PagedLdeColumnsError::Layout(
                            "sample references a column outside its LDE-size group",
                        ))?;
                    let values = source.read_page(*tree_index, *column_index, start..end)?;
                    if values.len() != page_accumulator.len() {
                        return Err(PagedLdeColumnsError::Layout(
                            "paged LDE source returned a page with the wrong length",
                        ));
                    }
                    for (accumulator, column_value) in page_accumulator.iter_mut().zip(values) {
                        *accumulator += SecureField::from(column_value) * *c - *b;
                    }
                }
                for (offset, value) in page_accumulator.into_iter().enumerate() {
                    partial_numerators_acc.set(start + offset, value);
                }
            }
            let first_linear_term_acc = coeffs.iter().map(|(a, _, _)| a).sum();
            accumulated_numerators_vec.push(AccumulatedNumerators {
                sample_point: sample_batch.point,
                partial_numerators_acc,
                first_linear_term_acc,
            });
        }
    }

    Ok(combine_accumulated_numerators(
        accumulated_numerators_vec,
        lifting_log_size,
        log_blowup_factor,
        twiddles,
    ))
}

fn combine_accumulated_numerators<B: QuotientOps + AccumulationOps>(
    accumulated_numerators_vec: Vec<AccumulatedNumerators<B>>,
    lifting_log_size: u32,
    log_blowup_factor: u32,
    twiddles: &TwiddleTree<B>,
) -> SecureEvaluation<B, BitReversedOrder> {
    // Group and accumulate the numerators per sample point: the accumulations (of different
    // lengths) get lifted and accumulated to a single vector. After this step, there is a single
    // accumulation per sample point.
    let accumulations_per_sample_point = accumulated_numerators_vec
        .into_iter()
        .sorted_by_key(|c| (c.sample_point.x, c.sample_point.y))
        .group_by(|c| c.sample_point)
        .into_iter()
        .map(|(sample_point, accumulations_per_log_size)| {
            let accumulations_per_log_size = accumulations_per_log_size.collect_vec();
            // Accumulate the `a` coefficients.
            let first_linear_term_acc: SecureField =
                accumulations_per_log_size.iter().map(|x| x.first_linear_term_acc).sum();
            // Lift and accumulate the partial numerators vectors.
            // `partial_numerators_acc` is already sorted increasingly by size as required by
            // `B::lift_and_accumulate`.
            let partial_numerators_acc = accumulations_per_log_size
                .into_iter()
                .map(|x| x.partial_numerators_acc)
                .collect_vec();
            let res = B::lift_and_accumulate(partial_numerators_acc).unwrap();

            AccumulatedNumerators {
                sample_point,
                partial_numerators_acc: res,
                first_linear_term_acc,
            }
        })
        .collect_vec();

    B::compute_quotients_and_combine(
        accumulations_per_sample_point,
        lifting_log_size,
        log_blowup_factor,
        twiddles,
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::ops::Range;
    use std::time::{SystemTime, UNIX_EPOCH};

    use itertools::Itertools;
    use num_traits::Zero;
    use rand::rngs::SmallRng;
    use rand::{Rng, SeedableRng};

    use crate::core::channel::Blake2sChannel;
    use crate::core::circle::{CirclePoint, SECURE_FIELD_CIRCLE_GEN};
    use crate::core::fields::m31::{BaseField, M31};
    use crate::core::fri::FriConfig;
    use crate::core::pcs::quotients::{CommitmentSchemeProof, PointSample};
    use crate::core::pcs::{CommitmentSchemeVerifier, PcsConfig, TreeVec};
    use crate::core::poly::circle::CanonicCoset;
    use crate::core::utils::MaybeOwned;
    use crate::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
    use crate::core::vcs_lifted::verifier::{
        ExtendedMerkleDecommitmentLifted, MerkleVerificationError,
    };
    use crate::core::verifier::VerificationError;
    use crate::prover::backend::cpu::{CpuCircleEvaluation, CpuCirclePoly};
    use crate::prover::backend::simd::SimdBackend;
    use crate::prover::backend::simd::column::BaseColumn;
    use crate::prover::backend::{Backend, BackendForChannel, Column, CpuBackend};
    use crate::prover::mempool::BaseColumnPool;
    use crate::prover::pcs::quotient_ops::{
        PagedLdeColumns, PagedLdeColumnsError, compute_fri_quotients, compute_fri_quotients_paged,
    };
    use crate::prover::poly::circle::{CircleCoefficients, CircleEvaluation, PolyOps};
    use crate::prover::vcs_lifted::persistent::PersistentBlake2sMerkleTree;
    use crate::prover::{
        CommitmentSchemeProver, CommitmentTreeProver, CommitmentTreeStorage,
        CommitmentTreeStorageError, SecureField,
    };

    struct InMemoryPagedLdeColumns {
        values: TreeVec<Vec<Vec<BaseField>>>,
        column_log_sizes: Vec<u32>,
        reads_before_failure: Option<usize>,
        reads: usize,
    }

    struct PersistentTreeStorage(PersistentBlake2sMerkleTree);

    #[derive(Clone, Copy)]
    enum InjectedPagedFailure {
        Oods,
        Page,
    }

    struct CheckedTestPagedSource {
        inner: Box<dyn PagedLdeColumns>,
        reported_layout: Option<Vec<u32>>,
        failure: Option<InjectedPagedFailure>,
    }

    impl PagedLdeColumns for CheckedTestPagedSource {
        fn tree_index(&self) -> usize {
            self.inner.tree_index()
        }

        fn column_log_sizes(&self) -> &[u32] {
            self.reported_layout.as_deref().unwrap_or_else(|| self.inner.column_log_sizes())
        }

        fn read_page(
            &mut self,
            tree_index: usize,
            column_index: usize,
            rows: Range<usize>,
        ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
            if matches!(self.failure, Some(InjectedPagedFailure::Page)) {
                return Err(PagedLdeColumnsError::source("injected attached-tree page failure"));
            }
            self.inner.read_page(tree_index, column_index, rows)
        }

        fn evaluate_oods_point(
            &mut self,
            tree_index: usize,
            column_index: usize,
            point: CirclePoint<SecureField>,
        ) -> Result<SecureField, PagedLdeColumnsError> {
            if matches!(self.failure, Some(InjectedPagedFailure::Oods)) {
                return Err(PagedLdeColumnsError::source("injected attached-tree OODS failure"));
            }
            self.inner.evaluate_oods_point(tree_index, column_index, point)
        }
    }

    impl CommitmentTreeStorage<Blake2sMerkleHasher> for PersistentTreeStorage {
        fn root(&self) -> crate::core::vcs::blake2_hash::Blake2sHash {
            self.0.root()
        }

        fn lifting_log_size(&self) -> u32 {
            self.0.lifting_log_size()
        }

        fn column_log_sizes(&self) -> &[u32] {
            self.0.column_log_sizes()
        }

        fn decommit(
            &self,
            query_positions: &[usize],
        ) -> Result<
            (
                crate::core::ColumnVec<Vec<BaseField>>,
                ExtendedMerkleDecommitmentLifted<Blake2sMerkleHasher>,
            ),
            CommitmentTreeStorageError,
        > {
            self.0
                .decommit(query_positions)
                .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))
        }
    }

    fn temporary_paged_pcs_root() -> std::path::PathBuf {
        // Tests run side by side and may read the clock within one tick; the serial keeps their
        // folders apart, so one test's cleanup never removes another's trees.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!(
            "stwo-paged-pcs-equivalence-{}-{}-{serial}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        ))
    }

    impl PagedLdeColumns for InMemoryPagedLdeColumns {
        fn column_log_sizes(&self) -> &[u32] {
            &self.column_log_sizes
        }

        fn read_page(
            &mut self,
            tree_index: usize,
            column_index: usize,
            rows: Range<usize>,
        ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
            if self.reads_before_failure.is_some_and(|limit| self.reads >= limit) {
                return Err(PagedLdeColumnsError::source("injected LDE read failure"));
            }
            self.reads += 1;
            let column = self
                .values
                .get(tree_index)
                .and_then(|tree| tree.get(column_index))
                .ok_or(PagedLdeColumnsError::Layout("test source column is missing"))?;
            if rows.start > rows.end || rows.end > column.len() {
                return Err(PagedLdeColumnsError::Layout("test source page is out of range"));
            }
            Ok(column[rows].to_vec())
        }
    }

    #[test]
    fn paged_fri_quotients_match_in_memory_and_fail_closed() {
        const LOG_BLOWUP_FACTOR: u32 = 2;
        const LIFTING_LOG_SIZE: u32 = 6;
        let small_polynomial =
            CpuCirclePoly::new((0..1 << 3).map(|value| M31::from(value * 5 + 3)).collect());
        let large_polynomial =
            CpuCirclePoly::new((0..1 << 4).map(|value| M31::from(value * 7 + 11)).collect());
        let small_eval =
            small_polynomial.evaluate(CanonicCoset::new(3 + LOG_BLOWUP_FACTOR).circle_domain());
        let large_eval =
            large_polynomial.evaluate(CanonicCoset::new(4 + LOG_BLOWUP_FACTOR).circle_domain());
        let points = [SECURE_FIELD_CIRCLE_GEN.mul(123_457), SECURE_FIELD_CIRCLE_GEN.mul(987_653)];
        let samples = TreeVec(vec![vec![
            points
                .into_iter()
                .map(|point| PointSample { point, value: small_polynomial.eval_at_point(point) })
                .collect_vec(),
            points[..1]
                .iter()
                .copied()
                .map(|point| PointSample { point, value: large_polynomial.eval_at_point(point) })
                .collect_vec(),
        ]]);
        let random_coeff = SecureField::from_m31_array([M31::from(17); 4]);
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE).circle_domain().half_coset,
        );
        let in_memory = compute_fri_quotients(
            &TreeVec(vec![vec![&small_eval, &large_eval]]),
            &samples,
            random_coeff,
            LIFTING_LOG_SIZE,
            1,
            &twiddles,
            LOG_BLOWUP_FACTOR,
        );
        let layout =
            TreeVec(vec![vec![small_eval.domain.log_size(), large_eval.domain.log_size()]]);
        let values = TreeVec(vec![vec![small_eval.values.clone(), large_eval.values.clone()]]);
        let mut paged_source = InMemoryPagedLdeColumns {
            values: values.clone(),
            column_log_sizes: layout[0].clone(),
            reads_before_failure: None,
            reads: 0,
        };
        let paged = compute_fri_quotients_paged::<CpuBackend>(
            &mut paged_source,
            &layout,
            &samples,
            random_coeff,
            LIFTING_LOG_SIZE,
            1,
            &twiddles,
            LOG_BLOWUP_FACTOR,
        )
        .unwrap();
        assert!(paged_source.reads > 0);
        assert_eq!(paged.values.to_vec(), in_memory.values.to_vec());

        let mut failing_source = InMemoryPagedLdeColumns {
            values,
            column_log_sizes: layout[0].clone(),
            reads_before_failure: Some(0),
            reads: 0,
        };
        assert!(matches!(
            compute_fri_quotients_paged::<CpuBackend>(
                &mut failing_source,
                &layout,
                &samples,
                random_coeff,
                LIFTING_LOG_SIZE,
                1,
                &twiddles,
                LOG_BLOWUP_FACTOR,
            ),
            Err(PagedLdeColumnsError::Source(_))
        ));
    }

    #[test]
    fn test_quotients_are_low_degree() {
        let mut rng = SmallRng::seed_from_u64(0);
        const LOG_SIZE: u32 = 3;
        const LOG_BLOWUP_FACTOR: u32 = 4;

        let polynomial = CpuCirclePoly::new((0..1 << LOG_SIZE).map(M31::from).collect());
        let eval_domain = CanonicCoset::new(LOG_SIZE + LOG_BLOWUP_FACTOR).circle_domain();
        let eval = polynomial.evaluate(eval_domain);

        let sample_points = [
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
        ];
        let samples = sample_points
            .into_iter()
            .map(|x| PointSample { point: x, value: polynomial.eval_at_point(x) })
            .collect_vec();
        let rand_coeff =
            SecureField::from_m31_array(std::array::from_fn(|_| M31::from(rng.random::<u32>())));
        let quot_eval = compute_fri_quotients(
            &TreeVec(vec![vec![&eval]]),
            &TreeVec(vec![vec![samples]]),
            rand_coeff,
            LOG_SIZE + LOG_BLOWUP_FACTOR,
            1,
            &CpuBackend::precompute_twiddles(eval_domain.half_coset),
            LOG_BLOWUP_FACTOR,
        );
        let mut coeffs = quot_eval
            .values
            .columns
            .iter()
            .map(|c| CpuCircleEvaluation::new(eval_domain, c.clone()).interpolate())
            .collect_vec();
        let zeros = coeffs[0].coeffs.split_off((1 << LOG_SIZE) - 1);

        assert!(zeros.iter().all(|c| c.is_zero()));
    }

    /// Generates a vector of random polynomials, such that the last one is of degree
    /// `LIFTING_LOG_SIZE - 1` and all the previous ones are of degree < `LIFTING_LOG_SIZE - 1`.
    fn prepare_polys<B: Backend, const N_COLS: usize, const LIFTING_LOG_SIZE: u32>()
    -> Vec<CircleCoefficients<B>> {
        let mut rng = SmallRng::seed_from_u64(0);
        let mut polys: Vec<CircleCoefficients<B>> = (0..N_COLS - 1)
            .map(|_| {
                CircleCoefficients::new(
                    (0..1 << rng.random_range(4..LIFTING_LOG_SIZE - 1)).map(M31::from).collect(),
                )
            })
            .collect();
        polys.push(CircleCoefficients::new((0..1 << LIFTING_LOG_SIZE).map(M31::from).collect()));
        polys
    }

    fn prove_and_verify_pcs<
        B: BackendForChannel<Blake2sMerkleChannel>,
        const STORE_COEFFS: bool,
    >() -> Result<(), VerificationError> {
        const N_COLS: usize = 10;
        const LIFTING_LOG_SIZE: u32 = 8;

        // Setup the prover side of the pcs.
        let mut channel = Blake2sChannel::default();
        let config = PcsConfig::from_fri_and_trace_size(FriConfig::default(), LIFTING_LOG_SIZE);
        let twiddles = B::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE + config.fri_config.log_blowup_factor).half_coset(),
        );
        let mut commitment_scheme =
            CommitmentSchemeProver::<B, Blake2sMerkleChannel>::new(config, &twiddles);
        if STORE_COEFFS {
            commitment_scheme.set_store_polynomials_coefficients();
        }
        let polys = prepare_polys::<B, N_COLS, LIFTING_LOG_SIZE>();
        let sizes = polys.iter().map(|poly| poly.log_size()).collect_vec();

        let mut tree_builder = commitment_scheme.tree_builder();
        tree_builder.extend_polys(polys);
        tree_builder.commit(&mut channel);

        let mut rng = SmallRng::seed_from_u64(0);
        let mask_structure = (0..N_COLS).map(|_| rng.random_range(1..=2)).collect_vec();
        let samples = [
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
        ];
        let sampled_points = vec![
            (0..N_COLS)
                .zip(mask_structure.iter())
                .map(|(_, i)| samples.into_iter().take(*i).collect_vec())
                .collect_vec(),
        ];

        let proof = commitment_scheme
            .prove_values(TreeVec(sampled_points.clone()), &mut channel, 0)
            .unwrap();

        // Verifier side of the pcs.
        let mut channel = Blake2sChannel::default();
        let mut verifier = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);
        verifier.commit(proof.proof.commitments[0], &sizes, &mut channel);
        verifier.verify_values(TreeVec(sampled_points), proof.proof, &mut channel)
    }

    #[test]
    fn persistent_paged_oods_and_quotient_match_in_memory_pcs_proof_exactly() {
        const N_COLS: usize = 10;
        const LIFTING_LOG_SIZE: u32 = 8;
        const BINDING: &[u8] = b"stwo/paged-pcs-equivalence/v1";

        let config = PcsConfig::from_fri_and_trace_size(FriConfig::default(), LIFTING_LOG_SIZE);
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE + config.fri_config.log_blowup_factor).half_coset(),
        );
        let mut polynomials = prepare_polys::<CpuBackend, N_COLS, LIFTING_LOG_SIZE>();
        // Persistent lifted trees require the canonical nondecreasing domain
        // layout used by the production preprocessed cache.
        polynomials.sort_by_key(|poly| poly.log_size());
        let sizes = polynomials.iter().map(|poly| poly.log_size()).collect_vec();

        let mut rng = SmallRng::seed_from_u64(0);
        let mask_structure = (0..N_COLS).map(|_| rng.random_range(1..=2)).collect_vec();
        let points = [
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
        ];
        let sampled_points = TreeVec(vec![
            (0..N_COLS)
                .zip(mask_structure.iter())
                .map(|(_, count)| points.into_iter().take(*count).collect_vec())
                .collect_vec(),
        ]);

        let mut in_memory_channel = Blake2sChannel::default();
        let mut in_memory =
            CommitmentSchemeProver::<CpuBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        in_memory.set_store_polynomials_coefficients();
        let mut tree_builder = in_memory.tree_builder();
        tree_builder.extend_polys(polynomials.clone());
        tree_builder.commit(&mut in_memory_channel);
        let in_memory_proof =
            in_memory.prove_values(sampled_points.clone(), &mut in_memory_channel, 0).unwrap();

        let pool = BaseColumnPool::<CpuBackend>::new();
        let mut paged_tree = CommitmentTreeProver::<CpuBackend, Blake2sMerkleChannel>::new(
            polynomials,
            config.fri_config.log_blowup_factor,
            &twiddles,
            true,
            config.preprocessed_lifting_log_size,
            &pool,
        );
        let expected_root = paged_tree.commitment_root();
        assert_eq!(expected_root, in_memory_proof.proof.commitments[0]);
        let column_log_sizes =
            paged_tree.polynomials.iter().map(|poly| poly.evals.domain.log_size()).collect_vec();
        let cache_root = temporary_paged_pcs_root();
        let persisted = PersistentBlake2sMerkleTree::write_from_rows(
            &cache_root,
            BINDING,
            &column_log_sizes,
            config.preprocessed_lifting_log_size,
            |column, row| Ok(paged_tree.polynomials[column].evals.values.at(row)),
        )
        .unwrap();
        let reader = persisted.open_value_reader().unwrap();
        let wrong_tree_reader = persisted.open_value_reader_for_tree(1).unwrap();
        paged_tree
            .replace_commitment_with_external(Box::new(PersistentTreeStorage(persisted)))
            .unwrap();

        let mut paged_channel = Blake2sChannel::default();
        let mut paged =
            CommitmentSchemeProver::<CpuBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        paged.set_store_polynomials_coefficients();
        paged.commit_tree(MaybeOwned::Owned(paged_tree), &mut paged_channel);
        assert!(matches!(
            paged.attach_paged_lde(0, Box::new(wrong_tree_reader)),
            Err(CommitmentTreeStorageError(_))
        ));
        paged.attach_paged_lde(0, Box::new(reader)).unwrap();
        let paged_proof =
            paged.prove_values(sampled_points.clone(), &mut paged_channel, 0).unwrap();

        assert_eq!(
            serde_json::to_vec(&in_memory_proof.proof).unwrap(),
            serde_json::to_vec(&paged_proof.proof).unwrap(),
            "the persistent OODS/quotient path must preserve the PCS transcript and proof grammar",
        );

        for proof in [in_memory_proof.proof, paged_proof.proof] {
            let mut channel = Blake2sChannel::default();
            let mut verifier = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);
            verifier.commit(expected_root, &sizes, &mut channel);
            verifier.verify_values(sampled_points.clone(), proof, &mut channel).unwrap();
        }

        fs::remove_dir_all(cache_root).unwrap();
    }

    fn prove_three_trees_with_paged_sources(
        paged_trees: [bool; 3],
        store_coefficients: bool,
        failure: Option<(usize, InjectedPagedFailure)>,
    ) -> Result<CommitmentSchemeProof<Blake2sMerkleHasher>, CommitmentTreeStorageError> {
        const TRACE_LOG_SIZE: u32 = 6;
        let config =
            PcsConfig::from_fri_and_trace_size(FriConfig::new(10, 0, 2, 3, 1), TRACE_LOG_SIZE);
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(config.trace_lifting_log_size).half_coset(),
        );
        let pool = BaseColumnPool::<CpuBackend>::new();
        let cache_root = temporary_paged_pcs_root();
        let mut channel = Blake2sChannel::default();
        let mut prover =
            CommitmentSchemeProver::<CpuBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        if store_coefficients {
            prover.set_store_polynomials_coefficients();
        }
        let mut sizes = Vec::new();
        for (tree_index, paged) in paged_trees.into_iter().enumerate() {
            let polynomials = [4, 5]
                .into_iter()
                .map(|log_size| {
                    CircleCoefficients::<CpuBackend>::new(
                        (0..1_u32 << log_size)
                            .map(|row| M31::from(1000 * tree_index as u32 + 11 * row + 7))
                            .collect(),
                    )
                })
                .collect_vec();
            sizes.push(polynomials.iter().map(|polynomial| polynomial.log_size()).collect_vec());
            if paged {
                let resident_tree = CommitmentTreeProver::<CpuBackend, Blake2sMerkleChannel>::new(
                    polynomials,
                    config.fri_config.log_blowup_factor,
                    &twiddles,
                    store_coefficients,
                    config.lifting_log_size(tree_index),
                    &pool,
                );
                let layout = resident_tree.column_log_sizes().to_vec();
                let persisted = PersistentBlake2sMerkleTree::write_from_rows(
                    cache_root.join(format!("tree-{tree_index}")),
                    b"stwo/multiple-paged-pcs-trees/v1",
                    &layout,
                    config.lifting_log_size(tree_index),
                    |column, row| Ok(resident_tree.polynomials[column].evals.values.at(row)),
                )
                .unwrap();
                assert_eq!(persisted.root(), resident_tree.commitment_root());
                assert!(
                    prover
                        .attach_paged_lde(
                            tree_index,
                            Box::new(persisted.open_value_reader_for_tree(tree_index).unwrap()),
                        )
                        .is_err()
                );
                let storage = PersistentTreeStorage(persisted.clone());
                let external =
                    CommitmentTreeProver::from_external_storage(Box::new(storage)).unwrap();
                assert!(!external.has_resident_polynomials());
                prover.commit_tree(MaybeOwned::Owned(external), &mut channel);
                assert!(
                    prover
                        .attach_paged_lde(
                            tree_index,
                            Box::new(persisted.open_value_reader_for_tree(tree_index + 1).unwrap()),
                        )
                        .is_err()
                );
                assert!(
                    prover
                        .attach_paged_lde(
                            tree_index,
                            Box::new(CheckedTestPagedSource {
                                inner: Box::new(
                                    persisted.open_value_reader_for_tree(tree_index).unwrap(),
                                ),
                                reported_layout: Some(vec![]),
                                failure: None,
                            }),
                        )
                        .is_err()
                );
                let source = CheckedTestPagedSource {
                    inner: Box::new(persisted.open_value_reader_for_tree(tree_index).unwrap()),
                    reported_layout: None,
                    failure: failure
                        .filter(|(failed_tree, _)| *failed_tree == tree_index)
                        .map(|(_, mode)| mode),
                };
                if tree_index == 0 {
                    prover.attach_preprocessed_paged_lde(Box::new(source)).unwrap();
                } else {
                    prover.attach_paged_lde(tree_index, Box::new(source)).unwrap();
                }
                assert!(
                    prover
                        .attach_paged_lde(
                            tree_index,
                            Box::new(persisted.open_value_reader_for_tree(tree_index).unwrap()),
                        )
                        .is_err()
                );
            } else {
                let mut builder = prover.tree_builder();
                builder.extend_polys(polynomials);
                builder.commit(&mut channel);
            }
        }
        let points = [SECURE_FIELD_CIRCLE_GEN.mul(123_457), SECURE_FIELD_CIRCLE_GEN.mul(987_653)];
        let sampled_points = TreeVec(vec![vec![points.to_vec(), points[..1].to_vec()]; 3]);
        let result = prover
            .prove_values(sampled_points.clone(), &mut channel, 0)
            .map(|extended| extended.proof);
        if cache_root.exists() {
            fs::remove_dir_all(cache_root).unwrap();
        }
        let proof = result?;
        let mut verifier_channel = Blake2sChannel::default();
        let mut verifier = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);
        for (root, sizes) in proof.commitments.iter().zip(&sizes) {
            verifier.commit(*root, sizes, &mut verifier_channel);
        }
        verifier.verify_values(sampled_points, proof.clone(), &mut verifier_channel).unwrap();
        Ok(proof)
    }

    #[test]
    fn persistent_paged_sources_match_three_tree_proof_and_resident_fallback() {
        for store_coefficients in [false, true] {
            let reference = prove_three_trees_with_paged_sources(
                [false, false, false],
                store_coefficients,
                None,
            )
            .unwrap();
            for paged in [[true, true, true], [true, false, true]] {
                let proof =
                    prove_three_trees_with_paged_sources(paged, store_coefficients, None).unwrap();
                assert_eq!(
                    serde_json::to_vec(&reference).unwrap(),
                    serde_json::to_vec(&proof).unwrap(),
                );
            }
        }
    }

    #[test]
    fn persistent_paged_sources_fail_closed_on_each_tree_reader() {
        for tree_index in 0..3 {
            for mode in [InjectedPagedFailure::Oods, InjectedPagedFailure::Page] {
                let error = prove_three_trees_with_paged_sources(
                    [true, true, true],
                    true,
                    Some((tree_index, mode)),
                )
                .unwrap_err();
                assert!(error.to_string().contains("injected attached-tree"));
            }
        }
    }

    #[test]
    fn test_pcs_prove_and_verify_cpu() {
        assert!(prove_and_verify_pcs::<CpuBackend, true>().is_ok());
    }
    #[test]
    fn test_pcs_prove_and_verify_simd() {
        assert!(prove_and_verify_pcs::<SimdBackend, true>().is_ok());
    }
    #[test]
    fn test_pcs_prove_and_verify_simd_with_barycentric() {
        assert!(prove_and_verify_pcs::<SimdBackend, false>().is_ok());
    }

    #[test]
    fn test_pcs_rejects_malformed_serialized_proof_shapes() {
        const N_COLS: usize = 4;
        const LIFTING_LOG_SIZE: u32 = 6;

        let config = PcsConfig::from_fri_and_trace_size(FriConfig::default(), LIFTING_LOG_SIZE);
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE + config.fri_config.log_blowup_factor).half_coset(),
        );
        let mut prover =
            CommitmentSchemeProver::<CpuBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        prover.set_store_polynomials_coefficients();
        let polys = prepare_polys::<CpuBackend, N_COLS, LIFTING_LOG_SIZE>();
        let sizes = polys.iter().map(|poly| poly.log_size()).collect_vec();
        let mut prover_channel = Blake2sChannel::default();
        let mut builder = prover.tree_builder();
        builder.extend_polys(polys);
        builder.commit(&mut prover_channel);

        let mut rng = SmallRng::seed_from_u64(0);
        let point = SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>());
        let points = TreeVec(vec![(0..N_COLS).map(|_| vec![point]).collect_vec()]);
        let proof = prover.prove_values(points.clone(), &mut prover_channel, 0).unwrap().proof;
        let root = proof.commitments[0];

        // Exercise the actual deserialization boundary as well as verify_values.
        let verify = |proof: CommitmentSchemeProof<Blake2sMerkleHasher>,
                      points: TreeVec<Vec<Vec<CirclePoint<SecureField>>>>| {
            let encoded = serde_json::to_vec(&proof).unwrap();
            let decoded = serde_json::from_slice(&encoded).unwrap();
            let mut channel = Blake2sChannel::default();
            let mut verifier = CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);
            verifier.commit(root, &sizes, &mut channel);
            verifier.verify_values(points, decoded, &mut channel)
        };

        assert!(verify(proof.clone(), points.clone()).is_ok());

        let mut invalid = proof.clone();
        assert!(invalid.queried_values[0][0].pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::Merkle(MerkleVerificationError::InvalidColumnShape))
        ));

        let mut invalid = proof.clone();
        assert!(invalid.queried_values[0].pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::Merkle(MerkleVerificationError::InvalidColumnShape))
        ));

        let mut invalid = proof.clone();
        assert!(invalid.decommitments.pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut invalid = proof.clone();
        assert!(invalid.queried_values.pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut invalid = proof.clone();
        assert!(invalid.sampled_values[0][0].pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut invalid = proof.clone();
        assert!(invalid.sampled_values[0].pop().is_some());
        assert!(matches!(
            verify(invalid, points.clone()),
            Err(VerificationError::InvalidStructure(_))
        ));

        // Even matching sample/point shapes must contain all committed columns.
        let mut invalid = proof.clone();
        let mut shorter_points = points.clone();
        assert!(invalid.sampled_values[0].pop().is_some());
        assert!(shorter_points[0].pop().is_some());
        assert!(matches!(
            verify(invalid, shorter_points),
            Err(VerificationError::InvalidStructure(_))
        ));

        let mut invalid = proof;
        assert!(invalid.sampled_values.pop().is_some());
        assert!(matches!(verify(invalid, points), Err(VerificationError::InvalidStructure(_))));
    }

    /// Tests that SIMD quotient computation produces low-degree quotients even when the trace
    /// polynomial is very small (subdomain size < N_LANES).
    #[test]
    fn test_simd_quotients_are_low_degree_small_trace() {
        let mut rng = SmallRng::seed_from_u64(0);
        const LOG_SIZE: u32 = 3;
        const LOG_BLOWUP_FACTOR: u32 = 4;

        let polynomial = CpuCirclePoly::new((0..1 << LOG_SIZE).map(M31::from).collect());
        let eval_domain = CanonicCoset::new(LOG_SIZE + LOG_BLOWUP_FACTOR).circle_domain();
        let cpu_eval = polynomial.evaluate(eval_domain);
        let simd_eval = CircleEvaluation::new(eval_domain, BaseColumn::from_cpu(&cpu_eval.values));

        let sample_points = [
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
            SECURE_FIELD_CIRCLE_GEN.mul(rng.random::<u128>()),
        ];
        let samples = sample_points
            .into_iter()
            .map(|x| PointSample { point: x, value: polynomial.eval_at_point(x) })
            .collect_vec();
        let rand_coeff =
            SecureField::from_m31_array(std::array::from_fn(|_| M31::from(rng.random::<u32>())));
        let twiddles = SimdBackend::precompute_twiddles(eval_domain.half_coset);
        let quot_eval = compute_fri_quotients(
            &TreeVec(vec![vec![&simd_eval]]),
            &TreeVec(vec![vec![samples]]),
            rand_coeff,
            LOG_SIZE + LOG_BLOWUP_FACTOR,
            1,
            &twiddles,
            LOG_BLOWUP_FACTOR,
        );
        let mut coeffs = quot_eval
            .values
            .columns
            .iter()
            .map(|c| CpuCircleEvaluation::new(eval_domain, c.to_cpu()).interpolate())
            .collect_vec();
        let zeros = coeffs[0].coeffs.split_off((1 << LOG_SIZE) - 1);

        assert!(zeros.iter().all(|c| c.is_zero()));
    }
}
