use std::ops::Range;

use itertools::Itertools;
use num_traits::Zero;

use super::quotient_ops::{PAGED_QUOTIENT_PAGE_ROWS, PagedLdeColumns, PagedLdeColumnsError};
use crate::core::fields::batch_inverse;
#[cfg(test)]
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SecureField;
use crate::core::pcs::quotients::{
    ColumnSampleBatch, PointSample, QuotientConstants,
    build_samples_with_randomness_and_periodicity, quotient_constants,
};
use crate::core::pcs::{PcsHardening, TreeVec};
use crate::core::poly::circle::CanonicCoset;
use crate::core::utils::bit_reverse_index;
use crate::prover::CommitmentTreeStorageError;
use crate::prover::backend::simd::cm31::PackedCM31;
use crate::prover::backend::simd::domain::CircleDomainBitRevIterator;
use crate::prover::backend::simd::m31::{N_LANES, PackedBaseField};
use crate::prover::backend::simd::qm31::PackedSecureField;
use crate::prover::fri::paged::PagedSecureSource;

#[derive(Clone, Copy)]
struct ColumnLocation {
    tree: usize,
    column: usize,
    log_size: u32,
}

/// Evaluates the existing verifier's FRI quotient formula on bounded LDE pages.
/// No full-domain numerator, FFT or quotient output is materialized.
pub struct DirectFriQuotientSource<'a, S: PagedLdeColumns + ?Sized> {
    source: &'a mut S,
    columns: Vec<ColumnLocation>,
    batches: Vec<ColumnSampleBatch>,
    constants: QuotientConstants,
    lifting_log_size: u32,
    max_page_rows: usize,
    working_bound_bytes: usize,
}

impl<'a, S: PagedLdeColumns + ?Sized> DirectFriQuotientSource<'a, S> {
    pub fn new(
        source: &'a mut S,
        column_log_sizes: &TreeVec<Vec<u32>>,
        samples: &TreeVec<Vec<Vec<PointSample>>>,
        random_coeff: SecureField,
        lifting_log_size: u32,
        max_page_rows: usize,
        maximum_working_bytes: usize,
    ) -> Result<Self, PagedLdeColumnsError> {
        if !(1..=30).contains(&lifting_log_size)
            || max_page_rows == 0
            || max_page_rows > PAGED_QUOTIENT_PAGE_ROWS
            || column_log_sizes.len() != samples.len()
        {
            return Err(PagedLdeColumnsError::Layout("invalid direct quotient page layout"));
        }
        let mut columns = Vec::new();
        let mut terms = 0usize;
        for (tree, (logs, sample_columns)) in
            column_log_sizes.iter().zip(samples.iter()).enumerate()
        {
            if logs.len() != sample_columns.len() {
                return Err(PagedLdeColumnsError::Layout("quotient sample-column count differs"));
            }
            for (column, (&log_size, column_samples)) in logs.iter().zip(sample_columns).enumerate()
            {
                if !(1..=lifting_log_size).contains(&log_size) {
                    return Err(PagedLdeColumnsError::Layout("quotient column exceeds its domain"));
                }
                if column_samples.iter().any(|sample| sample.point.y.1.is_zero()) {
                    return Err(PagedLdeColumnsError::Layout(
                        "direct quotient sample does not define a complex-conjugate line",
                    ));
                }
                terms = terms
                    .checked_add(column_samples.len())
                    .and_then(|count| count.checked_add(usize::from(column_samples.len() == 2)))
                    .ok_or(PagedLdeColumnsError::Layout("quotient sample count overflows"))?;
                columns.push(ColumnLocation { tree, column, log_size });
            }
        }
        // Includes vector growth, coefficients, one source page, packed/scalar
        // output and bounded batch-inversion scratch; excludes the source's own buffers.
        let working_bound_bytes = terms
            .checked_add(columns.len())
            .and_then(|count| count.checked_mul(512))
            .and_then(|bytes| bytes.checked_add(64 * 1024))
            .and_then(|bytes| bytes.checked_add(max_page_rows.checked_mul(128)?))
            .ok_or(PagedLdeColumnsError::Layout("direct quotient working size overflows"))?;
        if working_bound_bytes > maximum_working_bytes {
            return Err(PagedLdeColumnsError::Layout(
                "direct quotient pages exceed the working limit",
            ));
        }
        // Only the unhardened profile reaches this source, and its columns are sampled around one
        // out-of-domain point.
        let samples_with_randomness = build_samples_with_randomness_and_periodicity(
            samples,
            column_log_sizes.iter().map(|logs| logs.iter().copied()).collect(),
            lifting_log_size,
            PcsHardening::default().periodicity_points,
            random_coeff,
        );
        let batches =
            ColumnSampleBatch::new_vec(&samples_with_randomness.iter().flatten().collect_vec());
        if batches.iter().any(|batch| batch.point.y.1.is_zero()) {
            return Err(PagedLdeColumnsError::Layout(
                "direct quotient periodicity sample does not define a complex-conjugate line",
            ));
        }
        let constants = quotient_constants(&batches);
        Ok(Self {
            source,
            columns,
            batches,
            constants,
            lifting_log_size,
            max_page_rows,
            working_bound_bytes,
        })
    }

    pub fn working_bound_bytes(&self) -> usize {
        self.working_bound_bytes
    }

    pub fn max_page_rows(&self) -> usize {
        self.max_page_rows
    }

    pub fn read_rows(
        &mut self,
        rows: Range<usize>,
    ) -> Result<Vec<SecureField>, PagedLdeColumnsError> {
        if rows.start > rows.end
            || rows.end > 1usize << self.lifting_log_size
            || rows.len() > self.max_page_rows
        {
            return Err(PagedLdeColumnsError::Layout("direct quotient page is out of range"));
        }
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        if rows.start.is_multiple_of(N_LANES) && rows.len().is_multiple_of(N_LANES) {
            self.read_packed(rows)
        } else {
            self.read_scalar(rows)
        }
    }

    fn read_scalar(
        &mut self,
        rows: Range<usize>,
    ) -> Result<Vec<SecureField>, PagedLdeColumnsError> {
        let domain = CanonicCoset::new(self.lifting_log_size).circle_domain();
        let points = rows
            .clone()
            .map(|row| domain.at(bit_reverse_index(row, self.lifting_log_size)))
            .collect_vec();
        let mut output = vec![SecureField::zero(); rows.len()];
        for (batch, coefficients) in self.batches.iter().zip(&self.constants.line_coeffs) {
            let denominators = points
                .iter()
                .map(|point| {
                    (batch.point.x.0 - point.x) * batch.point.y.1
                        - (batch.point.y.0 - point.y) * batch.point.x.1
                })
                .collect_vec();
            if denominators.iter().any(Zero::is_zero) {
                return Err(PagedLdeColumnsError::Layout("zero direct quotient denominator"));
            }
            let inverses = batch_inverse(&denominators);
            let mut numerator = vec![SecureField::zero(); rows.len()];
            let mut first_linear = SecureField::zero();
            for (column, &(a, b, c)) in batch.cols_vals_randpows.iter().zip(coefficients) {
                let location = self.columns[column.column_index];
                let source_rows = lifted_range(&rows, self.lifting_log_size - location.log_size);
                let values =
                    self.source.read_page(location.tree, location.column, source_rows.clone())?;
                if values.len() != source_rows.len() {
                    return Err(PagedLdeColumnsError::Layout(
                        "direct quotient source page is truncated",
                    ));
                }
                let shift = self.lifting_log_size - location.log_size;
                for (offset, row) in rows.clone().enumerate() {
                    let index = lifted_index(row, shift) - source_rows.start;
                    numerator[offset] += c * values[index] - b;
                }
                first_linear += a;
            }
            for (((out, numerator), point), inverse) in
                output.iter_mut().zip(numerator).zip(&points).zip(inverses)
            {
                *out += (numerator - first_linear * point.y).mul_cm31(inverse);
            }
        }
        Ok(output)
    }

    fn read_packed(
        &mut self,
        rows: Range<usize>,
    ) -> Result<Vec<SecureField>, PagedLdeColumnsError> {
        let domain = CanonicCoset::new(self.lifting_log_size).circle_domain();
        let points = CircleDomainBitRevIterator::new(domain)
            .start_at(rows.start / N_LANES)
            .take(rows.len() / N_LANES)
            .collect_vec();
        let mut output = vec![PackedSecureField::zero(); points.len()];
        for (batch, coefficients) in self.batches.iter().zip(&self.constants.line_coeffs) {
            let prx = PackedCM31::broadcast(batch.point.x.0);
            let pry = PackedCM31::broadcast(batch.point.y.0);
            let pix = PackedCM31::broadcast(batch.point.x.1);
            let piy = PackedCM31::broadcast(batch.point.y.1);
            let denominators = points
                .iter()
                .map(|point| (prx - point.x) * piy - (pry - point.y) * pix)
                .collect_vec();
            if denominators.iter().any(|value| value.to_array().iter().any(Zero::is_zero)) {
                return Err(PagedLdeColumnsError::Layout("zero direct quotient denominator"));
            }
            let inverses = batch_inverse(&denominators);
            let mut numerator = vec![PackedSecureField::zero(); points.len()];
            let mut first_linear = SecureField::zero();
            for (column, &(a, b, c)) in batch.cols_vals_randpows.iter().zip(coefficients) {
                let location = self.columns[column.column_index];
                let shift = self.lifting_log_size - location.log_size;
                let source_rows = lifted_range(&rows, shift);
                let values =
                    self.source.read_page(location.tree, location.column, source_rows.clone())?;
                if values.len() != source_rows.len() {
                    return Err(PagedLdeColumnsError::Layout(
                        "direct quotient source page is truncated",
                    ));
                }
                let c = PackedSecureField::broadcast(c);
                let b = PackedSecureField::broadcast(b);
                for (packed_row, accumulator) in numerator.iter_mut().enumerate() {
                    let first = rows.start + packed_row * N_LANES;
                    let values = PackedBaseField::from_array(std::array::from_fn(|lane| {
                        values[lifted_index(first + lane, shift) - source_rows.start]
                    }));
                    *accumulator += c * values - b;
                }
                first_linear += a;
            }
            let first_linear = PackedSecureField::broadcast(first_linear);
            for (((out, numerator), point), inverse) in
                output.iter_mut().zip(numerator).zip(&points).zip(inverses)
            {
                *out += (numerator - first_linear * point.y) * inverse;
            }
        }
        Ok(output.into_iter().flat_map(|value| value.to_array()).collect())
    }
}

impl<S: PagedLdeColumns + ?Sized> PagedSecureSource for DirectFriQuotientSource<'_, S> {
    fn log_size(&self) -> u32 {
        self.lifting_log_size
    }

    fn read_qm31_page(
        &mut self,
        start: usize,
        destination: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError> {
        let end = start
            .checked_add(destination.len())
            .ok_or_else(|| CommitmentTreeStorageError::new("direct quotient page overflows"))?;
        let values = self
            .read_rows(start..end)
            .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))?;
        destination.copy_from_slice(&values);
        Ok(())
    }
}

fn lifted_index(row: usize, log_ratio: u32) -> usize {
    (row >> (log_ratio + 1) << 1) + (row & 1)
}

fn lifted_range(rows: &Range<usize>, log_ratio: u32) -> Range<usize> {
    if log_ratio == 0 {
        return rows.clone();
    }
    (rows.start >> (log_ratio + 1) << 1)..(((rows.end - 1) >> (log_ratio + 1) << 1) + 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::circle::SECURE_FIELD_CIRCLE_GEN;
    use crate::core::pcs::quotients::fri_answers;
    use crate::prover::backend::cpu::CpuCirclePoly;
    use crate::prover::backend::simd::SimdBackend;
    use crate::prover::backend::simd::column::BaseColumn;
    use crate::prover::backend::{Column, CpuBackend};
    use crate::prover::pcs::quotient_ops::compute_fri_quotients;
    use crate::prover::poly::BitReversedOrder;
    use crate::prover::poly::circle::{CircleEvaluation, PolyOps};

    struct Pages {
        values: TreeVec<Vec<Vec<BaseField>>>,
        reads: usize,
        fail_after: Option<usize>,
        truncated: bool,
    }

    impl PagedLdeColumns for Pages {
        fn column_log_sizes(&self) -> &[u32] {
            &[]
        }
        fn read_page(
            &mut self,
            tree: usize,
            column: usize,
            rows: Range<usize>,
        ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
            if self.fail_after.is_some_and(|limit| self.reads >= limit) {
                return Err(PagedLdeColumnsError::source(
                    "injected late direct-quotient read failure",
                ));
            }
            self.reads += 1;
            assert!(rows.len() <= PAGED_QUOTIENT_PAGE_ROWS);
            let values = self
                .values
                .get(tree)
                .and_then(|tree| tree.get(column))
                .and_then(|column| column.get(rows))
                .ok_or(PagedLdeColumnsError::Layout("invalid direct-quotient test read"))?;
            let mut values = values.to_vec();
            if self.truncated {
                values.pop();
            }
            Ok(values)
        }
    }

    struct Fixture {
        cpu: TreeVec<Vec<CircleEvaluation<CpuBackend, BaseField, BitReversedOrder>>>,
        layout: TreeVec<Vec<u32>>,
        samples: TreeVec<Vec<Vec<PointSample>>>,
        values: TreeVec<Vec<Vec<BaseField>>>,
        lifting_log: u32,
    }

    fn fixture(blowup: u32, extra_lift: u32) -> Fixture {
        let degrees = TreeVec::new(vec![vec![4u32, 6], vec![5, 4], vec![6]]);
        let lifting_log = 6 + blowup + extra_lift;
        let points = [SECURE_FIELD_CIRCLE_GEN.mul(123_457), SECURE_FIELD_CIRCLE_GEN.mul(987_653)];
        let mut serial = 0u32;
        let polynomials = degrees.as_cols_ref().map_cols(|&log| {
            serial += 1;
            CpuCirclePoly::new(
                (0..1u32 << log)
                    .map(|row| BaseField::from(row * row + row * 7 + serial * 13 + 1))
                    .collect(),
            )
        });
        let cpu = polynomials.as_cols_ref().map_cols(|polynomial| {
            polynomial.evaluate(CanonicCoset::new(polynomial.log_size() + blowup).circle_domain())
        });
        let layout = cpu.as_cols_ref().map_cols(|column| column.domain.log_size());
        let mut serial = 0usize;
        let samples = polynomials.as_cols_ref().map_cols(|polynomial| {
            let log = polynomial.log_size() + blowup;
            let count = if serial % 3 == 1 { 1 } else { 2 };
            serial += 1;
            points[..count]
                .iter()
                .map(|&point| PointSample {
                    point,
                    // The claim belongs to the polynomial lifted to the global
                    // domain; the smaller column is evaluated at the doubled point.
                    value: polynomial.eval_at_point(point.repeated_double(lifting_log - log)),
                })
                .collect::<Vec<_>>()
        });
        let values = cpu.as_cols_ref().map_cols(|column| column.values.to_cpu());
        Fixture { cpu, layout, samples, values, lifting_log }
    }

    fn pages(values: &TreeVec<Vec<Vec<BaseField>>>) -> Pages {
        Pages { values: values.clone(), reads: 0, fail_after: None, truncated: false }
    }

    #[test]
    fn direct_quotient_pages_match_cpu_simd_and_verifier_on_the_complete_lifted_domain() {
        let random = SecureField::from_m31_array(std::array::from_fn(|coordinate| {
            BaseField::from(coordinate as u32 * 3 + 17)
        }));
        for blowup in [1, 2] {
            for extra_lift in [0, 1] {
                let fixture = fixture(blowup, extra_lift);
                let domain = CanonicCoset::new(fixture.lifting_log).circle_domain();
                let twiddles = CpuBackend::precompute_twiddles(domain.half_coset);
                let cpu = compute_fri_quotients::<CpuBackend>(
                    &fixture.cpu.as_cols_ref(),
                    &fixture.samples,
                    random,
                    fixture.lifting_log,
                    1,
                    &twiddles,
                    blowup,
                )
                .values
                .to_vec();
                let simd_columns = fixture.cpu.as_cols_ref().map_cols(|column| {
                    CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(
                        column.domain,
                        BaseColumn::from_cpu(&column.values),
                    )
                });
                let simd_twiddles = SimdBackend::precompute_twiddles(domain.half_coset);
                let simd = compute_fri_quotients::<SimdBackend>(
                    &simd_columns.as_cols_ref(),
                    &fixture.samples,
                    random,
                    fixture.lifting_log,
                    1,
                    &simd_twiddles,
                    blowup,
                )
                .values
                .to_vec();
                let positions = (0..domain.size()).collect::<Vec<_>>();
                let queried = TreeVec::new(
                    fixture
                        .values
                        .iter()
                        .zip(fixture.layout.iter())
                        .map(|(tree, logs)| {
                            tree.iter()
                                .zip(logs)
                                .map(|(column, &log)| {
                                    positions
                                        .iter()
                                        .map(|&row| {
                                            column[lifted_index(row, fixture.lifting_log - log)]
                                        })
                                        .collect()
                                })
                                .collect()
                        })
                        .collect(),
                );
                let verifier = fri_answers(
                    fixture.layout.clone(),
                    fixture.samples.clone(),
                    random,
                    &positions,
                    queried,
                    fixture.lifting_log,
                    1,
                )
                .unwrap();
                assert_eq!(
                    cpu, simd,
                    "resident backend parity: blowup={blowup}, extra_lift={extra_lift}"
                );
                assert_eq!(
                    cpu, verifier,
                    "verifier parity: blowup={blowup}, extra_lift={extra_lift}"
                );
                let mut source = pages(&fixture.values);
                let mut direct = DirectFriQuotientSource::new(
                    &mut source,
                    &fixture.layout,
                    &fixture.samples,
                    random,
                    fixture.lifting_log,
                    64,
                    1024 * 1024,
                )
                .unwrap();
                let mut actual = Vec::with_capacity(domain.size());
                for start in (0..domain.size()).step_by(64) {
                    actual
                        .extend(direct.read_rows(start..(start + 64).min(domain.size())).unwrap());
                }
                assert_eq!(
                    actual, verifier,
                    "direct SIMD pages: blowup={blowup}, extra_lift={extra_lift}"
                );
                for start in (1..domain.size() - 7).step_by(11) {
                    assert_eq!(
                        direct.read_rows(start..start + 7).unwrap(),
                        verifier[start..start + 7],
                        "unaligned scalar page start={start}"
                    );
                }
                let mut destination = vec![SecureField::zero(); 32];
                direct.read_qm31_page(16, &mut destination).unwrap();
                assert_eq!(destination, verifier[16..48]);
                assert!(direct.read_rows(domain.size()..domain.size()).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn direct_quotient_reader_failures_do_not_modify_the_destination() {
        let fixture = fixture(2, 1);
        let random = SecureField::from(17);
        for (start, length) in [(3, 7), (16, 32)] {
            for truncated in [false, true] {
                let mut source = pages(&fixture.values);
                source.fail_after = if truncated { None } else { Some(2) };
                source.truncated = truncated;
                let mut direct = DirectFriQuotientSource::new(
                    &mut source,
                    &fixture.layout,
                    &fixture.samples,
                    random,
                    fixture.lifting_log,
                    64,
                    1024 * 1024,
                )
                .unwrap();
                let mut destination = vec![SecureField::from(91); length];
                let expected = destination.clone();
                assert!(direct.read_qm31_page(start, &mut destination).is_err());
                assert_eq!(destination, expected);
                drop(direct);
                assert_eq!(source.reads, if truncated { 1 } else { 2 });
            }
        }
    }

    #[test]
    fn direct_quotient_admission_rejects_budget_and_bad_shape_without_reads() {
        let fixture = fixture(1, 1);
        let mut source = pages(&fixture.values);
        assert!(
            DirectFriQuotientSource::new(
                &mut source,
                &fixture.layout,
                &fixture.samples,
                SecureField::from(17),
                fixture.lifting_log,
                64,
                0,
            )
            .is_err()
        );
        let mut bad_samples = fixture.samples.clone();
        bad_samples[1].pop();
        assert!(
            DirectFriQuotientSource::new(
                &mut source,
                &fixture.layout,
                &bad_samples,
                SecureField::from(17),
                fixture.lifting_log,
                64,
                1024 * 1024,
            )
            .is_err()
        );
        let mut bad_layout = fixture.layout.clone();
        bad_layout[0][0] = fixture.lifting_log + 1;
        assert!(
            DirectFriQuotientSource::new(
                &mut source,
                &bad_layout,
                &fixture.samples,
                SecureField::from(17),
                fixture.lifting_log,
                64,
                1024 * 1024,
            )
            .is_err()
        );
        let mut bad_point = fixture.samples.clone();
        bad_point[0][0][0].point = CanonicCoset::new(5).circle_domain().at(0).into_ef();
        assert!(
            DirectFriQuotientSource::new(
                &mut source,
                &fixture.layout,
                &bad_point,
                SecureField::from(17),
                fixture.lifting_log,
                64,
                1024 * 1024,
            )
            .is_err()
        );
        for page_rows in [0, PAGED_QUOTIENT_PAGE_ROWS + 1] {
            assert!(
                DirectFriQuotientSource::new(
                    &mut source,
                    &fixture.layout,
                    &fixture.samples,
                    SecureField::from(17),
                    fixture.lifting_log,
                    page_rows,
                    1024 * 1024,
                )
                .is_err()
            );
        }
        assert_eq!(source.reads, 0);
        let mut direct = DirectFriQuotientSource::new(
            &mut source,
            &fixture.layout,
            &fixture.samples,
            SecureField::from(17),
            fixture.lifting_log,
            64,
            1024 * 1024,
        )
        .unwrap();
        let mut destination = [SecureField::from(91); 2];
        assert!(direct.read_qm31_page(usize::MAX, &mut destination).is_err());
        assert_eq!(destination, [SecureField::from(91); 2]);
        assert!(direct.read_rows(0..65).is_err());
    }
}
