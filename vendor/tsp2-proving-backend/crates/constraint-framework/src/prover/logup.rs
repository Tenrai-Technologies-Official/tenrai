use itertools::{Itertools, multizip};
use num_traits::Zero;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use stwo::core::ColumnVec;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::{SecureColumn, SecureColumnByCoordsMutSlice};
use stwo::prover::backend::simd::m31::{LOG_N_LANES, N_LANES, PackedBaseField};
use stwo::prover::backend::simd::prefix_sum::inclusive_prefix_sum;
use stwo::prover::backend::simd::qm31::{PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE, PackedSecureField};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo::prover::secure_column::SecureColumnByCoords;

// SIMD backend generator for logup interaction trace.
pub struct LogupTraceGenerator {
    log_size: u32,
    /// Current allocated interaction columns.
    trace: Vec<SecureColumnByCoords<SimdBackend>>,
    /// Denominator expressions (z + sum_i alpha^i * x_i) being generated for the current lookup.
    denom: SecureColumn,
}
impl LogupTraceGenerator {
    pub fn new(log_size: u32) -> Self {
        assert!(log_size >= LOG_N_LANES, "lookup trace is smaller than one SIMD row");
        let trace = vec![];
        let denom = SecureColumn::zeros(1 << log_size);
        Self { log_size, trace, denom }
    }

    /// Legacy constructor retained for existing callers. The buffers are initialized
    /// in the same way as [`Self::new`].
    ///
    /// # Safety
    ///
    /// Callers must write every row of each lookup column before finalizing it.
    pub unsafe fn uninitialized(log_size: u32) -> Self {
        Self::new(log_size)
    }

    /// Allocate a new lookup column.
    pub fn new_col(&mut self) -> LogupColGenerator<'_> {
        let log_size = self.log_size;
        LogupColGenerator {
            trace_gen: self,
            numerator: SecureColumnByCoords::<SimdBackend>::zeros(1 << log_size),
        }
    }

    pub fn col_from_iter(
        &mut self,
        iter: impl ExactSizeIterator<Item = (PackedSecureField, PackedSecureField)>,
    ) {
        let length = 1 << self.log_size;
        assert_eq!(iter.len() * N_LANES, length);
        let mut col_gen = self.new_col();
        for (vec_row, (numerator, denom)) in iter.enumerate() {
            col_gen.write_frac(vec_row, numerator, denom);
        }
        col_gen.finalize_col();
    }

    #[cfg(feature = "parallel")]
    pub fn col_from_par_iter(
        &mut self,
        iter: impl IndexedParallelIterator<Item = (PackedSecureField, PackedSecureField)>,
    ) {
        use stwo::prover::backend::simd::column::BaseColumn;

        let length = 1 << self.log_size;
        assert_eq!(iter.len() * N_LANES, length);

        let (((c0, c1), c2), c3) = (self.denom.data.par_iter_mut())
            .zip(iter)
            .map(|(dst_denom, (numerator, denom))| {
                *dst_denom = denom;
                let [c0, c1, c2, c3] = numerator.into_packed_m31s();
                (((c0, c1), c2), c3)
            })
            .unzip();
        let columns = [c0, c1, c2, c3].map(BaseColumn::from_simd);
        let numerator = SecureColumnByCoords::<SimdBackend> { columns };

        LogupColGenerator { trace_gen: self, numerator }.finalize_col();
    }

    /// Finalize the trace. Returns the trace and the total sum of the last column.
    /// The last column is shifted by the cumsum_shift.
    pub fn finalize_last(
        mut self,
    ) -> (ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>, SecureField) {
        let mut last_col_coords = self.trace.pop().unwrap().columns;

        // Compute cumsum_shift.
        let coordinate_sums = last_col_coords
            .each_ref()
            .map(|c| c.data.iter().copied().sum::<PackedBaseField>().pointwise_sum());
        let claimed_sum = SecureField::from_m31_array(coordinate_sums);
        let cumsum_shift = claimed_sum / BaseField::from_u32_unchecked(1 << self.log_size);
        let packed_cumsum_shift = PackedSecureField::broadcast(cumsum_shift);

        last_col_coords.iter_mut().enumerate().for_each(|(i, c)| {
            c.data.iter_mut().for_each(|x| *x -= packed_cumsum_shift.into_packed_m31s()[i])
        });
        let coord_prefix_sum = last_col_coords.map(inclusive_prefix_sum);
        let secure_prefix_sum = SecureColumnByCoords { columns: coord_prefix_sum };
        self.trace.push(secure_prefix_sum);
        let trace = self
            .trace
            .into_iter()
            .flat_map(|eval| {
                eval.columns.map(|col| {
                    CircleEvaluation::new(CanonicCoset::new(self.log_size).circle_domain(), col)
                })
            })
            .collect_vec();
        (trace, claimed_sum)
    }
}

/// Trace generator for a single lookup column.
pub struct LogupColGenerator<'a> {
    trace_gen: &'a mut LogupTraceGenerator,
    /// Numerator expressions (i.e. multiplicities) being generated for the current lookup.
    numerator: SecureColumnByCoords<SimdBackend>,
}
impl LogupColGenerator<'_> {
    /// Write a fraction to the column at a row.
    pub fn write_frac(
        &mut self,
        vec_row: usize,
        numerator: PackedSecureField,
        denom: PackedSecureField,
    ) {
        assert!(vec_row < self.trace_gen.denom.data.len(), "lookup row out of bounds");
        debug_assert!(
            denom.to_array().iter().all(|x| *x != SecureField::zero()),
            "{:?}",
            ("denom at vec_row {} is zero {}", denom, vec_row)
        );
        // All numerator columns and the denominator have the same packed length.
        unsafe {
            self.numerator.set_packed(vec_row, numerator);
            *self.trace_gen.denom.data.get_unchecked_mut(vec_row) = denom;
        }
    }

    /// Finalizes generating the column.
    pub fn finalize_col(mut self) {
        // Use exactly the same boundaries as PackedSecureField::batch_inverse. In particular,
        // this preserves its behavior for zero lanes as well as all nonzero inputs, while
        // keeping only one chunk of inverse values per worker instead of an entire column.
        let chunk_size =
            std::cmp::min(PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE, self.trace_gen.denom.data.len());

        // `trace` isn't mutated until after this loop, so the last column is the same for every
        // row; look it up once instead of re-deriving it from the `Vec` on every row.
        let prev_col = self.trace_gen.trace.last();

        #[cfg(feature = "parallel")]
        let chunks_iter = {
            let denom_chunks = self.trace_gen.denom.data.par_chunks(chunk_size);
            let numerator_chunks = self.numerator.par_chunks_mut(chunk_size);
            (numerator_chunks, denom_chunks).into_par_iter()
        };

        #[cfg(not(feature = "parallel"))]
        let chunks_iter = {
            let denom_chunks = self.trace_gen.denom.data.chunks(chunk_size);
            let numerator_chunks = self.numerator.chunks_mut(chunk_size);
            numerator_chunks.zip(denom_chunks)
        };

        let process_chunk = |inverse_buffer: &mut Vec<PackedSecureField>,
                             (chunk_idx, (mut numerator_chunk, denom_chunk)): (
            usize,
            (SecureColumnByCoordsMutSlice<'_>, &[PackedSecureField]),
        )| {
            let inverse_chunk = &mut inverse_buffer[..denom_chunk.len()];
            PackedSecureField::batch_inverse(denom_chunk, inverse_chunk);
            for (idx_in_chunk, denom_item) in inverse_chunk.iter().enumerate() {
                unsafe {
                    let vec_row = chunk_idx * chunk_size + idx_in_chunk;
                    let value = numerator_chunk.packed_at(idx_in_chunk) * *denom_item;
                    let prev_value = prev_col
                        .map(|col| col.packed_at(vec_row))
                        .unwrap_or_else(PackedSecureField::zero);
                    numerator_chunk.set_packed(idx_in_chunk, value + prev_value)
                }
            }
        };

        #[cfg(feature = "parallel")]
        chunks_iter
            .enumerate()
            .for_each_init(|| vec![PackedSecureField::zero(); chunk_size], process_chunk);

        #[cfg(not(feature = "parallel"))]
        {
            let mut inverse_buffer = vec![PackedSecureField::zero(); chunk_size];
            chunks_iter.enumerate().for_each(|chunk| process_chunk(&mut inverse_buffer, chunk));
        }

        self.trace_gen.trace.push(self.numerator)
    }

    // TODO(Ohad): remove.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = FractionWriter<'_>> {
        let denom = self.trace_gen.denom.data.iter_mut();
        let [coord0, coord1, coord2, coord3] =
            self.numerator.columns.each_mut().map(|s| &mut s.data);
        multizip((coord0, coord1, coord2, coord3, denom))
            .map(|(n0, n1, n2, n3, d)| FractionWriter { numerator: [n0, n1, n2, n3], denom: d })
    }

    // TODO(Ohad): remove.
    #[cfg(feature = "parallel")]
    pub fn par_iter_mut(&mut self) -> impl IndexedParallelIterator<Item = FractionWriter<'_>> {
        let [coord0, coord1, coord2, coord3] =
            self.numerator.columns.each_mut().map(|s| &mut s.data);
        (coord0, coord1, coord2, coord3, &mut self.trace_gen.denom.data)
            .into_par_iter()
            .map(|(n0, n1, n2, n3, d)| FractionWriter { numerator: [n0, n1, n2, n3], denom: d })
    }
}

/// Exposes a writer for writing a fraction to a single index in a column.
// TODO(Ohad): iterate in chunks, consider VeryPacked.
pub struct FractionWriter<'a> {
    numerator: [&'a mut PackedBaseField; SECURE_EXTENSION_DEGREE],
    denom: &'a mut PackedSecureField,
}
impl FractionWriter<'_> {
    pub fn write_frac(self, numerator: PackedSecureField, denom: PackedSecureField) {
        debug_assert!(
            denom.to_array().iter().all(|x| *x != SecureField::zero()),
            "denom is zero {denom:?}"
        );
        let [c0, c1, c2, c3] = numerator.into_packed_m31s();
        *self.numerator[0] = c0;
        *self.numerator[1] = c1;
        *self.numerator[2] = c2;
        *self.numerator[3] = c3;
        *self.denom = denom;
    }
}

#[cfg(test)]
mod tests {
    use stwo::core::fields::FieldExpOps;
    use stwo::prover::backend::simd::m31::LOG_N_LANES;
    use stwo::prover::backend::simd::qm31::{
        PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE, PackedSecureField,
    };

    use crate::prover::logup::{LogupColGenerator, LogupTraceGenerator};
    use crate::{m31, qm31};

    // The previous implementation inverted the whole denominator column before accumulating
    // the numerators. Keep it as a reference for the bounded-scratch implementation.
    fn whole_column_reference(column: &LogupColGenerator<'_>) -> Vec<PackedSecureField> {
        let denominators = &column.trace_gen.denom.data;
        let mut inverses =
            vec![PackedSecureField::broadcast(qm31!(0, 0, 0, 0)); denominators.len()];
        PackedSecureField::batch_inverse(denominators, &mut inverses);
        let previous = column.trace_gen.trace.last();
        inverses
            .into_iter()
            .enumerate()
            .map(|(index, inverse)| unsafe {
                let value = column.numerator.packed_at(index) * inverse;
                let previous = previous
                    .map(|col| col.packed_at(index))
                    .unwrap_or_else(|| PackedSecureField::broadcast(qm31!(0, 0, 0, 0)));
                value + previous
            })
            .collect()
    }

    fn fill_column(column: &mut LogupColGenerator<'_>, column_index: u32) {
        for (index, writer) in column.iter_mut().enumerate() {
            let numerator = std::array::from_fn(|lane| {
                qm31!(index as u32 + 1, lane as u32 + 1, column_index + 1, 1)
            });
            let denominator = std::array::from_fn(|lane| {
                qm31!(index as u32 + 3, lane as u32 + 2, column_index + 2, 7)
            });
            writer.write_frac(
                PackedSecureField::from_array(numerator),
                PackedSecureField::from_array(denominator),
            );
        }
    }

    fn assert_column_equals_reference(
        log_gen: &LogupTraceGenerator,
        expected: &[PackedSecureField],
    ) {
        let column = log_gen.trace.last().unwrap();
        for (index, value) in expected.iter().enumerate() {
            // Every reference entry comes from this column's packed denominator length.
            let actual = unsafe { column.packed_at(index) };
            assert_eq!(actual.to_array(), value.to_array(), "packed row {index}");
        }
    }

    #[test]
    fn chunked_inversion_matches_whole_column_across_boundaries_and_columns() {
        // Packed lengths of 1, 512, 1024 and 2048 exercise a short block, the exact block
        // boundary, and both sides of a boundary; each valid trace size is a power of two.
        for log_size in [LOG_N_LANES, 13, 14, 15] {
            let mut log_gen = LogupTraceGenerator::new(log_size);
            let mut final_expected = Vec::new();
            for column_index in 0..3 {
                let mut column = log_gen.new_col();
                fill_column(&mut column, column_index);
                let expected = whole_column_reference(&column);
                column.finalize_col();
                assert_column_equals_reference(&log_gen, &expected);
                final_expected = expected;
            }

            let expected_sum = final_expected
                .into_iter()
                .flat_map(|packed| packed.to_array())
                .fold(qm31!(0, 0, 0, 0), |sum, value| sum + value);
            let (_, claimed_sum) = log_gen.finalize_last();
            assert_eq!(claimed_sum, expected_sum, "log size {log_size}");
        }
    }

    #[test]
    fn chunked_inversion_preserves_single_zero_lane_behavior_across_boundary() {
        let mut log_gen = LogupTraceGenerator::new(15);
        let mut column = log_gen.new_col();
        fill_column(&mut column, 0);

        // Bypass the writer's debug assertion to compare the existing release behavior of
        // zero lanes, including the last row of one block and the first row of the next.
        for index in
            [PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE - 1, PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE]
        {
            let values =
                std::array::from_fn(
                    |lane| {
                        if lane == 0 { qm31!(0, 0, 0, 0) } else { qm31!(2, 3, 4, 5) }
                    },
                );
            column.trace_gen.denom.data[index] = PackedSecureField::from_array(values);
        }
        let expected = whole_column_reference(&column);
        column.finalize_col();
        assert_column_equals_reference(&log_gen, &expected);
    }

    #[test]
    fn chunked_inversion_preserves_zero_denominator_panic() {
        for index in
            [PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE - 1, PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE]
        {
            let mut log_gen = LogupTraceGenerator::new(15);
            let mut column = log_gen.new_col();
            fill_column(&mut column, 0);
            column.trace_gen.denom.data[index] = PackedSecureField::broadcast(qm31!(0, 0, 0, 0));
            let old = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                whole_column_reference(&column)
            }));
            let new =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| column.finalize_col()));
            assert!(old.is_err(), "whole-column inversion accepted zero at {index}");
            assert!(new.is_err(), "chunked inversion accepted zero at {index}");
        }
    }

    #[test]
    fn test_frac_writer() {
        let expected_sum = (qm31!(1, 2, 3, 4) * qm31!(5, 6, 7, 8).inverse()) * m31!(1 << 6);

        let mut log_gen = LogupTraceGenerator::new(6);
        let mut col_gen = log_gen.new_col();
        for writer in col_gen.iter_mut() {
            let num = PackedSecureField::broadcast(qm31!(1, 2, 3, 4));
            let den = PackedSecureField::broadcast(qm31!(5, 6, 7, 8));
            writer.write_frac(num, den);
        }

        col_gen.finalize_col();
        let (_, sum) = log_gen.finalize_last();
        assert_eq!(sum, expected_sum);
    }

    #[test]
    fn initialized_and_legacy_constructors_produce_identical_two_column_traces() {
        let log_size = 6;
        let numerators = [qm31!(1, 2, 3, 4), qm31!(2, 3, 4, 5)];
        let denominators = [qm31!(5, 6, 7, 8), qm31!(6, 7, 8, 9)];
        let expected_sum = (numerators[0] * denominators[0].inverse()
            + numerators[1] * denominators[1].inverse())
            * m31!(1 << log_size);

        let generate = |mut log_gen: LogupTraceGenerator| {
            for (numerator, denominator) in numerators.into_iter().zip(denominators) {
                let mut column = log_gen.new_col();
                for writer in column.iter_mut() {
                    writer.write_frac(
                        PackedSecureField::broadcast(numerator),
                        PackedSecureField::broadcast(denominator),
                    );
                }
                column.finalize_col();
            }
            log_gen.finalize_last()
        };

        let (trace, sum) = generate(LogupTraceGenerator::new(log_size));
        let (legacy_trace, legacy_sum) =
            generate(unsafe { LogupTraceGenerator::uninitialized(log_size) });
        assert_eq!(sum, expected_sum);
        assert_eq!(legacy_sum, expected_sum);
        assert_eq!(trace.len(), legacy_trace.len());
        for (actual, legacy) in trace.iter().zip(&legacy_trace) {
            assert_eq!(actual.domain, legacy.domain);
            assert_eq!(actual.values.as_slice(), legacy.values.as_slice());
        }
    }

    #[test]
    #[should_panic(expected = "lookup row out of bounds")]
    fn write_frac_rejects_out_of_bounds_packed_row() {
        let mut log_gen = LogupTraceGenerator::new(LOG_N_LANES);
        let mut column = log_gen.new_col();
        column.write_frac(
            1,
            PackedSecureField::broadcast(qm31!(1, 2, 3, 4)),
            PackedSecureField::broadcast(qm31!(5, 6, 7, 8)),
        );
    }

    #[test]
    fn test_col_from_iter() {
        let log_size = 8;
        let expected_sum = (qm31!(1, 2, 3, 4) * qm31!(5, 6, 7, 8).inverse()) * m31!(1 << log_size);

        let mut log_gen = LogupTraceGenerator::new(log_size);
        let col_iter = (0..1 << (log_size - LOG_N_LANES)).map(|_| {
            let num = PackedSecureField::broadcast(qm31!(1, 2, 3, 4));
            let den = PackedSecureField::broadcast(qm31!(5, 6, 7, 8));
            (num, den)
        });
        log_gen.col_from_iter(col_iter);

        let (_, sum) = log_gen.finalize_last();
        assert_eq!(sum, expected_sum);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_col_from_par_iter() {
        use rayon::iter::{IntoParallelIterator, ParallelIterator};

        let log_size = 8;
        let expected_sum = (qm31!(1, 2, 3, 4) * qm31!(5, 6, 7, 8).inverse()) * m31!(1 << log_size);

        let mut log_gen = LogupTraceGenerator::new(log_size);
        let col_iter = (0..1 << (log_size - LOG_N_LANES)).into_par_iter().map(|_| {
            let num = PackedSecureField::broadcast(qm31!(1, 2, 3, 4));
            let den = PackedSecureField::broadcast(qm31!(5, 6, 7, 8));
            (num, den)
        });
        log_gen.col_from_par_iter(col_iter);

        let (_, sum) = log_gen.finalize_last();
        assert_eq!(sum, expected_sum);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_frac_writer() {
        use std::array;

        use rayon::prelude::*;
        // Sequential version.
        let mut log_gen_seq = LogupTraceGenerator::new(6);
        let mut col_gen_seq = log_gen_seq.new_col();
        col_gen_seq.iter_mut().enumerate().for_each(|(i, writer)| {
            let num = array::from_fn(|j| qm31!(i as u32, j as u32, 0, 1));
            let den = array::from_fn(|j| qm31!(i as u32, j as u32, 2, 3));
            let [num, den] = [num, den].map(PackedSecureField::from_array);
            writer.write_frac(num, den);
        });
        col_gen_seq.finalize_col();
        let (_, sum_seq) = log_gen_seq.finalize_last();

        // Parallel version.
        let mut log_gen_par = LogupTraceGenerator::new(6);
        let mut col_gen_par = log_gen_par.new_col();
        col_gen_par.par_iter_mut().enumerate().for_each(|(i, writer)| {
            let num = array::from_fn(|j| qm31!(i as u32, j as u32, 0, 1));
            let den = array::from_fn(|j| qm31!(i as u32, j as u32, 2, 3));
            let [num, den] = [num, den].map(PackedSecureField::from_array);
            writer.write_frac(num, den);
        });
        col_gen_par.finalize_col();
        let (_, sum_par) = log_gen_par.finalize_last();

        assert_eq!(sum_seq, sum_par);
    }
}
