//! Page-bounded LogUp fraction accumulation over transaction-private columns.

use std::path::Path;

use num_traits::Zero;
use stwo::core::circle::M31_CIRCLE_LOG_ORDER;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::backend::simd::m31::{LOG_N_LANES, N_LANES};
use stwo::prover::backend::simd::qm31::{PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE, PackedSecureField};

use super::interaction_store::{
    COLUMN_HEADER_BYTES, PAGE_HEADER_BYTES, TransactionInteractionStoreError,
    TransactionInteractionStoreLayout, TransactionPrivateInteractionStoreWriter,
    TransactionPrivateSealedInteractionColumn,
};

/// One existing backend batch-inversion chunk, in scalar rows.
pub const TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES: usize =
    PACKED_QM31_BATCH_INVERSE_CHUNK_SIZE * N_LANES;

/// Independent limits for temporary work and final private interaction files.
#[derive(Clone, Copy, Debug)]
pub struct TransactionPrivateLogupStoreBudget {
    pub maximum_scratch_bytes: u64,
    pub maximum_final_bytes: u64,
}

/// Page size that preserves the resident LogUp's exact inversion boundaries.
pub fn transaction_private_logup_page_values(
    log_size: u32,
) -> Result<usize, TransactionInteractionStoreError> {
    if !(LOG_N_LANES..M31_CIRCLE_LOG_ORDER).contains(&log_size) {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "private LogUp trace size is outside the SIMD circle-domain range",
        ));
    }
    Ok((1_usize << log_size).min(TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES))
}

fn expected_page(
    source: &TransactionPrivateSealedInteractionColumn,
    page: usize,
    expected_values: usize,
) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
    let values = source.read_page(page)?;
    if values.len() != expected_values {
        return Err(TransactionInteractionStoreError::PageLength {
            column: source.column(),
            page,
            expected: expected_values,
            actual: values.len(),
        });
    }
    Ok(values)
}

/// Accumulates one exact backend inversion page without an intermediate store.
pub fn accumulate_transaction_private_logup_page(
    log_size: u32,
    first_row: usize,
    numerator: &[PackedSecureField],
    denominator: &[PackedSecureField],
    previous: Option<&[SecureField]>,
) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
    let page_values = transaction_private_logup_page_values(log_size)?;
    if !first_row.is_multiple_of(page_values)
        || first_row.checked_add(page_values).is_none_or(|end| end > 1_usize << log_size)
        || numerator.len() != page_values / N_LANES
        || denominator.len() != numerator.len()
        || previous.is_some_and(|values| values.len() != page_values)
    {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "private LogUp fraction page does not match the exact backend chunk layout",
        ));
    }
    let mut inverses = vec![PackedSecureField::zero(); denominator.len()];
    PackedSecureField::batch_inverse(denominator, &mut inverses);
    let mut output = Vec::with_capacity(page_values);
    for (packed_row, (&numerator, inverse)) in numerator.iter().zip(inverses).enumerate() {
        let previous = previous.map_or_else(PackedSecureField::zero, |values| {
            let start = packed_row * N_LANES;
            PackedSecureField::from_array(
                values[start..start + N_LANES].try_into().expect("SIMD page alignment"),
            )
        });
        output.extend((numerator * inverse + previous).to_array());
    }
    Ok(output)
}

/// Writes `numerator / denominator + previous` in unchanged storage order.
///
/// Sources use [`transaction_private_logup_page_values`] rows per page. The
/// existing SIMD batch inversion is applied at precisely its resident chunk
/// boundaries, including its zero-lane and zero-denominator behavior. The
/// returned sum is exposed only after the complete destination column seals.
///
/// This is the row-wise accumulation used by `finalize_col`. It does not
/// perform `finalize_last`'s coset-order prefix transformation.
pub fn write_transaction_private_logup_column(
    destination: &mut TransactionPrivateInteractionStoreWriter,
    column: usize,
    log_size: u32,
    numerator: &TransactionPrivateSealedInteractionColumn,
    denominator: &TransactionPrivateSealedInteractionColumn,
    previous: Option<&TransactionPrivateSealedInteractionColumn>,
) -> Result<SecureField, TransactionInteractionStoreError> {
    let page_values = transaction_private_logup_page_values(log_size)?;
    let row_count = 1_usize << log_size;
    let page_count = row_count / page_values;
    for source in [Some(numerator), Some(denominator), previous].into_iter().flatten() {
        if source.context_digest() != destination.context_digest() {
            return Err(TransactionInteractionStoreError::ContextMismatch);
        }
        if source.page_count() != page_count {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "private LogUp source page count does not match the inversion layout",
            ));
        }
    }

    let packed_len = page_values / N_LANES;
    let mut packed_denominators = vec![PackedSecureField::zero(); packed_len];
    let mut inverses = vec![PackedSecureField::zero(); packed_len];
    let mut output = Vec::with_capacity(page_values);
    let mut claimed_sum = SecureField::zero();
    destination.write_column(column, |writer| {
        for page in 0..page_count {
            let numerator_page = expected_page(numerator, page, page_values)?;
            let denominator_page = expected_page(denominator, page, page_values)?;
            let previous_page =
                previous.map(|source| expected_page(source, page, page_values)).transpose()?;
            for (packed, values) in
                packed_denominators.iter_mut().zip(denominator_page.chunks_exact(N_LANES))
            {
                *packed =
                    PackedSecureField::from_array(values.try_into().expect("SIMD page alignment"));
            }
            PackedSecureField::batch_inverse(&packed_denominators, &mut inverses);
            output.clear();
            for (packed_row, inverse) in inverses.iter().copied().enumerate() {
                let start = packed_row * N_LANES;
                let end = start + N_LANES;
                let numerator = PackedSecureField::from_array(
                    numerator_page[start..end].try_into().expect("SIMD page alignment"),
                );
                let previous =
                    previous_page.as_ref().map_or_else(PackedSecureField::zero, |values| {
                        PackedSecureField::from_array(
                            values[start..end].try_into().expect("SIMD page alignment"),
                        )
                    });
                let accumulated = numerator * inverse + previous;
                for value in accumulated.to_array() {
                    claimed_sum += value;
                    output.push(value);
                }
            }
            writer.write_page(&output)?;
        }
        Ok(())
    })?;
    Ok(claimed_sum)
}

fn reverse_index(index: usize, log_size: u32) -> usize {
    if log_size == 0 { 0 } else { index.reverse_bits() >> (usize::BITS - log_size) }
}

/// Exact extra SSD bytes used by the two un-published prefix scratch columns.
pub fn transaction_private_logup_prefix_scratch_bytes(
    log_size: u32,
) -> Result<u64, TransactionInteractionStoreError> {
    let page_values = transaction_private_logup_page_values(log_size)?;
    let row_count = 1_u64 << log_size;
    let pages = row_count / page_values as u64;
    row_count
        .checked_mul(16)
        .and_then(|payload| payload.checked_add(2 * COLUMN_HEADER_BYTES))
        .and_then(|bytes| bytes.checked_add(2 * pages * PAGE_HEADER_BYTES))
        .ok_or(TransactionInteractionStoreError::InvalidLayout(
            "private LogUp prefix scratch size overflows u64",
        ))
}

/// Writes the exact shifted coset prefix from resident `finalize_last`.
///
/// Input and output use bit-reversed CircleDomain order. Scratch consists of
/// two parity columns, is bound to the same context, and is never published.
/// Its exact byte requirement must fit the caller's explicit SSD budget.
///
/// The algorithm reads the source three times, writes and reads each scratch
/// value once, then writes each output once; sealing adds integrity reads.
/// Only a fixed number of pages and at most half a page of carries are held
/// in RAM. Page reads never repeat once per output row.
pub fn write_transaction_private_logup_prefix(
    destination: &mut TransactionPrivateInteractionStoreWriter,
    column: usize,
    log_size: u32,
    source: &TransactionPrivateSealedInteractionColumn,
    scratch_destination: impl AsRef<Path>,
    maximum_scratch_bytes: u64,
) -> Result<SecureField, TransactionInteractionStoreError> {
    let page_values = transaction_private_logup_page_values(log_size)?;
    let row_count = 1_usize << log_size;
    let page_count = row_count / page_values;
    if source.context_digest() != destination.context_digest() {
        return Err(TransactionInteractionStoreError::ContextMismatch);
    }
    if source.page_count() != page_count {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "private LogUp prefix source page count does not match the trace layout",
        ));
    }
    if transaction_private_logup_prefix_scratch_bytes(log_size)? > maximum_scratch_bytes {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "private LogUp prefix scratch exceeds the explicit SSD budget",
        ));
    }

    let block_count = page_values / 2;
    let block_log = block_count.ilog2();
    let page_log = page_count.ilog2();
    let mut carries = vec![SecureField::zero(); block_count];
    // Each source page contributes one even and one odd position to every
    // coset block. Bit reversal fixes scalar parity; odd rows complement the
    // remaining index bits.
    for page in 0..page_count {
        let values = expected_page(source, page, page_values)?;
        for offset in 0..block_count {
            let block = reverse_index(offset, block_log);
            carries[block] += values[2 * offset];
            carries[block_count - 1 - block] += values[2 * offset + 1];
        }
    }
    let claimed_sum: SecureField = carries.iter().copied().sum();
    let shift = claimed_sum / BaseField::from_u32_unchecked(row_count as u32);
    let block_shift = shift * BaseField::from_u32_unchecked((2 * page_count) as u32);
    let mut preceding = SecureField::zero();
    for carry in &mut carries {
        let adjusted_total = *carry - block_shift;
        *carry = preceding;
        preceding += adjusted_total;
    }

    let scratch_layout = TransactionInteractionStoreLayout {
        row_count: row_count / 2,
        column_count: 2,
        page_values: block_count,
    };
    let mut scratch = TransactionPrivateInteractionStoreWriter::begin_for_same_context(
        scratch_destination,
        destination,
        scratch_layout,
    )?;
    let mut output = vec![SecureField::zero(); block_count];
    scratch.write_column_group::<2>(|writers| {
        for coset_page in 0..page_count {
            let page = reverse_index(coset_page, page_log);
            let values = expected_page(source, page, page_values)?;
            for offset in 0..block_count {
                let block = reverse_index(offset, block_log);
                carries[block] += values[2 * offset] - shift;
                output[offset] = carries[block];
            }
            writers[0].write_page(&output)?;
            drop(values);
            let values = expected_page(source, page_count - 1 - page, page_values)?;
            for offset in 0..block_count {
                let block = block_count - 1 - reverse_index(offset, block_log);
                carries[block] += values[2 * offset + 1] - shift;
                output[offset] = carries[block];
            }
            writers[1].write_page(&output)?;
        }
        Ok(())
    })?;
    let even = scratch.sealed_column(0)?;
    let odd = scratch.sealed_column(1)?;
    output.resize(page_values, SecureField::zero());
    destination.write_column(column, |writer| {
        for page in 0..page_count {
            let coset_page = reverse_index(page, page_log);
            let even = expected_page(&even, coset_page, block_count)?;
            let odd = expected_page(&odd, page_count - 1 - coset_page, block_count)?;
            for offset in 0..block_count {
                output[2 * offset] = even[offset];
                output[2 * offset + 1] = odd[offset];
            }
            writer.write_page(&output)?;
        }
        Ok(())
    })?;
    Ok(claimed_sum)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::prover::interaction_store::{
        TransactionInteractionStoreContext, TransactionInteractionStoreLayout,
    };
    use crate::prover::logup::LogupTraceGenerator;
    use crate::{m31, qm31};

    static NEXT_ROOT_ID: AtomicU64 = AtomicU64::new(0);

    struct TestRoot(PathBuf);

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn root(label: &str) -> TestRoot {
        let id = NEXT_ROOT_ID.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("private-logup-tests")
            .join(format!("{label}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        TestRoot(path)
    }

    fn layout(log_size: u32, column_count: usize) -> TransactionInteractionStoreLayout {
        TransactionInteractionStoreLayout {
            row_count: 1 << log_size,
            column_count,
            page_values: transaction_private_logup_page_values(log_size).unwrap(),
        }
    }

    fn write_values(
        writer: &mut TransactionPrivateInteractionStoreWriter,
        column: usize,
        values: &[SecureField],
        page_values: usize,
    ) {
        writer
            .write_column(column, |writer| {
                for page in values.chunks(page_values) {
                    writer.write_page(page)?;
                }
                Ok(())
            })
            .unwrap();
    }

    fn numerator(row: usize, column: usize) -> SecureField {
        qm31!(row as u32 + 1, row as u32 % 97 + 2, column as u32 + 3, 5)
    }

    fn denominator(row: usize, column: usize) -> SecureField {
        qm31!(row as u32 + 7, row as u32 % 31 + 11, column as u32 + 13, 17)
    }

    #[test]
    fn stored_accumulation_matches_resident_logup_across_pages_and_columns() {
        for log_size in [LOG_N_LANES, 10, 14, 15] {
            let root = root("resident-parity");
            let context: TransactionInteractionStoreContext = [0x79; 32];
            let source_layout = layout(log_size, 6);
            let mut sources = TransactionPrivateInteractionStoreWriter::begin(
                root.0.join("fractions"),
                context,
                source_layout,
            )
            .unwrap();
            let mut result = TransactionPrivateInteractionStoreWriter::begin(
                root.0.join("accumulated"),
                context,
                layout(log_size, 3),
            )
            .unwrap();
            let mut resident = LogupTraceGenerator::new(log_size);
            let mut last_sum = SecureField::zero();
            for column in 0..3 {
                let n: Vec<_> =
                    (0..source_layout.row_count).map(|row| numerator(row, column)).collect();
                let d: Vec<_> =
                    (0..source_layout.row_count).map(|row| denominator(row, column)).collect();
                write_values(&mut sources, 2 * column, &n, source_layout.page_values);
                write_values(&mut sources, 2 * column + 1, &d, source_layout.page_values);
                let n_source = sources.sealed_column(2 * column).unwrap();
                let d_source = sources.sealed_column(2 * column + 1).unwrap();
                let previous =
                    column.checked_sub(1).map(|index| result.sealed_column(index).unwrap());
                last_sum = write_transaction_private_logup_column(
                    &mut result,
                    column,
                    log_size,
                    &n_source,
                    &d_source,
                    previous.as_ref(),
                )
                .unwrap();

                let mut resident_column = resident.new_col();
                for packed_row in 0..source_layout.row_count / N_LANES {
                    let start = packed_row * N_LANES;
                    resident_column.write_frac(
                        packed_row,
                        PackedSecureField::from_array(
                            n[start..start + N_LANES].try_into().unwrap(),
                        ),
                        PackedSecureField::from_array(
                            d[start..start + N_LANES].try_into().unwrap(),
                        ),
                    );
                }
                resident_column.finalize_col();
            }
            // Leave the three accumulated columns unchanged; finalize_last
            // transforms only this additional, algebraically neutral column.
            let mut neutral = resident.new_col();
            for packed_row in 0..source_layout.row_count / N_LANES {
                neutral.write_frac(
                    packed_row,
                    PackedSecureField::broadcast(qm31!(0, 0, 0, 0)),
                    PackedSecureField::broadcast(qm31!(1, 0, 0, 0)),
                );
            }
            neutral.finalize_col();
            let (trace, resident_sum) = resident.finalize_last();
            assert_ne!(resident_sum, SecureField::zero());
            assert_eq!(last_sum, resident_sum);
            for column in 0..3 {
                let sealed = result.sealed_column(column).unwrap();
                for page in 0..sealed.page_count() {
                    let actual = sealed.read_page(page).unwrap();
                    for (offset, value) in actual.into_iter().enumerate() {
                        let row = page * source_layout.page_values + offset;
                        let expected =
                            SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                                trace[4 * column + coordinate].values.as_slice()[row]
                            }));
                        assert_eq!(value, expected, "log={log_size}, column={column}, row={row}");
                    }
                }
            }
            result.finish().unwrap().remove().unwrap();
        }
    }

    #[test]
    fn stored_accumulation_preserves_single_zero_lane_batch_boundaries() {
        let root = root("zero-lane-parity");
        let log_size = 15;
        let source_layout = layout(log_size, 2);
        let context = [0x7a; 32];
        let n: Vec<_> = (0..source_layout.row_count).map(|row| numerator(row, 0)).collect();
        let mut d: Vec<_> = (0..source_layout.row_count).map(|row| denominator(row, 0)).collect();
        d[TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES - N_LANES] = SecureField::zero();
        d[TRANSACTION_PRIVATE_LOGUP_PAGE_VALUES + 3] = SecureField::zero();
        let packed_d: Vec<_> = d
            .chunks_exact(N_LANES)
            .map(|values| PackedSecureField::from_array(values.try_into().unwrap()))
            .collect();
        let mut inverse = vec![PackedSecureField::zero(); packed_d.len()];
        PackedSecureField::batch_inverse(&packed_d, &mut inverse);
        let expected: Vec<_> = n
            .chunks_exact(N_LANES)
            .zip(inverse)
            .flat_map(|(n, inverse)| {
                (PackedSecureField::from_array(n.try_into().unwrap()) * inverse).to_array()
            })
            .collect();

        let mut sources = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("fractions"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(&mut sources, 0, &n, source_layout.page_values);
        write_values(&mut sources, 1, &d, source_layout.page_values);
        let mut result = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("accumulated"),
            context,
            layout(log_size, 1),
        )
        .unwrap();
        let sum = write_transaction_private_logup_column(
            &mut result,
            0,
            log_size,
            &sources.sealed_column(0).unwrap(),
            &sources.sealed_column(1).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(sum, expected.iter().copied().sum());
        let sealed = result.sealed_column(0).unwrap();
        for page in 0..sealed.page_count() {
            let first = page * source_layout.page_values;
            assert_eq!(
                sealed.read_page(page).unwrap(),
                expected[first..first + source_layout.page_values]
            );
        }
        result.finish().unwrap().remove().unwrap();
    }

    fn temporary_column(root: &Path, destination_name: &str, column: usize) -> PathBuf {
        let prefix = format!(".{destination_name}.private-interactions.partial-");
        let temporary = fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .unwrap()
            .path();
        temporary.join(format!("column-{column:06}.bin"))
    }

    #[test]
    fn corrupted_later_source_page_does_not_seal_partial_accumulation() {
        let root = root("corruption");
        let log_size = 15;
        let source_layout = layout(log_size, 2);
        let context = [0x7b; 32];
        let n: Vec<_> = (0..source_layout.row_count).map(|row| numerator(row, 0)).collect();
        let d: Vec<_> = (0..source_layout.row_count).map(|row| denominator(row, 0)).collect();
        let mut sources = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("fractions"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(&mut sources, 0, &n, source_layout.page_values);
        write_values(&mut sources, 1, &d, source_layout.page_values);
        let path = temporary_column(&root.0, "fractions", 0);
        let mut file = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 1;
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let mut result = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("accumulated"),
            context,
            layout(log_size, 2),
        )
        .unwrap();
        let prior = vec![SecureField::zero(); source_layout.row_count];
        write_values(&mut result, 0, &prior, source_layout.page_values);
        let prior = result.sealed_column(0).unwrap();
        assert!(matches!(
            write_transaction_private_logup_column(
                &mut result,
                1,
                log_size,
                &sources.sealed_column(0).unwrap(),
                &sources.sealed_column(1).unwrap(),
                Some(&prior)
            ),
            Err(TransactionInteractionStoreError::IntegrityMismatch {
                column: Some(0),
                page: Some(1)
            })
        ));
        assert!(result.sealed_column(1).is_err());
        assert_eq!(
            prior.read_page(0).unwrap(),
            vec![SecureField::zero(); source_layout.page_values]
        );
        assert!(!temporary_column(&root.0, "accumulated", 1).exists());
        assert!(!root.0.join("accumulated").exists());
    }

    #[test]
    fn all_zero_packed_denominator_keeps_panic_behavior_without_sealing() {
        let root = root("zero-packed");
        let log_size = LOG_N_LANES;
        let source_layout = layout(log_size, 3);
        let context = [0x7c; 32];
        let n = vec![qm31!(1, 2, 3, 4); N_LANES];
        let mut sources = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("fractions"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(&mut sources, 0, &n, source_layout.page_values);
        write_values(
            &mut sources,
            1,
            &vec![SecureField::zero(); N_LANES],
            source_layout.page_values,
        );
        write_values(&mut sources, 2, &vec![qm31!(1, 0, 0, 0); N_LANES], source_layout.page_values);
        let mut result = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("accumulated"),
            context,
            layout(log_size, 1),
        )
        .unwrap();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_transaction_private_logup_column(
                &mut result,
                0,
                log_size,
                &sources.sealed_column(0).unwrap(),
                &sources.sealed_column(1).unwrap(),
                None,
            )
        }));
        assert!(failed.is_err());
        assert!(result.sealed_column(0).is_err());
        assert!(!temporary_column(&root.0, "accumulated", 0).exists());
        let sum = write_transaction_private_logup_column(
            &mut result,
            0,
            log_size,
            &sources.sealed_column(0).unwrap(),
            &sources.sealed_column(2).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(sum, qm31!(1, 2, 3, 4) * m31!(N_LANES as u32));
        result.finish().unwrap().remove().unwrap();
    }

    #[test]
    fn cross_transaction_sources_are_rejected_before_writing_a_column() {
        let root = root("context-binding");
        let log_size = LOG_N_LANES;
        let source_layout = layout(log_size, 3);
        let current_context = [0x81; 32];
        let other_context = [0x82; 32];
        let values = vec![qm31!(1, 2, 3, 4); N_LANES];
        let mut current = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("current"),
            current_context,
            source_layout,
        )
        .unwrap();
        let mut other = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("other"),
            other_context,
            source_layout,
        )
        .unwrap();
        for column in 0..3 {
            write_values(&mut current, column, &values, source_layout.page_values);
            write_values(&mut other, column, &values, source_layout.page_values);
        }
        let current_columns: [_; 3] =
            std::array::from_fn(|column| current.sealed_column(column).unwrap());
        let other_columns: [_; 3] =
            std::array::from_fn(|column| other.sealed_column(column).unwrap());
        let mut result = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("accumulated"),
            current_context,
            layout(log_size, 1),
        )
        .unwrap();
        for changed_source in 0..3 {
            let sources: [_; 3] = std::array::from_fn(|column| {
                if column == changed_source {
                    &other_columns[column]
                } else {
                    &current_columns[column]
                }
            });
            assert!(matches!(
                write_transaction_private_logup_column(
                    &mut result,
                    0,
                    log_size,
                    sources[0],
                    sources[1],
                    Some(sources[2])
                ),
                Err(TransactionInteractionStoreError::ContextMismatch),
            ));
            assert!(result.sealed_column(0).is_err());
            assert!(!temporary_column(&root.0, "accumulated", 0).exists());
        }
        write_transaction_private_logup_column(
            &mut result,
            0,
            log_size,
            &current_columns[0],
            &current_columns[1],
            Some(&current_columns[2]),
        )
        .unwrap();
        result.finish().unwrap().remove().unwrap();
    }

    fn has_temporary_store(root: &Path, destination_name: &str) -> bool {
        let prefix = format!(".{destination_name}.private-interactions.partial-");
        fs::read_dir(root)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
    }

    #[test]
    fn blocked_prefix_indices_match_existing_circle_to_coset_order() {
        use stwo::core::utils::{bit_reverse_index, circle_domain_index_to_coset_index};
        for log_size in [4, 5, 10, 14, 15, 16] {
            let page_values = transaction_private_logup_page_values(log_size).unwrap();
            let page_count = (1_usize << log_size) / page_values;
            let block_count = page_values / 2;
            for page in 0..page_count {
                for offset in 0..block_count {
                    for parity in 0..2 {
                        let source_row = page * page_values + 2 * offset + parity;
                        let circle_row = bit_reverse_index(source_row, log_size);
                        let coset_row = circle_domain_index_to_coset_index(circle_row, log_size);
                        let reversed_block = reverse_index(offset, block_count.ilog2());
                        let reversed_page = reverse_index(page, page_count.ilog2());
                        let (block, position) = if parity == 0 {
                            (reversed_block, 2 * reversed_page)
                        } else {
                            (
                                block_count - 1 - reversed_block,
                                2 * (page_count - 1 - reversed_page) + 1,
                            )
                        };
                        assert_eq!(coset_row, block * 2 * page_count + position);
                    }
                }
            }
        }
    }

    #[test]
    fn blocked_coset_prefix_matches_resident_trace_bytes_and_nonzero_sum() {
        for log_size in [4, 5, 10, 14, 15, 16] {
            let root = root("prefix-parity");
            let source_layout = layout(log_size, 1);
            let context = [0x83; 32];
            let values: Vec<_> =
                (0..source_layout.row_count).map(|row| numerator(row, 2)).collect();
            let mut source = TransactionPrivateInteractionStoreWriter::begin(
                root.0.join("source"),
                context,
                source_layout,
            )
            .unwrap();
            write_values(&mut source, 0, &values, source_layout.page_values);
            let source = source.sealed_column(0).unwrap();
            let mut resident = LogupTraceGenerator::new(log_size);
            let mut resident_column = resident.new_col();
            for (packed_row, values) in values.chunks_exact(N_LANES).enumerate() {
                resident_column.write_frac(
                    packed_row,
                    PackedSecureField::from_array(values.try_into().unwrap()),
                    PackedSecureField::broadcast(qm31!(1, 0, 0, 0)),
                );
            }
            resident_column.finalize_col();
            let (resident, expected_sum) = resident.finalize_last();
            assert_ne!(expected_sum, SecureField::zero());
            let expected: Vec<_> = (0..source_layout.row_count)
                .map(|row| {
                    SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                        resident[coordinate].values.as_slice()[row]
                    }))
                })
                .collect();
            let mut reference = TransactionPrivateInteractionStoreWriter::begin(
                root.0.join("reference"),
                context,
                source_layout,
            )
            .unwrap();
            write_values(&mut reference, 0, &expected, source_layout.page_values);
            let reference = reference.finish().unwrap();
            let mut output = TransactionPrivateInteractionStoreWriter::begin(
                root.0.join("output"),
                context,
                source_layout,
            )
            .unwrap();
            let scratch_bytes = transaction_private_logup_prefix_scratch_bytes(log_size).unwrap();
            let sum = write_transaction_private_logup_prefix(
                &mut output,
                0,
                log_size,
                &source,
                root.0.join("scratch"),
                scratch_bytes,
            )
            .unwrap();
            assert_eq!(sum, expected_sum);
            assert!(!root.0.join("scratch").exists());
            assert!(!has_temporary_store(&root.0, "scratch"));
            let output = output.finish().unwrap();
            assert_eq!(output.metadata(), reference.metadata());
            assert_eq!(
                fs::read(root.0.join("output").join("column-000000.bin")).unwrap(),
                fs::read(root.0.join("reference").join("column-000000.bin")).unwrap()
            );
            reference.remove().unwrap();
            output.remove().unwrap();
        }
    }

    #[test]
    fn prefix_ssd_budget_and_context_mismatch_fail_before_scratch_creation() {
        let root = root("prefix-preflight");
        let log_size = 5;
        let source_layout = layout(log_size, 1);
        let context = [0x84; 32];
        let mut source = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("source"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(
            &mut source,
            0,
            &vec![qm31!(1, 2, 3, 4); source_layout.row_count],
            source_layout.page_values,
        );
        let source = source.sealed_column(0).unwrap();
        let mut output = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("output"),
            context,
            source_layout,
        )
        .unwrap();
        let scratch_bytes = transaction_private_logup_prefix_scratch_bytes(log_size).unwrap();
        assert!(matches!(
            write_transaction_private_logup_prefix(
                &mut output,
                0,
                log_size,
                &source,
                root.0.join("scratch"),
                scratch_bytes - 1
            ),
            Err(TransactionInteractionStoreError::InvalidLayout(_))
        ));
        assert!(!has_temporary_store(&root.0, "scratch"));
        assert!(output.sealed_column(0).is_err());
        let mut other = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("other-output"),
            [0x85; 32],
            source_layout,
        )
        .unwrap();
        assert!(matches!(
            write_transaction_private_logup_prefix(
                &mut other,
                0,
                log_size,
                &source,
                root.0.join("scratch"),
                scratch_bytes
            ),
            Err(TransactionInteractionStoreError::ContextMismatch)
        ));
        assert!(!has_temporary_store(&root.0, "scratch"));
        assert!(other.sealed_column(0).is_err());
    }

    #[test]
    fn corrupted_prefix_source_never_publishes_scratch_or_output() {
        let root = root("prefix-corrupt-source");
        let log_size = 15;
        let source_layout = layout(log_size, 1);
        let context = [0x86; 32];
        let mut source = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("source"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(
            &mut source,
            0,
            &vec![qm31!(1, 2, 3, 4); source_layout.row_count],
            source_layout.page_values,
        );
        let handle = source.sealed_column(0).unwrap();
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(temporary_column(&root.0, "source", 0))
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let mut output = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("output"),
            context,
            source_layout,
        )
        .unwrap();
        assert!(matches!(
            write_transaction_private_logup_prefix(
                &mut output,
                0,
                log_size,
                &handle,
                root.0.join("scratch"),
                transaction_private_logup_prefix_scratch_bytes(log_size).unwrap()
            ),
            Err(TransactionInteractionStoreError::IntegrityMismatch { .. })
        ));
        assert!(output.sealed_column(0).is_err());
        assert!(!has_temporary_store(&root.0, "scratch"));
        assert!(!root.0.join("output").exists());
    }

    #[test]
    fn prefix_output_failure_removes_scratch_and_preserves_previous_sealed_column() {
        let root = root("prefix-output-failure");
        let log_size = 15;
        let source_layout = layout(log_size, 1);
        let context = [0x87; 32];
        let mut source = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("source"),
            context,
            source_layout,
        )
        .unwrap();
        write_values(
            &mut source,
            0,
            &vec![qm31!(1, 2, 3, 4); source_layout.row_count],
            source_layout.page_values,
        );
        let source = source.sealed_column(0).unwrap();
        // An undersized destination forces a write error only after its first
        // complete output page; the private-store transaction must roll back.
        let output_layout = TransactionInteractionStoreLayout {
            row_count: source_layout.row_count / 2,
            column_count: 2,
            page_values: source_layout.page_values,
        };
        let mut output = TransactionPrivateInteractionStoreWriter::begin(
            root.0.join("output"),
            context,
            output_layout,
        )
        .unwrap();
        let prior_values = vec![qm31!(9, 8, 7, 6); output_layout.row_count];
        write_values(&mut output, 0, &prior_values, output_layout.page_values);
        let prior = output.sealed_column(0).unwrap();
        assert!(matches!(
            write_transaction_private_logup_prefix(
                &mut output,
                1,
                log_size,
                &source,
                root.0.join("scratch"),
                transaction_private_logup_prefix_scratch_bytes(log_size).unwrap()
            ),
            Err(TransactionInteractionStoreError::PageLength { .. })
        ));
        assert!(output.sealed_column(1).is_err());
        assert_eq!(prior.read_page(0).unwrap(), prior_values);
        assert!(!temporary_column(&root.0, "output", 1).exists());
        assert!(!has_temporary_store(&root.0, "scratch"));
        assert!(!root.0.join("scratch").exists());
    }
}
