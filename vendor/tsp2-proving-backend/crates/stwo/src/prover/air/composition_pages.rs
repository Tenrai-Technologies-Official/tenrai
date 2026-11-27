use num_traits::Zero;

use super::accumulation::{AccumulationOps, EvaluationMode};
use super::component_prover::PreprocessedColumnPageError;
use crate::core::circle::Coset;
use crate::core::fields::qm31::SecureField;
use crate::core::poly::circle::{CanonicCoset, CircleDomain, MAX_CIRCLE_DOMAIN_LOG_SIZE};
use crate::prover::CommitmentTreeStorageError;
use crate::prover::fri::paged::PagedSecureSource;

const MAX_PAGE_ROWS: usize = 1 << 14;
const MAX_CONSTRAINTS: usize = 1 << 20;

/// Limits for composition output, separate from the committed trace reader's budget.
#[derive(Clone, Copy, Debug)]
pub struct CompositionPageLimits {
    pub max_page_rows: usize,
    pub max_working_bytes: u64,
    pub max_storage_bytes: u64,
}

/// Publishes authenticated, transaction-private pages using the prover's existing storage.
///
/// The writer must call `fill` once per page, in ascending row order, and return a source only
/// after every page has been written and authenticated. Failed writes must not publish a source.
/// The source owns its private files and removes them when dropped. Neither these values nor
/// their blinding randomness belong in the public preprocessing cache.
pub trait CompositionPageStorage {
    fn max_page_rows(&self) -> usize;
    fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError>;
    fn write_layer(
        &mut self,
        log_size: u32,
        page_rows: usize,
        fill: &mut dyn FnMut(usize, &mut [SecureField]) -> Result<(), CommitmentTreeStorageError>,
    ) -> Result<Box<dyn PagedSecureSource>, CommitmentTreeStorageError>;
}

struct SubAccumulation {
    source: Box<dyn PagedSecureSource>,
    storage_bound: u64,
}

/// The resident accumulator's coefficient allocation and component order, with bounded output.
pub struct PagedDomainEvaluationAccumulator<'a> {
    random_coeff_powers: Vec<SecureField>,
    sub_accumulations: Vec<Option<SubAccumulation>>,
    evaluation_mode: EvaluationMode,
    storage: &'a mut dyn CompositionPageStorage,
    limits: CompositionPageLimits,
    retained_bytes: u64,
    failed: bool,
}

impl<'a> PagedDomainEvaluationAccumulator<'a> {
    pub fn validate(
        max_log_size: u32,
        total_constraints: usize,
        mode: EvaluationMode,
        storage: &dyn CompositionPageStorage,
        limits: CompositionPageLimits,
    ) -> Result<(), PreprocessedColumnPageError> {
        let EvaluationMode::SubDomain { log_expansion } = mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        if max_log_size < 1
            || max_log_size
                .checked_add(log_expansion)
                .is_none_or(|log| log > MAX_CIRCLE_DOMAIN_LOG_SIZE)
            || total_constraints > MAX_CONSTRAINTS
            || !limits.max_page_rows.is_power_of_two()
            || limits.max_page_rows > MAX_PAGE_ROWS
            || storage.max_page_rows() < limits.max_page_rows
        {
            return Err(layout("invalid paged composition dimensions"));
        }
        // Writer output, previous accumulation, component output and lifted-read scratch.
        let working = (limits.max_page_rows as u64)
            .checked_mul(4 * std::mem::size_of::<SecureField>() as u64)
            .and_then(|bytes| bytes.checked_add((total_constraints as u64) * 32))
            .ok_or_else(|| layout("composition working budget overflow"))?;
        if working > limits.max_working_bytes {
            return Err(layout("composition pages exceed their working-memory budget"));
        }
        let largest = storage.layer_storage_bound(max_log_size).map_err(source_error)?;
        if largest > limits.max_storage_bytes {
            return Err(layout("composition output exceeds its private storage budget"));
        }
        Ok(())
    }

    pub fn new<B: AccumulationOps>(
        random_coeff: SecureField,
        max_log_size: u32,
        total_constraints: usize,
        mode: EvaluationMode,
        storage: &'a mut dyn CompositionPageStorage,
        limits: CompositionPageLimits,
    ) -> Result<Self, PreprocessedColumnPageError> {
        Self::validate(max_log_size, total_constraints, mode, storage, limits)?;
        Ok(Self {
            random_coeff_powers: B::generate_secure_powers(random_coeff, total_constraints),
            sub_accumulations: (0..=max_log_size).map(|_| None).collect(),
            evaluation_mode: mode,
            storage,
            limits,
            retained_bytes: 0,
            failed: false,
        })
    }

    pub fn evaluation_mode(&self) -> EvaluationMode {
        self.evaluation_mode
    }

    pub fn max_page_rows(&self) -> usize {
        self.limits.max_page_rows
    }

    /// `fill` evaluates only this component; the previous same-domain sum is added afterward.
    /// Its coefficients have the same reversed order as the resident framework evaluator.
    pub fn accumulate_component(
        &mut self,
        log_size: u32,
        n_constraints: usize,
        page_rows: usize,
        fill: &mut dyn FnMut(
            &[SecureField],
            usize,
            &mut [SecureField],
        ) -> Result<(), PreprocessedColumnPageError>,
    ) -> Result<(), PreprocessedColumnPageError> {
        if self.failed {
            return Err(layout("composition accumulator was invalidated by an earlier error"));
        }
        let result = self.accumulate_inner(log_size, n_constraints, page_rows, fill);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn accumulate_inner(
        &mut self,
        log_size: u32,
        n_constraints: usize,
        page_rows: usize,
        fill: &mut dyn FnMut(
            &[SecureField],
            usize,
            &mut [SecureField],
        ) -> Result<(), PreprocessedColumnPageError>,
    ) -> Result<(), PreprocessedColumnPageError> {
        if log_size < 1
            || log_size as usize >= self.sub_accumulations.len()
            || n_constraints == 0
            || n_constraints > self.random_coeff_powers.len()
            || !page_rows.is_power_of_two()
            || page_rows > self.limits.max_page_rows
        {
            return Err(layout("invalid component composition page layout"));
        }
        let rows =
            1usize.checked_shl(log_size).ok_or_else(|| layout("composition domain overflow"))?;
        let page_rows = page_rows.min(rows);
        let storage_bound = self.storage.layer_storage_bound(log_size).map_err(source_error)?;
        if self
            .retained_bytes
            .checked_add(storage_bound)
            .is_none_or(|bytes| bytes > self.limits.max_storage_bytes)
        {
            return Err(layout("composition replacement exceeds its private storage budget"));
        }
        let mut powers =
            self.random_coeff_powers.split_off(self.random_coeff_powers.len() - n_constraints);
        powers.reverse();
        let mut previous = self.sub_accumulations[log_size as usize].take();
        let mut previous_page = vec![SecureField::zero(); page_rows];
        let mut next_start = 0usize;
        let source = self
            .storage
            .write_layer(log_size, page_rows, &mut |start, output| {
                if start != next_start
                    || output.len() != page_rows.min(rows - next_start)
                    || output.is_empty()
                {
                    return Err(storage_error("composition writer requested a nonsequential page"));
                }
                output.fill(SecureField::zero());
                fill(&powers, start, output)
                    .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))?;
                if let Some(previous) = &mut previous {
                    previous.source.read_qm31_page(start, &mut previous_page[..output.len()])?;
                    for (value, old) in output.iter_mut().zip(&previous_page) {
                        *value = *old + *value;
                    }
                }
                next_start += output.len();
                Ok(())
            })
            .map_err(source_error)?;
        if next_start != rows || source.log_size() != log_size {
            return Err(layout("composition writer did not publish the complete matching domain"));
        }
        if let Some(previous) = previous {
            self.retained_bytes -= previous.storage_bound;
        }
        self.retained_bytes += storage_bound;
        self.sub_accumulations[log_size as usize] = Some(SubAccumulation { source, storage_bound });
        Ok(())
    }

    pub fn finalize(self) -> Result<PagedCompositionEvaluation, PreprocessedColumnPageError> {
        if self.failed || !self.random_coeff_powers.is_empty() {
            return Err(layout("composition is incomplete or invalidated"));
        }
        let log_size = (self.sub_accumulations.len() - 1) as u32;
        let EvaluationMode::SubDomain { log_expansion } = self.evaluation_mode else {
            return Err(PreprocessedColumnPageError::ExtensionRequired);
        };
        let committed = CanonicCoset::new(log_size + log_expansion).circle_domain();
        let domain =
            CircleDomain::new(Coset::new(committed.half_coset.initial_index, log_size - 1));
        Ok(PagedCompositionEvaluation {
            domain,
            sources: self
                .sub_accumulations
                .into_iter()
                .flatten()
                .map(|entry| entry.source)
                .collect(),
            max_page_rows: self.limits.max_page_rows,
        })
    }
}

/// Lazily applies the existing bit-reversed lift and sums component domains in ascending size.
/// This is an evaluation on `domain()`, which can be a noncanonical composition subdomain.
pub struct PagedCompositionEvaluation {
    domain: CircleDomain,
    sources: Vec<Box<dyn PagedSecureSource>>,
    max_page_rows: usize,
}

impl PagedCompositionEvaluation {
    pub fn domain(&self) -> CircleDomain {
        self.domain
    }

    pub fn max_page_rows(&self) -> usize {
        self.max_page_rows
    }
}

impl PagedSecureSource for PagedCompositionEvaluation {
    fn log_size(&self) -> u32 {
        self.domain.log_size()
    }

    fn read_qm31_page(
        &mut self,
        start: usize,
        output: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError> {
        let rows = 1usize << self.log_size();
        if output.is_empty()
            || output.len() > self.max_page_rows
            || start.checked_add(output.len()).is_none_or(|end| end > rows)
        {
            return Err(storage_error("composition read is outside its bounded domain"));
        }
        // Keep caller output unchanged if any source fails, including a late source error.
        let mut sum = vec![SecureField::zero(); output.len()];
        let log_size = self.log_size();
        for source in &mut self.sources {
            let log_ratio = log_size - source.log_size();
            let first = (start >> (log_ratio + 1)) << 1;
            let end = (((start + output.len() - 1) >> (log_ratio + 1)) + 1) << 1;
            let mut values = vec![SecureField::zero(); end - first];
            for (page, values) in values.chunks_mut(self.max_page_rows).enumerate() {
                source.read_qm31_page(first + page * self.max_page_rows, values)?;
            }
            for (offset, value) in sum.iter_mut().enumerate() {
                let row = start + offset;
                let index = ((row >> (log_ratio + 1)) << 1) + (row & 1);
                // The resident implementation adds the newly larger column to the lifted sum.
                *value = values[index - first] + *value;
            }
        }
        output.copy_from_slice(&sum);
        Ok(())
    }
}

fn layout(message: &'static str) -> PreprocessedColumnPageError {
    PreprocessedColumnPageError::Layout(message)
}

fn source_error(error: CommitmentTreeStorageError) -> PreprocessedColumnPageError {
    PreprocessedColumnPageError::Source(error.to_string())
}

fn storage_error(message: &'static str) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::air::accumulation::DomainEvaluationAccumulator;
    use crate::prover::backend::CpuBackend;
    use crate::prover::poly::circle::PolyOps;

    struct MemorySource {
        values: Vec<SecureField>,
        fail_from: Option<usize>,
    }

    impl PagedSecureSource for MemorySource {
        fn log_size(&self) -> u32 {
            self.values.len().ilog2()
        }

        fn read_qm31_page(
            &mut self,
            start: usize,
            values: &mut [SecureField],
        ) -> Result<(), CommitmentTreeStorageError> {
            if self.fail_from.is_some_and(|limit| start + values.len() > limit) {
                return Err(storage_error("forced late composition source error"));
            }
            values.copy_from_slice(&self.values[start..start + values.len()]);
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryStorage {
        writes: usize,
        stop_early: bool,
        fail_read_on_write: Option<usize>,
    }

    impl CompositionPageStorage for MemoryStorage {
        fn max_page_rows(&self) -> usize {
            16
        }
        fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError> {
            Ok((1u64 << log_size) * 16)
        }
        fn write_layer(
            &mut self,
            log_size: u32,
            page_rows: usize,
            fill: &mut dyn FnMut(
                usize,
                &mut [SecureField],
            ) -> Result<(), CommitmentTreeStorageError>,
        ) -> Result<Box<dyn PagedSecureSource>, CommitmentTreeStorageError> {
            self.writes += 1;
            let mut values = vec![SecureField::zero(); 1usize << log_size];
            for (page, output) in values.chunks_mut(page_rows).enumerate() {
                if self.stop_early && page > 0 {
                    break;
                }
                fill(page * page_rows, output)?;
            }
            Ok(Box::new(MemorySource {
                values,
                fail_from: (self.fail_read_on_write == Some(self.writes)).then_some(0),
            }))
        }
    }

    fn limits() -> CompositionPageLimits {
        CompositionPageLimits {
            max_page_rows: 16,
            max_working_bytes: 16 * 1024,
            max_storage_bytes: 16 * 1024,
        }
    }

    fn component_value(powers: &[SecureField], row: usize, salt: u32) -> SecureField {
        powers.iter().enumerate().fold(SecureField::zero(), |value, (i, &power)| {
            value + power * SecureField::from((row as u32 + 1) * (salt + i as u32 + 1))
        })
    }

    #[test]
    fn bounded_composition_matches_resident_coefficients_lifts_and_subdomains() {
        for expansion in [0, 1, 2] {
            let mode = EvaluationMode::SubDomain { log_expansion: expansion };
            let mut storage = MemoryStorage::default();
            let mut paged = PagedDomainEvaluationAccumulator::new::<CpuBackend>(
                SecureField::from(19),
                6,
                9,
                mode,
                &mut storage,
                limits(),
            )
            .unwrap();
            let mut resident =
                DomainEvaluationAccumulator::<CpuBackend>::new(SecureField::from(19), 6, 9, mode);
            for (index, (log_size, constraints)) in
                [(3, 2), (6, 3), (3, 1), (5, 3)].into_iter().enumerate()
            {
                paged
                    .accumulate_component(log_size, constraints, 8, &mut |powers, start, values| {
                        for (row, value) in values.iter_mut().enumerate() {
                            *value = component_value(powers, start + row, index as u32);
                        }
                        Ok(())
                    })
                    .unwrap();
                let [mut column] = resident.columns([(log_size, constraints)]);
                column.random_coeff_powers.reverse();
                for row in 0..(1usize << log_size) {
                    let value = component_value(&column.random_coeff_powers, row, index as u32);
                    column.accumulate(row, value);
                }
            }
            let mut actual = paged.finalize().unwrap();
            let domain = actual.domain();
            let twiddles = CpuBackend::precompute_twiddles(
                CanonicCoset::new(6 + expansion).circle_domain().half_coset,
            );
            let expected = resident.finalize(&twiddles);
            let coordinates: Vec<_> =
                expected.iter().map(|poly| poly.evaluate(domain).values).collect();
            // Unaligned and one-row reads exercise both branches of the bit-reversed lift.
            for (start, count) in [(0, 16), (1, 1), (3, 13), (16, 16), (31, 16), (63, 1)] {
                let mut values = vec![SecureField::zero(); count];
                actual.read_qm31_page(start, &mut values).unwrap();
                for (offset, value) in values.into_iter().enumerate() {
                    assert_eq!(
                        value,
                        SecureField::from_m31_array(std::array::from_fn(
                            |coordinate| coordinates[coordinate][start + offset]
                        ))
                    );
                }
            }
        }
    }

    #[test]
    fn late_component_error_and_incomplete_publication_invalidate_composition() {
        for stop_early in [false, true] {
            let mut storage = MemoryStorage { stop_early, ..MemoryStorage::default() };
            let mut accumulator = PagedDomainEvaluationAccumulator::new::<CpuBackend>(
                SecureField::from(7),
                6,
                1,
                EvaluationMode::SubDomain { log_expansion: 0 },
                &mut storage,
                limits(),
            )
            .unwrap();
            let mut calls = 0;
            let result = accumulator.accumulate_component(6, 1, 8, &mut |_, _, output| {
                calls += 1;
                if !stop_early && calls == 3 {
                    return Err(PreprocessedColumnPageError::Source(
                        "forced late input-page error".into(),
                    ));
                }
                output.fill(SecureField::from(5));
                Ok(())
            });
            assert!(result.is_err());
            assert!(accumulator.finalize().is_err());
        }
    }

    #[test]
    fn lifted_page_read_does_not_publish_partial_sums_after_source_error() {
        let mut storage = MemoryStorage { fail_read_on_write: Some(2), ..MemoryStorage::default() };
        let mut accumulator = PagedDomainEvaluationAccumulator::new::<CpuBackend>(
            SecureField::from(3),
            6,
            2,
            EvaluationMode::SubDomain { log_expansion: 1 },
            &mut storage,
            limits(),
        )
        .unwrap();
        for log in [3, 6] {
            accumulator
                .accumulate_component(log, 1, 8, &mut |_, _, values| {
                    values.fill(SecureField::from(log));
                    Ok(())
                })
                .unwrap();
        }
        let mut evaluation = accumulator.finalize().unwrap();
        let mut values = vec![SecureField::from(99); 8];
        assert!(evaluation.read_qm31_page(0, &mut values).is_err());
        assert_eq!(values, vec![SecureField::from(99); 8]);
    }

    #[test]
    fn unsupported_mode_and_working_or_storage_overflow_are_rejected_before_writes() {
        let mut storage = MemoryStorage::default();
        assert!(
            PagedDomainEvaluationAccumulator::new::<CpuBackend>(
                SecureField::from(3),
                6,
                1,
                EvaluationMode::ExtendToEvalDomain,
                &mut storage,
                limits()
            )
            .is_err()
        );
        for limits in [
            CompositionPageLimits { max_working_bytes: 1, ..limits() },
            CompositionPageLimits { max_storage_bytes: 1, ..limits() },
        ] {
            assert!(
                PagedDomainEvaluationAccumulator::new::<CpuBackend>(
                    SecureField::from(3),
                    6,
                    1,
                    EvaluationMode::SubDomain { log_expansion: 0 },
                    &mut storage,
                    limits
                )
                .is_err()
            );
        }
        assert_eq!(storage.writes, 0);
    }
}
